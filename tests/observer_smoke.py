#!/usr/bin/env python3
"""Loopback-only integration tests for the observer and observer-status binaries.

    cargo build --release --bins && python3 tests/observer_smoke.py
"""
import contextlib
import json
import os
import pathlib
import resource
import socket
import stat
import subprocess
import sys
import tempfile
import time

BIN = pathlib.Path(os.environ.get("OBSERVER_BIN_DIR", "target/release"))
OBSERVER, STATUS = str(BIN / "observer"), str(BIN / "status")

soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
want = 16384 if hard == resource.RLIM_INFINITY else min(16384, hard)
resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, want), hard))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def observer(directory, settings, personas=("http",)):
    """Run an observer with one loopback listener per persona; yields (ports, journal, process)."""
    directory = pathlib.Path(directory)
    if os.geteuid() == 0:
        # Started as root the observer drops to an unprivileged identity, which must own the journal directory.
        uid, gid = map(int, settings.get("run_as", "65534:65534").split(":"))
        os.chown(directory, uid, gid)
        os.chmod(directory, 0o755)
    ports = [free_port() for _ in personas]
    journal = directory / "events.log"
    lines = [f"listen = 127.0.0.1:{port} {persona}" for port, persona in zip(ports, personas)]
    lines += [f"journal = {settings.pop('journal', journal)}"] + [f"{k} = {v}" for k, v in settings.items()]
    conf = directory / "observer.conf"
    conf.write_text("\n".join(lines) + "\n")
    proc = subprocess.Popen([OBSERVER, "--config", str(conf)], stderr=subprocess.PIPE, text=True)
    try:
        for _ in range(50):
            if proc.poll() is not None:
                raise RuntimeError("observer exited: " + proc.stderr.read())
            try:
                # Probe with a real request so no stray `silent` record is left behind.
                with socket.create_connection(("127.0.0.1", ports[0]), timeout=.2) as s:
                    s.sendall(b"probe")
                break
            except OSError:
                time.sleep(.1)
        else:
            raise RuntimeError("observer not ready")
        yield ports, journal, proc
    finally:
        proc.terminate()
        proc.wait(timeout=5)
        proc.stderr.close()


def exchange(port, payload, read=True):
    with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
        s.sendall(payload)
        return s.recv(1024) if read else b""


def records(journal):
    """Journal lines as field lists, without the readiness probe."""
    time.sleep(.2)
    rows = [line.split("\t") for line in journal.read_text().splitlines()]
    assert all(len(r) == 8 for r in rows), rows
    return [r for r in rows if r[4] != "tcp" or r[5] != "5"]


def test_configuration_errors_are_reported(tmp):
    conf = pathlib.Path(tmp) / "bad.conf"
    conf.write_text("listen = 127.0.0.1:1 http\ncolour = blue\n")
    bad = subprocess.run([OBSERVER, "--check", "--config", str(conf)], capture_output=True, text=True)
    assert bad.returncode != 0 and "line 2" in bad.stderr and "colour" in bad.stderr, bad.stderr
    conf.write_text("listen = 127.0.0.1:1 ssh\ncapture = none\n")
    good = subprocess.run([OBSERVER, "--check", "--config", str(conf)], capture_output=True, text=True)
    assert good.returncode == 0 and "listen = 127.0.0.1:1 ssh" in good.stdout and "capture = none" in good.stdout
    assert subprocess.run([OBSERVER, "--help"], capture_output=True).returncode == 0


def test_protocols_and_journal(tmp):
    with observer(tmp, {"rate_limit_per_minute": 0, "timeout_seconds": 2}, ("http", "ssh", "telnet")) as (ports, journal, _):
        web, ssh, telnet = ports
        request = b"GET /admin?x=1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: smoke/1.0\r\nAuthorization: Basic c2VjcmV0\r\n\r\n"
        assert exchange(web, request).startswith(b"HTTP/1.1 404")
        # Bytes that would forge a second record or drive a terminal must be neutralised.
        assert exchange(web, b"GET /a\tb\x1b[2J HTTP/1.1\r\nHost: x\r\nUser-Agent: evil\\\x00\r\n\r\n").startswith(b"HTTP/1.1 400")
        # A request larger than one read must still get its answer, not a reset.
        assert exchange(web, b"POST /upload HTTP/1.1\r\nHost: x\r\nX-Pad: " + b"a" * 8000 + b"\r\n\r\n").startswith(b"HTTP/1.1 404")
        assert exchange(web, b"\x16\x03\x01\x00\x05hello").startswith(b"HTTP/1.1 400")
        assert exchange(web, b"*1\r\n$4\r\nINFO\r\n").startswith(b"HTTP/1.1 400")
        with socket.create_connection(("127.0.0.1", ssh), timeout=3) as s:
            assert s.recv(256).startswith(b"SSH-2.0-OpenSSH")
            s.sendall(b"SSH-2.0-libssh_0.9.6\r\n")
            assert b"curve25519-sha256" in s.recv(2048), "key exchange starts at once"
        with socket.create_connection(("127.0.0.1", telnet), timeout=3) as s:
            assert b"login: " in s.recv(256)
            s.sendall(b"root\r\n")
        # A silent connection is dropped at the deadline and still journaled.
        with socket.create_connection(("127.0.0.1", web), timeout=5) as s:
            started = time.monotonic()
            assert s.recv(16) == b""
            assert 1.5 < time.monotonic() - started < 4

        rows = records(journal)
        text = journal.read_text()
        assert "c2VjcmV0" not in text and "\x1b" not in text 
        assert [r[4] for r in rows if r[4] != "login"] == ["http", "http", "http", "tls", "tcp", "ssh", "tcp", "silent"], rows
        rows = [r for r in rows if r[4] != "login"]
        assert all(r[1] == "127.0.0.1" and r[0].isdigit() and 0 < int(r[2]) < 65536 for r in rows)
        assert rows[0][3] == str(web) and rows[0][6] == "GET /admin?x=1 HTTP/1.1" and rows[0][7] == "smoke/1.0"
        assert rows[1][6] == "GET /a\\x09b\\x1b[2J HTTP/1.1" and rows[1][7] == "evil\\x5c\\x00"
        assert rows[3][6] == "-" and rows[4][6] == "-", "summary capture must not keep unknown payloads"
        assert rows[5][3] == str(ssh) and rows[5][6] == "SSH-2.0-libssh_0.9.6"
        assert rows[7][5] == "0"
        assert stat.S_IMODE(journal.stat().st_mode) & 0o027 == 0, "journal must not be world-readable"

        summary = json.loads(subprocess.run([STATUS, "--json", str(journal)], capture_output=True, text=True, check=True).stdout)
        assert summary["invalid"] == 0 and summary["kinds"]["http"] == 3 and summary["kinds"]["silent"] == 1
        assert summary["top_sources"][0]["value"] == "127.0.0.1"
        assert "GET /admin?x=1 HTTP/1.1" in subprocess.run([STATUS, str(journal)], capture_output=True, text=True, check=True).stdout


def test_service_personas(tmp):
    """Each service persona, driven with the bytes real clients and scanners send."""
    import ftplib
    import re
    import struct
    names = ("ftp", "mysql", "postgres", "redis", "rdp", "smb", "mssql")
    with observer(tmp, {"rate_limit_per_minute": 0, "capture": "prefix", "hostname": "fs02"}, names) as (ports, journal, _):
        port = dict(zip(names, ports))

        client = ftplib.FTP()
        assert client.connect("127.0.0.1", port["ftp"], timeout=8) == "220 (vsFTPd 3.0.5)"
        try:
            client.login("admin", "ftp-secret-pw")
            raise AssertionError("ftp login must be refused")
        except ftplib.error_perm as refusal:
            assert str(refusal) == "530 Login incorrect."

        with socket.create_connection(("127.0.0.1", port["mysql"]), timeout=3) as s:
            hello = s.recv(1024)
            assert int.from_bytes(hello[:3], "little") == len(hello) - 4 and hello[3:5] == b"\x00\x0a"
            assert hello[5:].startswith(b"8.0.46-0ubuntu0.24.04.6\0") and hello.endswith(b"caching_sha2_password\0")
            login = bytes(32) + b"app\0" + b"\x14" + b"h" * 20 + b"mysql_native_password\0"
            s.sendall(len(login).to_bytes(3, "little") + b"\x01" + login)
            switch = s.recv(1024)
            assert switch[3:5] == b"\x02\xfe" and b"mysql_native_password\0" in switch
            s.sendall(b"\x14\0\0\x03" + b"h" * 20)
            error = s.recv(1024)
            assert error[3:7] == b"\x04\xff\x15\x04" and error[7:] == b"#28000Access denied for user 'app'@'127.0.0.1' (using password: YES)"
            assert s.recv(16) == b""
        with socket.create_connection(("127.0.0.1", port["mysql"]), timeout=3) as s:
            other = s.recv(1024)
        assert other[-34:-22] != hello[-34:-22], "the salt must differ between connections"

        with socket.create_connection(("127.0.0.1", port["postgres"]), timeout=3) as s:
            s.sendall(struct.pack(">II", 8, 80877103))                       # SSLRequest
            assert s.recv(16) == b"N"
            startup = b"user\0postgres\0database\0postgres\0\0"
            s.sendall(struct.pack(">II", len(startup) + 8, 196608) + startup)
            assert s.recv(1024) == b"R\0\0\0\x17\0\0\0\x0aSCRAM-SHA-256\0\0"
            first = b"SCRAM-SHA-256\0\0\0\0\x0dn,,n=,r=nonce"
            s.sendall(b"p" + struct.pack(">I", len(first) + 4) + first)
            challenge = s.recv(1024)
            assert challenge[5:9] == b"\0\0\0\x0b" and challenge[9:].startswith(b"r=nonce") and challenge.endswith(b",i=4096")
            s.sendall(b"p\0\0\0\x08c=bi")
            error = s.recv(1024)
            assert error[:1] == b"E" and struct.unpack(">I", error[1:5])[0] == len(error) - 1
            assert b"C28P01\0Mpassword authentication failed for user \"postgres\"\0" in error and s.recv(16) == b""

        with socket.create_connection(("127.0.0.1", port["redis"]), timeout=3) as s:
            s.sendall(b"*1\r\n$4\r\nPING\r\n")
            assert s.recv(256) == b"-NOAUTH Authentication required.\r\n"
            s.sendall(b"*2\r\n$4\r\nAUTH\r\n$15\r\nredis-secret-pw\r\n")
            assert s.recv(256).startswith(b"-WRONGPASS ")

        # The probes below are nmap's own, and the patterns are the ones nmap matches replies against.
        rdp = exchange(port["rdp"], b"\x03\0\0*%\xe0\0\0\0\0\0Cookie: mstshash=nmap\r\n\x01\0\x08\0\x03\0\0\0")
        assert rdp == b"\x03\0\0\x13\x0e\xd0\0\0\x124\0\x02\x1f\x08\0\x02\0\0\0"

        dialects = b"".join(b"\x02" + d + b"\0" for d in (b"PC NETWORK PROGRAM 1.0", b"MICROSOFT NETWORKS 1.03", b"MICROSOFT NETWORKS 3.0", b"LANMAN1.0", b"LM1.2X002", b"Samba", b"NT LANMAN 1.0", b"NT LM 0.12"))
        negotiate = b"\xffSMBr\0\0\0\0\x08\x01\x40" + bytes(14) + b"\x40\x06\0\0\x01\0" + b"\0" + struct.pack("<H", len(dialects)) + dialects
        assert exchange(port["smb"], struct.pack(">I", len(negotiate)) + negotiate) == b"", "SMB1 alone is refused, as by any current Windows"
        dialects += b"\x02SMB 2.???\0"
        negotiate = negotiate[:33] + struct.pack("<H", len(dialects)) + dialects
        smb = exchange(port["smb"], struct.pack(">I", len(negotiate)) + negotiate)
        assert smb[4:8] == b"\xfeSMB" and smb[72:74] == b"\xff\x02" and struct.unpack(">I", smb[:4])[0] == len(smb) - 4, smb
        assert exchange(port["smb"], b"\0\0\0\x04\xfeSMB") == b"", "a malformed SMB2 message gets no reply"

        prelogin = bytes.fromhex("1201003400000000000015000601001b000102001c000c0300280004ff080001550000004d5353514c53657276657200480f0000")
        mssql = exchange(port["mssql"], prelogin)
        assert mssql == bytes.fromhex("0401002500000100" "000015000601001b000102001c000103001d0000ff" "0f0007d000000200")

        text = journal.read_text()
        rows = records(journal)
        # One record per connection: ten connections, of which one (the second MySQL one) sent nothing.
        # Those that named an account add a login record.
        logins = [r[6] for r in rows if r[4] == "login"]
        assert logins == ['user="admin"', 'user="app"', 'user="postgres" database="postgres"', 'user="nmap"'], logins
        rows = [r for r in rows if r[4] != "login"]
        assert [r[4] for r in rows].count("tcp") == 9 and [r[4] for r in rows].count("silent") == 1 and len(rows) == 10, rows
        assert "USER admin" in text, "the first message is journaled"
        assert "ftp-secret-pw" not in text and "redis-secret-pw" not in text, "later messages, which carry passwords, are never journaled"


def test_logins_name_the_account_not_the_password(tmp):
    import shutil
    import struct
    names = ("telnet", "weblogin", "mssql", "smb")
    with observer(tmp, {"rate_limit_per_minute": 0, "hostname": "fs02"}, names) as (ports, journal, _):
        telnet, web, mssql, smb = ports
        with socket.create_connection(("127.0.0.1", telnet), timeout=3) as s:
            assert s.recv(64).endswith(b"login: ")
            s.sendall(b"\xff\xfb\x18")          # option negotiation alone must not count as the user name
            time.sleep(.2)
            s.sendall(b"root\r\n")
            assert s.recv(64) == b"root\r\nPassword: "
            started = time.monotonic()
            s.settimeout(6)
            s.sendall(b"SecretPw1\r\n")
            answer = b""
            while b"login: " not in answer:
                answer += s.recv(64)
            assert b"Login incorrect" in answer and time.monotonic() - started > 1.5, "a refusal takes time, and allows another try"
        page = exchange(web, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        head, body = page.split(b"\r\n\r\n", 1)
        assert head.startswith(b"HTTP/1.1 200") and b"fs02 administration" in body and b"Content-Length: %d" % len(body) in head
        assert exchange(web, b"GET /favicon.ico HTTP/1.1\r\nHost: x\r\n\r\n").startswith(b"HTTP/1.1 404")
        assert exchange(web, b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: 40\r\n\r\nusername=admin%40corp&password=SecretPw1").startswith(b"HTTP/1.1 401")

        texts = ["laptop7", "sa", "SecretPw1", "sqlcmd"]
        table, blob = b"", b""
        for text in texts:                       # host, user, password, application
            table += struct.pack("<HH", 36 + 16 + len(blob), len(text))
            blob += text.encode("utf-16-le")
        body = bytes(36) + table + blob
        with socket.create_connection(("127.0.0.1", mssql), timeout=3) as s:
            s.sendall(bytes.fromhex("1201002f0000010000001a00060100200001020021000103002200040400260001ff0000000000000000000000000000"))
            assert s.recv(256)[:2] == b"\x04\x01"
            s.sendall(b"\x10\x01" + struct.pack(">H", len(body) + 8) + b"\0\0\x01\0" + body)
            refusal = s.recv(1024)
            assert struct.unpack(">H", refusal[2:4])[0] == len(refusal) and "Login failed for user 'sa'.".encode("utf-16-le") in refusal
        if shutil.which("smbclient"):
            for extra in ([], ["-m", "SMB2_02"], ["-m", "SMB3_02"]):
                result = subprocess.run(["smbclient", "-L", "//127.0.0.1", "-p", str(smb), "-U", "CORP\\jdoe%SecretPw1", *extra], capture_output=True, text=True, timeout=15)
                assert "NT_STATUS_LOGON_FAILURE" in result.stdout + result.stderr, result
        else:
            print("  (smbclient not installed: SMB login skipped)")
        time.sleep(.2)
        text = journal.read_text()
        logins = [line.split("\t")[6] for line in text.splitlines() if line.split("\t")[4] == "login" and "probe" not in line]
        assert logins[:3] == ['user="root"', 'user="admin@corp"', 'user="sa" host="laptop7" app="sqlcmd"'], logins
        assert all(l.startswith('user="jdoe" domain="CORP"') for l in logins[3:]) and "SecretPw1" not in text
        summary = json.loads(subprocess.run([STATUS, "--json", str(journal)], capture_output=True, text=True, check=True).stdout)
        assert summary["kinds"]["login"] == len(logins) and summary["top_logins"]
    with observer(tmp, {"rate_limit_per_minute": 0, "capture": "none", "journal": str(pathlib.Path(tmp) / "none.log")}, ("ftp",)) as (ports, _, _):
        exchange(ports[0], b"USER bob\r\n")
        time.sleep(.2)
        assert "bob" not in (pathlib.Path(tmp) / "none.log").read_text(), "capture = none keeps no names"


def test_ssh_with_a_real_client(tmp):
    import shutil
    if not shutil.which("ssh"):
        print("  (skipped: no ssh client)")
        return
    tmp = pathlib.Path(tmp)
    ask = tmp / "ask"
    ask.write_text("#!/bin/sh\necho SecretPw1\n")
    ask.chmod(0o755)
    environment = {**os.environ, "SSH_ASKPASS": str(ask), "SSH_ASKPASS_REQUIRE": "force", "HOME": str(tmp)}
    known = tmp / "known"

    def attempt(port, user, *options):
        command = ["ssh", "-F", "/dev/null", "-p", str(port), "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={known}", "-o", "NumberOfPasswordPrompts=1", *options, f"{user}@127.0.0.1", "true"]
        return subprocess.Popen(command, env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    ciphers = ["chacha20-poly1305@openssh.com", "aes128-ctr", "aes256-ctr", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"]
    with observer(tmp, {"rate_limit_per_minute": 0}, ("ssh",)) as (ports, journal, _):
        attempt(ports[0], "first").communicate(timeout=20)
        key = known.read_text().split()[-1]
        started = time.monotonic()
        clients = [attempt(ports[0], f"user{i}", "-c", c, "-m", m) for i, (c, m) in enumerate((c, m) for c in ciphers for m in ("hmac-sha2-256", "hmac-sha2-512-etm@openssh.com"))]
        for client in clients:
            output = client.communicate(timeout=20)[0]
            assert "Permission denied (publickey,password)" in output, output
        assert 1.5 < time.monotonic() - started < 15, "ten clients wait side by side"
        text = journal.read_text()
        assert all(f'user="user{i}" client="OpenSSH' in text for i in range(10)) and "SecretPw1" not in text, text
    # The host key belongs to the installation: the same after a restart, another elsewhere.
    known.unlink()
    with observer(tmp, {}, ("ssh",)) as (ports, _, _):
        attempt(ports[0], "x", "-o", "BatchMode=yes").communicate(timeout=20)
        assert known.read_text().split()[-1] == key
    (tmp / "identity.key").unlink()
    known.unlink()
    with observer(tmp, {}, ("ssh",)) as (ports, _, _):
        attempt(ports[0], "x", "-o", "BatchMode=yes").communicate(timeout=20)
        assert known.read_text().split()[-1] != key
        assert stat.S_IMODE((tmp / "identity.key").stat().st_mode) == 0o600


def test_silence_is_reported_early_and_every_web_request_is_recorded(tmp):
    with observer(tmp, {"rate_limit_per_minute": 0, "timeout_seconds": 60}) as (ports, journal, _):
        with socket.create_connection(("127.0.0.1", ports[0]), timeout=3) as s:
            time.sleep(3.6)
            assert [r[4] for r in records(journal)] == ["silent"], "without waiting for the connection to end"
            for path in (b"/a", b"/b", b"/c"):
                s.sendall(b"GET " + path + b" HTTP/1.1\r\nHost: x\r\n\r\n")
                assert s.recv(2048).startswith(b"HTTP/1.1 404")
        assert [r[6].split()[1] for r in records(journal) if r[4] == "http"] == ["/a", "/b", "/c"]
        assert [r[4] for r in records(journal)].count("silent") == 1


def test_scans_floods_and_split_forms(tmp):
    import http.client
    with observer(tmp, {"rate_limit_per_minute": 5}, ("ftp", "weblogin", "telnet")) as (ports, journal, _):
        ftp, web, telnet = ports
        client = http.client.HTTPConnection("127.0.0.1", web, timeout=3)
        client.request("POST", "/login", b"username=split&password=SecretPw1")   # headers and body in separate packets
        assert client.getresponse().status == 401
        for stray in (b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", b"\x16\x03\x01\x02\x00\x01\x00"):
            exchange(telnet, stray)
        for _ in range(20):
            exchange(ftp, b"NOOP\r\n")
        with socket.create_connection(("127.0.0.1", ftp), timeout=3) as s:
            s.recv(64)
            s.sendall(b"USER planted\r\n")
            s.recv(64)
        time.sleep(.2)
        text = journal.read_text()
        logins = [line.split("\t")[6] for line in text.splitlines() if line.split("\t")[4] == "login"]
        assert logins == ['user="split"', 'user="planted"'] and "ratelimited" in text, logins


def test_heartbeats_are_sent_and_not_journaled(tmp):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as collector:
        collector.bind(("127.0.0.1", 0))
        collector.settimeout(4)
        with observer(tmp, {"forward": f"127.0.0.1:{collector.getsockname()[1]}", "heartbeat_seconds": 1}) as (_, journal, _):
            kinds = [json.loads(collector.recv(4096).split(b" - - - ", 1)[1])["kind"] for _ in range(4)]
            assert kinds.count("heartbeat") >= 3, kinds
            assert "heartbeat" not in journal.read_text()


def test_prefix_capture(tmp):
    with observer(tmp, {"rate_limit_per_minute": 0, "capture": "prefix"}) as (ports, journal, _):
        exchange(ports[0], b"*1\r\n$4\r\nINFO\r\n")
        assert records(journal)[0][6] == "*1\\x0d\\x0a$4\\x0d\\x0aINFO\\x0d\\x0a"


def test_forwarding_sends_syslog_json(tmp):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as collector:
        collector.bind(("127.0.0.1", 0))
        collector.settimeout(3)
        target = collector.getsockname()[1]
        with observer(tmp, {"rate_limit_per_minute": 3, "heartbeat_seconds": 0, "forward": f"127.0.0.1:{target}"}) as (ports, journal, _):
            collector.recv(4096)  # the readiness probe
            exchange(ports[0], b'GET /"quoted"\t HTTP/1.1\r\nUser-Agent: fwd/1\r\n\r\n')
            header, body = collector.recv(4096).decode().split(" - - - ", 1)
            assert header.startswith("<134>1 20") and header.endswith(" sentinelpot"), header
            event = json.loads(body)
            assert event["src"] == "127.0.0.1" and event["dst_port"] == ports[0] and event["kind"] == "http"
            assert event["detail"] == 'GET /"quoted"\\x09 HTTP/1.1' and event["user_agent"] == "fwd/1"
            # The per-source budget applies to forwarding too: 3 records, one marker, then silence.
            for _ in range(10):
                exchange(ports[0], b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            kinds = []
            collector.settimeout(.5)
            try:
                while True:
                    kinds.append(json.loads(collector.recv(4096).decode().split(" - - - ", 1)[1])["kind"])
            except socket.timeout:
                pass
            assert kinds.count("ratelimited") in (1, 2) and len(kinds) <= 8, kinds
            assert len(journal.read_text().splitlines()) == len(kinds) + 2, "journal and collector must agree"


def test_signed_forwarding_verifies_in_the_collector(tmp):
    # Load the collector's own parser, so the Rust signer is checked against the code that will verify it.
    import hashlib, hmac, importlib.machinery, importlib.util
    path = str(pathlib.Path(__file__).resolve().parent.parent / "collector/sentinelpot-blocklist")
    loader = importlib.machinery.SourceFileLoader("blocklist", path)
    collector_code = importlib.util.module_from_spec(importlib.util.spec_from_loader("blocklist", loader))
    sys.dont_write_bytecode = True
    loader.exec_module(collector_code)

    key = b"k" * 40
    keyfile = pathlib.Path(tmp) / "forward.key"
    keyfile.write_bytes(key + b"\n")
    keyfile.chmod(0o600)   # root-only: the observer must read it before dropping privileges
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as collector:
        collector.bind(("127.0.0.1", 0))
        collector.settimeout(3)
        settings = {"rate_limit_per_minute": 0, "heartbeat_seconds": 0, "forward": f"127.0.0.1:{collector.getsockname()[1]}", "forward_key_file": keyfile}
        with observer(tmp, settings) as (ports, _, _):
            collector.recv(4096)  # the readiness probe
            exchange(ports[0], b'GET /"] tricky HTTP/1.1\r\nUser-Agent: sig"] /1\r\n\r\n')
            datagram = collector.recv(4096)
    header, body = datagram.split(b'"] ', 1)
    mac = header.split(b'[sentinelpot@32473 mac="', 1)[1]
    assert mac == hmac.new(key, body, hashlib.sha256).hexdigest().encode()
    when, source, kind, parsed_mac = collector_code.parse_forwarded(datagram, key)
    assert (source, kind, parsed_mac) == ("127.0.0.1", "http", mac) and abs(when - time.time()) < 10
    assert json.loads(body)["detail"] == 'GET /"] tricky HTTP/1.1'
    assert collector_code.parse_forwarded(datagram, b"x" * 40) is None, "wrong key"
    assert collector_code.parse_forwarded(datagram.replace(b"127.0.0.1", b"127.0.0.9"), key) is None, "tampered body"
    assert collector_code.parse_forwarded(datagram, None) is None, "a signed message is not accepted as unsigned"

    short = pathlib.Path(tmp) / "short.key"
    short.write_text("too short\n")
    conf = pathlib.Path(tmp) / "short.conf"
    conf.write_text(f"listen = 127.0.0.1:{free_port()}\nforward = 127.0.0.1:9\nforward_key_file = {short}\n")
    refused = subprocess.run([OBSERVER, "--config", str(conf)], capture_output=True, text=True, timeout=5)
    assert refused.returncode != 0 and "must hold 32 to 4096 characters" in refused.stderr, refused.stderr


def test_forwarding_to_dead_collector_is_harmless(tmp):
    with observer(tmp, {"rate_limit_per_minute": 0, "forward": f"127.0.0.1:{free_port()}"}) as (ports, journal, proc):
        for _ in range(200):
            assert exchange(ports[0], b"GET /nobody-listening HTTP/1.1\r\nHost: x\r\n\r\n").startswith(b"HTTP/1.1 404")
        assert proc.poll() is None and len(records(journal)) == 200


def test_idle_flood_does_not_blind(tmp):
    with observer(tmp, {"rate_limit_per_minute": 0, "max_sessions": 1024}) as (ports, _, proc):
        idle = []
        try:
            for _ in range(5000):
                idle.append(socket.create_connection(("127.0.0.1", ports[0]), timeout=2))
            started = time.monotonic()
            assert exchange(ports[0], b"GET /flooded HTTP/1.1\r\nHost: x\r\n\r\n").startswith(b"HTTP/1.1 404")
            assert time.monotonic() - started < 1, "observer stalled behind idle connections"
            assert len(os.listdir(f"/proc/{proc.pid}/fd")) < 1100, "session bound exceeded"
        finally:
            for c in idle:
                c.close()


def test_rate_limit_protects_journal(tmp):
    with observer(tmp, {"rate_limit_per_minute": 5}) as (ports, journal, _):
        for _ in range(40):
            assert exchange(ports[0], b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").startswith(b"HTTP/1.1 200"), "limited sources are still answered"
        kinds = [line.split("\t")[4] for line in journal.read_text().splitlines()]
        # Usually one window; a minute boundary mid-test can start a second.
        assert kinds.count("ratelimited") in (1, 2) and len(kinds) <= 12, kinds


def test_rotation_bounds_disk_use(tmp):
    with observer(tmp, {"rate_limit_per_minute": 0, "journal_max_bytes": 4096}) as (ports, journal, _):
        for _ in range(300):
            exchange(ports[0], b"GET /rotate HTTP/1.1\r\nHost: x\r\n\r\n")
        time.sleep(.2)
        previous = journal.with_suffix(".previous")
        assert 0 < journal.stat().st_size <= 4096 and 0 < previous.stat().st_size <= 4096
        summary = json.loads(subprocess.run([STATUS, "--json", str(journal)], capture_output=True, text=True, check=True).stdout)
        assert summary["invalid"] == 0 and summary["records"] > 40


def test_root_is_dropped(tmp):
    if os.geteuid() != 0:
        print("  (skipped: not root)")
        return
    tmp = pathlib.Path(tmp)
    os.chmod(tmp, 0o755)
    owned, locked = tmp / "owned", tmp / "locked"
    owned.mkdir(); locked.mkdir()
    with observer(owned, {"run_as": "4242:4243"}) as (ports, journal, proc):
        fields = dict(l.split(":\t", 1) for l in pathlib.Path(f"/proc/{proc.pid}/status").read_text().splitlines() if ":\t" in l)
        assert set(fields["Uid"].split()) == {"4242"} and set(fields["Gid"].split()) == {"4243"}, fields["Uid"]
        assert fields["Groups"].strip() == "" and fields["NoNewPrivs"].strip() == "1"
        assert exchange(ports[0], b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").startswith(b"HTTP/1.1 200")
        assert journal.stat().st_uid == 4242
    # A journal directory the service identity cannot write must fail at startup, not later.
    # Run directly rather than through observer(): the port is bound for an instant before
    # the journal is opened, so a readiness probe could mistake a failing start for a good one.
    try:
        failed = subprocess.run([OBSERVER, f"127.0.0.1:{free_port()}", str(locked / "events.log")], capture_output=True, text=True, timeout=5)
    except subprocess.TimeoutExpired:
        raise AssertionError("observer started with an unwritable journal")
    assert failed.returncode != 0 and "cannot open journal" in failed.stderr and "switched to uid 65534" in failed.stderr, failed.stderr


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for test in tests:
        print(test.__name__, flush=True)
        with tempfile.TemporaryDirectory() as tmp:
            test(tmp)
    print(f"observer smoke tests passed ({len(tests)})")
