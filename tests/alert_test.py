#!/usr/bin/env python3
"""Tests for collector/sentinelpot-alert, with a local HTTP server standing in for the chat webhook.

    cargo build --release --bins && python3 tests/alert_test.py
"""
import hashlib
import hmac
import http.server
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOL = str(ROOT / "collector/sentinelpot-alert")
OBSERVER = str(pathlib.Path(os.environ.get("OBSERVER_BIN_DIR", ROOT / "target/release")) / "observer")

sys.dont_write_bytecode = True
_loader = importlib.machinery.SourceFileLoader("alert", TOOL)
alert = importlib.util.module_from_spec(importlib.util.spec_from_loader("alert", _loader))
_loader.exec_module(alert)


class Webhook:
    """Collects the JSON documents posted to it."""
    def __init__(self, status=200):
        received = self.received = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(status)
                self.end_headers()

            def log_message(self, *_):
                pass
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/hook/SECRET-TOKEN"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def wait(self, count, seconds=5):
        deadline = time.monotonic() + seconds
        while len(self.received) < count and time.monotonic() < deadline:
            time.sleep(.05)
        return self.received

    def close(self):
        self.server.shutdown()


def free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def free_tcp_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def write_conf(tmp, **settings):
    lines = []
    for key, value in settings.items():
        lines += [f"{key} = {v}" for v in (value if isinstance(value, list) else [value])]
    conf = pathlib.Path(tmp) / "alert.conf"
    conf.write_text("\n".join(lines) + "\n")
    return conf


def record(src="10.20.30.40", port=445, kind="silent", detail="", agent="", when=None):
    return {"time": when or int(time.time()), "src": src, "src_port": 50000, "dst_port": port, "kind": kind, "bytes": len(detail), "detail": detail, "user_agent": agent}


def alerter(tmp, hook, **settings):
    return alert.Alerter(alert.Config.load(str(write_conf(tmp, webhook=hook.url, name="office-lan", **settings))))


def test_first_hit_alerts_and_repeats_are_summarised(tmp):
    hook = Webhook()
    a = alerter(tmp, hook, quiet_minutes=30)
    a.observe(record(port=445), "10.0.9.9", 1000)
    assert len(hook.received) == 1
    first = hook.received[0]
    assert "HONEYPOT HIT on office-lan" in first["text"] and "10.20.30.40 connected and sent nothing on port 445 of sensor 10.0.9.9" in first["text"]
    assert first["sentinelpot"]["event"] == "hit" and first["sentinelpot"]["src"] == "10.20.30.40"
    for port in (3389, 22, 445):
        a.observe(record(port=port), "10.0.9.9", 1100)
    a.housekeeping(1200)
    assert len(hook.received) == 1, "the same source stays quiet inside the quiet period"
    a.housekeeping(1000 + 30 * 60)
    assert len(hook.received) == 2 and "3 more connection(s)" in hook.received[1]["text"] and "ports 22, 445, 3389" in hook.received[1]["text"]
    a.observe(record(), "10.0.9.9", 1000 + 31 * 60)
    assert len(hook.received) == 3, "after the quiet period a new hit alerts again"
    a.observe(record(src="10.20.30.41"), "10.0.9.9", 1000 + 31 * 60)
    assert len(hook.received) == 4, "a different source is not held back by the first one's quiet period"
    hook.close()


def test_login_attempts_alert_inside_the_quiet_period(tmp):
    hook = Webhook()
    a = alerter(tmp, hook)
    a.observe(record(kind="tcp"), "s", 1000)
    who = 'user="jdoe" domain="CORP"'
    for _ in range(3):
        a.observe(record(kind="login", detail=who), "s", 1001)
    assert len(hook.received) == 2 and "HONEYPOT LOGIN" in hook.received[1]["text"] and who in hook.received[1]["text"]
    for i in range(20):
        a.observe(record(kind="login", detail=f'user="u{i}"'), "s", 1002)
    assert len(hook.received) == 1 + alert.MAX_LOGINS, "password spraying cannot flood the channel"
    hook.close()


def test_decoys_alert_past_every_limit(tmp):
    hook = Webhook()
    a = alerter(tmp, hook, decoy=["web01 account svc_report", "finance url 0123456789abcdef0123"], ignore="10.0.0.0/8", max_alerts_per_hour=1, alert_kinds="ssh")
    names = ['user="svc_report"', 'user="CORP\\x5cSVC_Report" host="X"', 'user="svc_report@corp.local"']
    for i, detail in enumerate(names):
        a.observe(record(src=f"10.0.0.{i + 1}", kind="login", detail=detail), "s", 1000)
    a.observe(record(kind="http", detail="GET /login?ref=0123456789ABCDEF0123 HTTP/1.1", agent="Mozilla"), "s", 1000)
    assert [m["sentinelpot"]["decoy"] for m in hook.received] == ["web01"] * 3 + ["finance"]
    assert "DECOY USED: finance" in hook.received[3]["text"]
    a.observe(record(src="10.0.0.1", kind="login", detail=names[0]), "s", 1500)
    assert len(hook.received) == 4, "repeats from one machine are held back for the quiet period"
    a.observe(record(src="10.0.0.1", kind="login", detail=names[0]), "s", 1000 + 30 * 60)
    assert len(hook.received) == 5
    for detail in ('user="svc_report2"', 'user="x" host="svc_report"', "svc_report"):
        a.observe(record(src="10.0.0.9", kind="login", detail=detail), "s", 9000)
    assert len(hook.received) == 5, "only the exact account name counts"
    hook.close()


def test_decoy_files_match_the_lines_printed_for_them(tmp):
    tool = str(ROOT / "collector/sentinelpot-decoy")
    lines = []
    for kind in ("html", "env", "rdp", "note"):
        out = pathlib.Path(tmp) / f"bait.{kind}"
        command = [sys.executable, tool, kind, "--sensor", "10.0.9.9", "--label", f"at-{kind}", "--account", f"svc_{kind}", "-o", str(out)]
        made = subprocess.run(command, capture_output=True, text=True)
        assert made.returncode == 0, made.stderr
        text = out.read_text()
        assert "10.0.9.9" in text and all(line.split()[-1] in text for line in made.stdout.splitlines()), made.stdout
        lines += made.stdout.splitlines()
        assert subprocess.run(command, capture_output=True).returncode == 1 and out.read_text() == text, "never overwrites"
    config = alert.Config.load(str(write_conf(tmp, webhook="https://x/y", decoy=[l.split(" = ")[1] for l in lines])))
    assert len(lines) == 5 and len(config.decoys) == 5
    assert subprocess.run([sys.executable, tool, "env", "--sensor", "a\nb", "--label", "x", "--account", "abc", "-o", os.path.join(tmp, "n")], capture_output=True).returncode == 2


def test_console_is_escaped_and_local_only(tmp):
    import urllib.error
    import urllib.request
    hook = Webhook()
    a = alerter(tmp, hook, sensor="10.0.0.1", console=f"127.0.0.1:{free_tcp_port()}")
    a.history_path = os.path.join(tmp, "history.json")
    a.observe(record(kind="http", detail="GET /<script>alert(1)</script>&lt;b> HTTP/1.1", agent="<img src=x>"), "s", int(time.time()))
    server = alert.start_console(a)
    url = "http://%s:%d/" % a.config.console
    page = urllib.request.urlopen(url, timeout=5)
    text = page.read().decode()
    assert "<script" not in text and "<img" not in text and "&lt;script&gt;alert(1)" in text and "Needs attention" in text
    assert "default-src 'none'" in page.headers["Content-Security-Policy"]
    for request in (urllib.request.Request(url, headers={"Host": "evil.example"}), url + "x"):
        try:
            urllib.request.urlopen(request, timeout=5)
            raise AssertionError("must be refused")
        except urllib.error.HTTPError as e:
            assert e.code == 404
    server.shutdown()
    server.server_close()
    assert len(json.loads(pathlib.Path(a.history_path).read_text())) == 1
    for bad in ("0.0.0.0:80", "10.0.0.5:8090"):
        try:
            alert.Config.load(str(write_conf(tmp, webhook="https://x/y", console=bad)))
            raise AssertionError("a console reachable from the network must be refused")
        except alert.ConfigError as e:
            assert "loopback" in str(e)
    hook.close()


def test_forged_values_cannot_crash_a_collector(tmp):
    loader = importlib.machinery.SourceFileLoader("blocklist", str(ROOT / "collector/sentinelpot-blocklist"))
    blocklist = importlib.util.module_from_spec(importlib.util.spec_from_loader("blocklist", loader))
    loader.exec_module(blocklist)
    good = {k: json.dumps(v) for k, v in record(kind="http", detail="x").items()}
    for key in good:
        for value in ("Infinity", "NaN", "1e999", "null", "[]", "{}", '"\\ud800\\u0000"', "-1", "9" * 3500, "[" * 3500):
            body = "{" + ",".join(f'"{k}":{value if k == key else v}' for k, v in good.items()) + "}"
            datagram = b"<134>1 t h sentinelpot - - - " + body.encode()
            blocklist.parse_forwarded(datagram)
            parsed = alert.parse_forwarded(datagram)
            if parsed:
                assert (parsed[0]["detail"] + parsed[0]["user_agent"]).isascii()


def test_reports_to_a_hub(tmp):
    got, statuses = [], []

    class Hub(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            got.append((self.path, self.headers["Authorization"], json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
            self.send_response(statuses.pop(0) if statuses else 200)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_address[1]}/elsewhere")
            self.end_headers()

        def log_message(self, *_):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Hub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    key = "sp_" + "k" * 43
    (pathlib.Path(tmp) / "hub.key").write_text(key + "\n")
    settings = {"hub": f"http://127.0.0.1:{server.server_address[1]}/", "hub_key_file": f"{tmp}/hub.key", "sensor": "10.0.9.9"}
    config = alert.Config.load(str(write_conf(tmp, webhook="http://127.0.0.1:1/dead", **settings)))
    assert key not in config.describe()
    a = alert.Alerter(config)
    a.outboxes = {route: alert.Outbox(a.send, first_delay=.05, max_delay=.05) for route in a.routes()}
    statuses[:] = [503, 302, 200]
    a.observe(record(kind="login", detail='user="jdoe"'), "10.0.9.9", int(time.time()))
    for _ in range(60):
        if len(got) >= 3:
            break
        time.sleep(.05)
    time.sleep(.2)
    for box in a.outboxes.values():
        box.stop()
    assert [g[0] for g in got] == ["/api/v1/alerts"] * 3, "retried, never redirected, and not held up by the dead webhook"
    assert got[0][1] == f"Bearer {key}" and len({g[2]["id"] for g in got}) == 1, "a retry carries the same identifier"
    assert got[0][2]["event"] == "login" and got[0][2]["src"] == "10.20.30.40" and len(a.outboxes["webhook"].items) == 1
    statuses[:] = [400, 401]
    assert a.send("hub", {"sentinelpot": {"event": "test"}}) and not a.send("hub", {"sentinelpot": {"event": "test"}}), "what can never succeed is dropped"
    a.alive("10.0.9.9", 5)
    assert a.post_hub("status", a.status()) and got[-1][2]["sensors"] == [{"address": "10.0.9.9", "down": False, "heard": 0, "version": ""}]
    server.shutdown()
    for bad in ({"hub": "http://console.example.com"}, {"hub": "https://x?y"}, {"hub_key_file": f"{tmp}/none"}):
        try:
            alert.Config.load(str(write_conf(tmp, **{**settings, **bad})))
            raise AssertionError(bad)
        except alert.ConfigError:
            pass


def test_the_queue_of_older_versions_is_adopted(tmp):
    a = alert.Alerter(alert.Config.load(str(write_conf(tmp, webhook="http://127.0.0.1:1/dead", command="/bin/false"))))
    a.outboxes = {route: alert.Outbox(lambda *_: False, first_delay=9) for route in a.routes()}
    old = pathlib.Path(tmp) / "queue.json"
    old.write_text(json.dumps([{"at": 1, "document": {"text": "x"}, "routes": ["webhook"]}, {"at": 1, "document": {"text": "y"}, "routes": ["webhook", "command"]}]))
    alert.adopt_old_queue(a, str(old))
    assert {r: len(b.items) for r, b in a.outboxes.items()} == {"webhook": 2, "command": 1} and not old.exists()


def test_silent_sensor_raises_an_alert(tmp):
    hook = Webhook()
    a = alert.Alerter(alert.Config.load(str(write_conf(tmp, webhook=hook.url, sensor=["10.0.0.1", "10.0.0.2"], max_alerts_per_hour=1))), now=1000)
    a.alive("10.0.0.1", 1200)
    a.housekeeping(1299)
    assert hook.received == []
    a.housekeeping(1300)
    a.housekeeping(1400)
    assert [m["sentinelpot"]["event"] for m in hook.received] == ["sensor_down"] and "10.0.0.2" in hook.received[0]["text"], "a sensor never heard from counts"
    a.housekeeping(1500)
    assert len(hook.received) == 2, "not subject to the hourly cap"
    a.alive("10.0.0.2", 1510)
    assert hook.received[2]["sentinelpot"] == {"event": "sensor_up", "sensor": "10.0.0.2"}
    hook.close()


def test_outbox_retries_and_survives_a_restart(tmp):
    path = os.path.join(tmp, "queue.json")
    calls, healthy = [], threading.Event()

    def send(route, document):
        calls.append((route, document["n"]))
        return route == "command" or healthy.is_set()
    box = alert.Outbox(send, path, first_delay=.05, max_delay=.1)
    started = time.monotonic()
    box.put({"n": 1}, ["webhook", "command"])
    box.put({"n": 2}, ["webhook"])
    assert time.monotonic() - started < .5, "queueing must not wait for delivery"
    time.sleep(.4)
    box.stop()
    assert calls.count(("command", 1)) == 1 and calls.count(("webhook", 1)) >= 2, "only the failed route is retried"
    assert [i["document"]["n"] for i in json.loads(pathlib.Path(path).read_text())] == [1, 2]
    calls.clear()
    healthy.set()
    box = alert.Outbox(send, path, first_delay=.05)
    time.sleep(.3)
    box.stop()
    assert calls == [("webhook", 1), ("webhook", 2)] and json.loads(pathlib.Path(path).read_text()) == []
    pathlib.Path(path).write_text("not json")
    alert.Outbox(send, path).stop()


def test_ignore_list_and_kinds(tmp):
    hook = Webhook()
    a = alerter(tmp, hook, ignore=["10.20.30.0/24", "fd00::/8"], alert_kinds="http ssh")
    a.observe(record(src="10.20.30.40", kind="http"), "s", 1000)   # the vulnerability scanner
    a.observe(record(src="fd00::1", kind="http"), "s", 1000)
    a.observe(record(src="10.9.9.9", kind="silent"), "s", 1000)    # kind not selected
    assert hook.received == []
    a.observe(record(src="10.9.9.9", kind="ssh", detail="SSH-2.0-libssh"), "s", 1000)
    assert len(hook.received) == 1 and "spoke ssh" in hook.received[0]["text"] and "sent: SSH-2.0-libssh" in hook.received[0]["text"]
    hook.close()


def test_hourly_cap_holds_back_and_reports(tmp):
    hook = Webhook()
    a = alerter(tmp, hook, max_alerts_per_hour=3)
    for i in range(50):
        a.observe(record(src=f"10.1.1.{i + 1}"), "s", 1000)
    assert len(hook.received) == 3
    a.housekeeping(1010)
    assert len(hook.received) == 3, "still inside the hour: nothing more"
    a.housekeeping(1000 + 3601)
    assert len(hook.received) == 4 and "47 alert(s)" in hook.received[3]["text"] and "held back" in hook.received[3]["text"]
    hook.close()


def test_attacker_text_cannot_inject_chat_markup(tmp):
    hook = Webhook()
    a = alerter(tmp, hook)
    a.observe(record(kind="http", detail="GET /<!channel> <https://evil.example|click> `x` @here HTTP/1.1", agent="<script>&"), "s", 1000)
    text = hook.received[0]["text"]
    assert "<" not in text and ">" not in text and "`" not in text and "@here" not in text, text
    assert "&lt;!channel&gt;" in text and "&lt;script&gt;&amp;" in text
    assert hook.received[0]["sentinelpot"]["detail"].startswith("GET /<!channel>"), "the structured copy keeps the original"
    hook.close()


def test_command_receives_json_on_stdin(tmp):
    out = pathlib.Path(tmp) / "alert.json"
    script = pathlib.Path(tmp) / "notify"
    script.write_text(f'#!/bin/sh\n[ "$#" -eq 0 ] || exit 9\ncat > "{out}"\n')
    script.chmod(0o755)
    a = alert.Alerter(alert.Config.load(str(write_conf(tmp, command=script))))
    a.observe(record(kind="http", detail="GET /; rm -rf / HTTP/1.1"), "10.0.9.9", 1000)
    document = json.loads(out.read_text())
    assert document["sentinelpot"]["detail"] == "GET /; rm -rf / HTTP/1.1" and document["sentinelpot"]["sensor"] == "10.0.9.9"


def test_failed_delivery_is_reported_without_leaking_the_url(tmp):
    hook = Webhook(status=500)
    conf = write_conf(tmp, webhook=hook.url)
    result = subprocess.run([sys.executable, TOOL, "-c", str(conf), "--test"], capture_output=True, text=True, timeout=30)
    assert result.returncode == 1 and "could not be delivered" in result.stderr and "SECRET-TOKEN" not in result.stderr, result.stderr
    hook.close()


def test_check_and_configuration_errors(tmp):
    hook = Webhook()
    conf = write_conf(tmp, webhook=hook.url + "#frag", listen="10.0.0.5:5515", sensor="10.0.0.9")
    checked = subprocess.run([sys.executable, TOOL, "-c", str(conf), "--check"], capture_output=True, text=True)
    assert checked.returncode == 0 and "SECRET-TOKEN" not in checked.stdout and "webhook = http://127.0.0.1" in checked.stdout
    assert "plain http" in checked.stderr
    tested = subprocess.run([sys.executable, TOOL, "-c", str(conf), "--test"], capture_output=True, text=True, timeout=30)
    assert tested.returncode == 0 and hook.wait(1)[0]["sentinelpot"] == {"event": "test"}
    for bad in ("", "listen = 10.0.0.5:5515", "webhook = ftp://x", "webhook = https://x\ncolour = blue", "command = notify.sh", "webhook = https://x\nquiet_minutes = 0"):
        conf.write_text(bad + "\n")
        result = subprocess.run([sys.executable, TOOL, "-c", str(conf), "--check"], capture_output=True, text=True)
        assert result.returncode == 78, (bad, result.stderr)
    hook.close()


def test_daemon_accepts_only_signed_records(tmp):
    hook = Webhook()
    key = b"a" * 40
    (pathlib.Path(tmp) / "forward.key").write_bytes(key)
    port = free_udp_port()
    conf = write_conf(tmp, webhook=hook.url, listen=f"127.0.0.1:{port}", sensor="127.0.0.1", key_file=pathlib.Path(tmp) / "forward.key")
    daemon = subprocess.Popen([sys.executable, TOOL, "-c", str(conf)], stderr=subprocess.PIPE, text=True)

    def message(source, signing_key, age=0):
        body = json.dumps(record(src=source, when=int(time.time()) - age)).encode()
        if signing_key is None:
            return b"<134>1 t host sentinelpot - - - " + body
        return b'<134>1 t host sentinelpot - - [sentinelpot@32473 mac="' + hmac.new(signing_key, body, hashlib.sha256).hexdigest().encode() + b'"] ' + body
    try:
        time.sleep(1)
        assert daemon.poll() is None, daemon.stderr.read()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            target = ("127.0.0.1", port)
            for forged in (message("10.6.6.6", None), message("10.6.6.6", b"b" * 40), message("10.6.6.6", key, age=3600), b"junk", message("10.6.6.6", key)[:-4]):
                sender.sendto(forged, target)
            time.sleep(.5)
            assert hook.received == [], "forged, stale and malformed records must not alert"
            sender.sendto(message("10.7.7.7", key), target)
        assert hook.wait(1) and hook.received[0]["sentinelpot"]["src"] == "10.7.7.7"
    finally:
        daemon.terminate()
        daemon.wait(timeout=10)
        errors = daemon.stderr.read()
        daemon.stderr.close()
        hook.close()
    assert "Traceback" not in errors and "SECRET-TOKEN" not in errors, errors


def test_real_observer_to_alert(tmp):
    """The whole chain: a connection to the observer becomes a webhook post."""
    tmp = pathlib.Path(tmp)
    hook = Webhook()
    key = tmp / "forward.key"
    key.write_text("f" * 64 + "\n")
    key.chmod(0o600)
    udp = free_udp_port()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        tcp = s.getsockname()[1]
    journal_dir = tmp / "j"
    journal_dir.mkdir()
    if os.geteuid() == 0:
        os.chmod(tmp, 0o755)
        os.chown(journal_dir, 65534, 65534)
    (tmp / "observer.conf").write_text(f"listen = 127.0.0.1:{tcp} raw\njournal = {journal_dir}/events.log\nforward = 127.0.0.1:{udp}\nforward_key_file = {key}\n")
    conf = write_conf(tmp, webhook=hook.url, listen=f"127.0.0.1:{udp}", sensor="127.0.0.1", key_file=key, name="e2e")
    daemon = subprocess.Popen([sys.executable, TOOL, "-c", str(conf)], stderr=subprocess.DEVNULL)
    observer = subprocess.Popen([OBSERVER, "--config", str(tmp / "observer.conf")], stderr=subprocess.DEVNULL)
    try:
        time.sleep(1)
        assert daemon.poll() is None and observer.poll() is None
        with socket.create_connection(("127.0.0.1", tcp), timeout=3) as s:
            s.sendall(b"\x00\x00\x00\x85\xffSMBr")     # what a lateral-movement probe on a file-share port might send
        received = hook.wait(1)
        assert received and "HONEYPOT HIT on e2e" in received[0]["text"] and f"on port {tcp}" in received[0]["text"], received
        assert received[0]["sentinelpot"]["kind"] == "tcp"
    finally:
        for proc in (observer, daemon):
            proc.terminate()
            proc.wait(timeout=10)
        hook.close()


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for test in tests:
        print(test.__name__, flush=True)
        with tempfile.TemporaryDirectory() as tmp:
            test(tmp)
    print(f"alert tests passed ({len(tests)})")
