#!/usr/bin/env python3
"""Tests for collector/sentinelpot-blocklist, using a stand-in `ufw` that records its arguments.

    python3 tests/blocklist_test.py
"""
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import time

TOOL = str(pathlib.Path(__file__).resolve().parent.parent / "collector/sentinelpot-blocklist")
A, B, C = "93.184.216.34", "151.101.1.69", "2606:4700:4700::1111"   # public addresses


class Bench:
    def __init__(self, tmp, **settings):
        self.tmp = pathlib.Path(tmp)
        self.calls = self.tmp / "ufw.calls"
        fake = self.tmp / "ufw"
        fake.write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{self.calls}"\n[ -e "{self.tmp}/ufw.fail" ] && {{ echo "ERROR: simulated"; exit 1; }}\necho "Rules updated"\n')
        fake.chmod(0o755)
        defaults = {"dry_run": "no", "state": self.tmp / "state.json", "ufw": fake, "threshold": 3}
        defaults.update(settings)
        lines = []
        for key, value in defaults.items():
            lines += [f"{key} = {v}" for v in (value if isinstance(value, list) else [value])]
        self.conf = self.tmp / "blocklist.conf"
        self.conf.write_text("\n".join(lines) + "\n")

    def run(self, *arguments, stdin=None):
        return subprocess.run([sys.executable, TOOL, "--config", str(self.conf), *arguments], input=stdin, capture_output=True, text=True, timeout=30)

    def journal(self, records):
        """records: (seconds ago, source, kind)"""
        now = int(time.time())
        text = "".join(f"{now - ago}\t{source}\t40000\t80\t{kind}\t10\t-\t-\n" for ago, source, kind in records)
        result = self.run("--journal", "-", stdin=text)
        assert result.returncode == 0, result.stderr
        return result

    def ufw(self):
        return self.calls.read_text().splitlines() if self.calls.exists() else []

    def state(self, suffix=""):
        return json.loads((self.tmp / ("state.json" + suffix)).read_text())


def test_threshold_and_kinds(tmp):
    bench = Bench(tmp)
    bench.journal([(30, A, "http"), (20, A, "ssh"), (30, B, "silent"), (20, B, "silent"), (10, B, "silent"), (5, B, "http")])
    assert bench.ufw() == [], "two hits are below the threshold, and silent scans do not count by default"
    bench.journal([(1, A, "tcp")])
    assert bench.ufw() == [f"prepend deny from {A} comment sentinelpot"], "the third hit, in a later pass, completes the count"
    assert list(bench.state()["blocks"]) == [A]
    bench.journal([(0, A, "http")] * 5)
    assert len(bench.ufw()) == 1, "an existing block is not added twice"


def test_ratelimited_marker_blocks_at_once(tmp):
    bench = Bench(tmp)
    bench.journal([(5, C, "ratelimited")])
    assert bench.ufw() == [f"prepend deny from {C} comment sentinelpot"]


def test_protected_addresses_are_never_blocked(tmp):
    bench = Bench(tmp, allow=["151.101.0.0/16", "2606:4700::/32"], sensor="93.184.216.34")
    hostile = ["127.0.0.1", "10.1.2.3", "192.168.1.9", "100.64.0.7", "169.254.1.1", "::1", "fe80::1", "fd00::5", "0.0.0.0", "224.0.0.1",
               B, C, A, "::ffff:10.0.0.1", "not-an-ip", "1.2.3.4; reboot", "8.8.8.8/0", ""]
    bench.journal([(1, source, "ratelimited") for source in hostile])
    assert bench.ufw() == [], bench.ufw()


def test_old_and_future_records_are_ignored(tmp):
    bench = Bench(tmp, window_minutes=10)
    bench.journal([(3600, A, "ratelimited"), (-3600, B, "ratelimited")])
    assert bench.ufw() == []


def test_blocks_expire_and_can_be_removed(tmp):
    bench = Bench(tmp)
    bench.journal([(1, A, "ratelimited"), (1, B, "ratelimited")])
    listed = bench.run("--list")
    assert A in listed.stdout and B in listed.stdout and "until 20" in listed.stdout
    assert bench.run("--unblock", A).returncode == 0
    assert bench.run("--unblock", A).returncode == 1
    state = bench.state()
    assert list(state["blocks"]) == [B]
    state["blocks"][B] = int(time.time()) - 1
    (bench.tmp / "state.json").write_text(json.dumps(state))
    bench.journal([])
    assert bench.ufw()[-2:] == [f"delete deny from {A}", f"delete deny from {B}"] and bench.state()["blocks"] == {}


def test_cap_evicts_the_oldest(tmp):
    bench = Bench(tmp, max_blocks=2)
    for source in (A, B, "8.8.8.8"):
        bench.journal([(0, source, "ratelimited")])
        time.sleep(1.1)   # distinct expiry times
    assert sorted(bench.state()["blocks"]) == sorted([B, "8.8.8.8"])
    assert f"delete deny from {A}" in bench.ufw()


def test_burst_of_new_blocks_is_throttled(tmp):
    bench = Bench(tmp)
    result = bench.journal([(0, f"45.33.{i // 250}.{i % 250 + 1}", "ratelimited") for i in range(200)])
    assert len(bench.ufw()) == 30 and "holding further blocks back" in result.stderr


def test_dry_run_changes_nothing(tmp):
    bench = Bench(tmp, dry_run="yes")
    result = bench.journal([(1, A, "ratelimited")])
    assert bench.ufw() == [] and "dry-run: would run ufw prepend deny from " + A in result.stderr
    assert not (bench.tmp / "state.json").exists() and list(bench.state(".dry-run")["blocks"]) == [A]


def test_ufw_failure_is_not_recorded_as_a_block(tmp):
    bench = Bench(tmp)
    (bench.tmp / "ufw.fail").touch()
    result = bench.journal([(1, A, "ratelimited")])
    assert "failed" in result.stderr and bench.state()["blocks"] == {}


def test_a_ban_made_by_hand_is_never_adopted(tmp):
    bench = Bench(tmp)
    fake = bench.tmp / "ufw"
    fake.write_text(fake.read_text().replace("Rules updated", "Skipping inserting existing rule"))
    result = bench.journal([(1, A, "ratelimited")])
    assert "leaving that alone" in result.stderr and bench.state()["blocks"] == {}
    assert bench.run("--flush").returncode == 0 and not any("delete" in c for c in bench.ufw())


def test_commands_and_the_running_service_agree(tmp):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    bench = Bench(tmp, listen=f"127.0.0.1:{port}", sensor="127.0.0.1", threshold=1)
    daemon = subprocess.Popen([sys.executable, TOOL, "--config", str(bench.conf)], stderr=subprocess.DEVNULL)

    def hit(source, calls):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(b"<134>1 t h sentinelpot - - - " + json.dumps({"time": int(time.time()), "src": source, "kind": "http"}).encode(), ("127.0.0.1", port))
        for _ in range(30):
            if len(bench.ufw()) >= calls:
                break
            time.sleep(.1)
        time.sleep(.2)
    try:
        time.sleep(1)
        hit(A, 1)
        assert A in bench.run("--list").stdout, "a block is on disk at once, so a crash cannot orphan its rule"
        assert bench.run("--unblock", A).returncode == 0
        hit(B, 3)
        assert list(bench.state()["blocks"]) == [B], "the service must not resurrect what a command removed"
        hit(A, 4)
        assert sorted(bench.state()["blocks"]) == sorted([A, B]), "and can block it again"
        daemon.kill()
        daemon.wait()
        assert sorted(bench.state()["blocks"]) == sorted([A, B])
    finally:
        daemon.kill()
        daemon.wait()


def test_flush_removes_everything(tmp):
    bench = Bench(tmp)
    bench.journal([(1, A, "ratelimited"), (1, B, "ratelimited")])
    assert bench.run("--flush").returncode == 0 and bench.state()["blocks"] == {}
    assert sorted(bench.ufw()[-2:]) == sorted([f"delete deny from {A}", f"delete deny from {B}"])


def test_configuration_is_checked(tmp):
    bench = Bench(tmp)
    checked = bench.run("--check")
    assert checked.returncode == 0 and "dry_run = no" in checked.stdout and "no `allow` entries" in checked.stderr
    for bad in ("colour = blue", "allow = everyone", "threshold = 0", "dry_run = maybe", "listen = example.org:514", "block_kinds = http bogus", "words"):
        bench.conf.write_text(bad + "\n")
        result = bench.run("--check")
        assert result.returncode == 78 and "line 1" in result.stderr, (bad, result.stderr)
    bench.conf.write_text("")
    assert "dry_run = yes" in bench.run("--check").stdout, "dry run must be the default"
    refused = bench.run()
    assert refused.returncode == 78 and "`listen` is not set" in refused.stderr, "serving without a source is a configuration error"


def test_udp_only_accepts_configured_sensors(tmp):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    # 127.0.0.2 stands in for the sensor; 127.0.0.1 for anyone else on the network.
    bench = Bench(tmp, listen=f"127.0.0.1:{port}", sensor="127.0.0.2", threshold=2)
    daemon = subprocess.Popen([sys.executable, TOOL, "--config", str(bench.conf)], stderr=subprocess.PIPE, text=True)
    try:
        def message(source, kind="http"):
            body = json.dumps({"time": int(time.time()), "src": source, "src_port": 1, "dst_port": 80, "kind": kind, "bytes": 1, "detail": "", "user_agent": ""})
            return f"<134>1 2026-01-01T00:00:00Z host sentinelpot - - - {body}".encode()
        time.sleep(1)
        assert daemon.poll() is None, daemon.stderr.read()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stranger, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sensor:
            sensor.bind(("127.0.0.2", 0))
            for _ in range(5):
                stranger.sendto(message(B, "ratelimited"), ("127.0.0.1", port))
            for junk in (b"", b"\xff\xfe", b"<134>1 x - - - {not json", b"<134>1 x - - - [1,2]", b"A" * 4000):
                sensor.sendto(junk, ("127.0.0.1", port))
            sensor.sendto(message(A), ("127.0.0.1", port))
            time.sleep(.5)
            assert bench.ufw() == [], "one hit is below the threshold; strangers and junk are ignored"
            sensor.sendto(message(A), ("127.0.0.1", port))
            for _ in range(30):
                if bench.ufw():
                    break
                time.sleep(.1)
        assert bench.ufw() == [f"prepend deny from {A} comment sentinelpot"], bench.ufw()
    finally:
        daemon.terminate()
        daemon.wait(timeout=10)
        errors = daemon.stderr.read()
        daemon.stderr.close()
    assert "Traceback" not in errors, errors
    assert list(bench.state()["blocks"]) == [A], "state is saved on shutdown"


def test_signed_records_only(tmp):
    import hashlib, hmac
    key = b"s" * 48
    (pathlib.Path(tmp) / "forward.key").write_bytes(key + b"\n")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    bench = Bench(tmp, listen=f"127.0.0.1:{port}", sensor="127.0.0.1", threshold=1, key_file=pathlib.Path(tmp) / "forward.key")
    daemon = subprocess.Popen([sys.executable, TOOL, "--config", str(bench.conf)], stderr=subprocess.PIPE, text=True)

    def message(source, signing_key, age=0, kind="http"):
        body = json.dumps({"time": int(time.time()) - age, "src": source, "src_port": 1, "dst_port": 80, "kind": kind, "bytes": 1, "detail": "", "user_agent": ""}).encode()
        if signing_key is None:
            return b"<134>1 2026-01-01T00:00:00Z host sentinelpot - - - " + body
        mac = hmac.new(signing_key, body, hashlib.sha256).hexdigest().encode()
        return b'<134>1 2026-01-01T00:00:00Z host sentinelpot - - [sentinelpot@32473 mac="' + mac + b'"] ' + body

    try:
        time.sleep(1)
        assert daemon.poll() is None, daemon.stderr.read()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            target = ("127.0.0.1", port)
            sender.sendto(message(A, None), target)                       # unsigned
            sender.sendto(message(A, b"w" * 48), target)                  # wrong key
            sender.sendto(message(A, key).replace(A.encode(), b"8.8.4.4"), target)   # body altered after signing
            sender.sendto(message(A, key, age=3600), target)              # an old capture replayed
            sender.sendto(message(A, key)[:-5], target)                   # truncated
            time.sleep(.5)
            assert bench.ufw() == [], "forged, altered and stale records must not cause a block"
            genuine = message(B, key)
            for _ in range(3):
                sender.sendto(genuine, target)                            # the same datagram replayed
            for _ in range(30):
                if bench.ufw():
                    break
                time.sleep(.1)
            time.sleep(.3)
        assert bench.ufw() == [f"prepend deny from {B} comment sentinelpot"], bench.ufw()
    finally:
        daemon.terminate()
        daemon.wait(timeout=10)
        errors = daemon.stderr.read()
        daemon.stderr.close()
    assert "signed records only" in errors and "Traceback" not in errors, errors


def test_replayed_signed_record_counts_once(tmp):
    import hashlib, hmac
    key = b"r" * 32
    (pathlib.Path(tmp) / "forward.key").write_bytes(key)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    bench = Bench(tmp, listen=f"127.0.0.1:{port}", sensor="127.0.0.1", threshold=3, key_file=pathlib.Path(tmp) / "forward.key")
    daemon = subprocess.Popen([sys.executable, TOOL, "--config", str(bench.conf)], stderr=subprocess.PIPE, text=True)
    try:
        time.sleep(1)
        body = json.dumps({"time": int(time.time()), "src": A, "src_port": 7, "dst_port": 80, "kind": "http", "bytes": 1, "detail": "", "user_agent": ""}).encode()
        datagram = b'<134>1 t host sentinelpot - - [sentinelpot@32473 mac="' + hmac.new(key, body, hashlib.sha256).hexdigest().encode() + b'"] ' + body
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            for _ in range(20):
                sender.sendto(datagram, ("127.0.0.1", port))
        time.sleep(1)
        assert bench.ufw() == [], "one genuine record replayed twenty times is still one record, below a threshold of three"
    finally:
        daemon.terminate()
        daemon.wait(timeout=10)
        daemon.stderr.close()


def test_key_file_is_validated(tmp):
    bench = Bench(tmp, key_file=pathlib.Path(tmp) / "missing.key")
    assert bench.run("--check").returncode == 78
    (pathlib.Path(tmp) / "missing.key").write_text("short")
    assert "32 to 4096" in bench.run("--check").stderr


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for test in tests:
        print(test.__name__, flush=True)
        with tempfile.TemporaryDirectory() as tmp:
            test(tmp)
    print(f"blocklist tests passed ({len(tests)})")
