#!/usr/bin/env python3
"""Loopback-only checks: journal rotation, overload, idle deadline, restart, status and report tools."""
import json
import pathlib
import socket
import subprocess
import sys
import tempfile
import time

LIMIT = 8 * 1024 * 1024
MAX = 128


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start(port, log):
    proc = subprocess.Popen(["target/release/observer", f"127.0.0.1:{port}", str(log)])
    for _ in range(50):
        if proc.poll() is not None:
            raise RuntimeError("observer exited")
        try:
            socket.create_connection(("127.0.0.1", port), timeout=.2).close()
            return proc
        except OSError:
            time.sleep(.1)
    proc.kill()
    raise RuntimeError("observer not ready")


def stop(proc):
    proc.terminate()
    proc.wait(timeout=5)


def http(port):
    with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
        s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        data = b""
        while chunk := s.recv(1024):
            data += chunk
        return data


def tcp(port):
    with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
        s.sendall(b"\x16\x03\x01junk")
        assert s.recv(1024) == b""


def status(log):
    return json.loads(subprocess.check_output(["target/release/status", str(log)]))


def test_rotation(d):
    log = d / "rot.log"
    line = b"1700000000 tcp\n"
    filler = LIMIT // len(line) - 2
    log.write_bytes(line * filler)
    port = free_port()
    proc = start(port, log)
    try:
        for _ in range(10):
            assert http(port).startswith(b"HTTP/1.1 404")
    finally:
        stop(proc)
    prev = log.with_suffix(".previous")
    assert prev.exists(), "journal did not rotate"
    assert prev.stat().st_size <= LIMIT and log.stat().st_size <= LIMIT
    counts = status(log)
    assert counts == {"http": 10, "tcp": filler, "invalid": 0}, counts
    # A second rotation replaces the previous file, so retention stays at two files.
    log.write_bytes(line * filler)
    proc = start(port, log)
    try:
        for _ in range(10):
            tcp(port)
    finally:
        stop(proc)
    assert sorted(p.name for p in d.iterdir() if p.name.startswith("rot")) == ["rot.log", "rot.previous"]
    assert prev.stat().st_size <= LIMIT and log.stat().st_size <= LIMIT


def test_overload_and_deadline(d):
    log = d / "load.log"
    port = free_port()
    proc = start(port, log)
    try:
        t0 = time.monotonic()
        idle = [socket.create_connection(("127.0.0.1", port), timeout=3) for _ in range(MAX + 60)]
        time.sleep(.3)
        fds = len(list(pathlib.Path(f"/proc/{proc.pid}/fd").iterdir()))
        assert fds <= MAX + 8, f"session cap exceeded: {fds} descriptors"
        # Silent peers are dropped at the five-second deadline, then the backlog drains.
        for s in idle:
            s.settimeout(15)
            assert s.recv(16) == b""
            s.close()
        elapsed = time.monotonic() - t0
        assert 4.5 <= elapsed <= 14, f"idle sessions closed after {elapsed:.1f}s"
        assert proc.poll() is None, "observer died under overload"
        assert http(port).startswith(b"HTTP/1.1 404")
        # Burst of short sessions: every one answered and every one recorded.
        for _ in range(500):
            assert http(port).startswith(b"HTTP/1.1 404")
            tcp(port)
        rss_kb = int(next(l for l in pathlib.Path(f"/proc/{proc.pid}/status").read_text().splitlines() if l.startswith("VmRSS")).split()[1])
        assert rss_kb < 16 * 1024, f"RSS {rss_kb} kB"
    finally:
        stop(proc)
    assert status(log) == {"http": 501, "tcp": 500, "invalid": 0}, status(log)
    # Restart appends to the same journal.
    proc = start(port, log)
    try:
        http(port)
    finally:
        stop(proc)
    assert status(log)["http"] == 502
    out = d / "report.html"
    subprocess.check_call([sys.executable, "tools/report.py", str(log), str(out)])
    page = out.read_text()
    assert "<th>http</th><td>502</td>" in page and "<th>tcp</th><td>500</td>" in page
    print(f"rss_kb={rss_kb}")


with tempfile.TemporaryDirectory() as tmp:
    d = pathlib.Path(tmp)
    test_rotation(d)
    print("rotation ok")
    test_overload_and_deadline(d)
    print("overload, deadline, restart, status and report ok")
