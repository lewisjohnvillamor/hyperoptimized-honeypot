#!/usr/bin/env python3
"""Loopback-only integration test."""
import pathlib
import resource
import socket
import subprocess
import tempfile
import time

soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
want = 16384 if hard == resource.RLIM_INFINITY else min(16384, hard)
resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, want), hard))

with tempfile.TemporaryDirectory() as d:
    log = pathlib.Path(d) / "events.log"
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen(["target/release/observer", f"127.0.0.1:{port}", str(log)])
    try:
        for _ in range(50):
            if proc.poll() is not None:
                raise RuntimeError("observer exited")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=.2):
                    pass
                break
            except OSError:
                time.sleep(.1)
        else:
            raise RuntimeError("observer not ready")
        with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            assert s.recv(1024).startswith(b"HTTP/1.1 404")
        with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
            s.sendall(b"test")
            assert s.recv(1024) == b""
        # A request larger than one read must still get its answer, not a reset.
        with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
            s.sendall(b"POST /upload HTTP/1.1\r\nHost: localhost\r\nX-Pad: " + b"a" * 8000 + b"\r\n\r\n")
            assert s.recv(1024).startswith(b"HTTP/1.1 404")
        # Silent connections beyond the session bound must not blind the observer.
        idle = []
        try:
            for _ in range(5000):
                idle.append(socket.create_connection(("127.0.0.1", port), timeout=2))
            started = time.monotonic()
            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.sendall(b"GET /flooded HTTP/1.1\r\nHost: localhost\r\n\r\n")
                assert s.recv(1024).startswith(b"HTTP/1.1 404")
            assert time.monotonic() - started < 1, "observer stalled behind idle connections"
        finally:
            for c in idle:
                c.close()
        # A silent connection is dropped at the five-second deadline.
        with socket.create_connection(("127.0.0.1", port), timeout=8) as s:
            started = time.monotonic()
            assert s.recv(1024) == b""
            assert 4 < time.monotonic() - started < 7
        records = log.read_text().splitlines()
        assert any(x.endswith(" http") for x in records)
        assert any(x.endswith(" tcp") for x in records)
        assert all(len(x.split()) == 2 and x.split()[0].isdigit() and x.split()[1] in ("http", "tcp") for x in records)
        assert sum(x.endswith(" http") for x in records) == 3
        print("observer smoke test passed")
    finally:
        proc.terminate()
        proc.wait(timeout=5)
