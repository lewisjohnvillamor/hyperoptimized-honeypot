#!/usr/bin/env python3
"""Loopback-only integration test."""
import pathlib
import socket
import subprocess
import tempfile
import time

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
        records = log.read_text().splitlines()
        assert any(x.endswith(" http") for x in records)
        assert any(x.endswith(" tcp") for x in records)
        print("observer smoke test passed")
    finally:
        proc.terminate()
        proc.wait(timeout=5)
