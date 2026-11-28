#!/usr/bin/env python3
"""Exercise the observer and offline status command on loopback."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time


LOOPBACK = "127.0.0.1"
JOURNAL_LIMIT = 8 * 1024 * 1024


@contextmanager
def observer(log):
    with socket.socket() as listener:
        listener.bind((LOOPBACK, 0))
        address = listener.getsockname()
    with log.with_suffix(".health").open("w") as health, subprocess.Popen(
        ["target/release/observer", f"{LOOPBACK}:{address[1]}", str(log)], stderr=health
    ) as proc:
        try:
            deadline = time.monotonic() + 5
            while proc.poll() is None and time.monotonic() < deadline:
                try:
                    with socket.create_connection(address, timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                raise RuntimeError(f"observer failed to start (exit status {proc.poll()})")
            yield address
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def request_http(address, timeout=2):
    with socket.create_connection(address, timeout=timeout) as client:
        client.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        with client.makefile("rb") as response:
            assert response.read().startswith(b"HTTP/1.1 404 ")


def check_records(log):
    with observer(log) as address:
        with socket.create_connection(address, timeout=2) as client:
            client.sendall(b"OPTI")
            time.sleep(0.1)
            client.sendall(b"ONS / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            with client.makefile("rb") as response:
                assert response.read().startswith(b"HTTP/1.1 404 ")
        with socket.create_connection(address, timeout=2) as client:
            client.sendall(b"test")
            assert client.recv(1024) == b""
        # Closing the TCP session and flushing the journal are separate operations.
        deadline = time.monotonic() + 2
        while True:
            counts = json.loads(subprocess.check_output(["target/release/status", str(log)]))
            if counts == {"http": 1, "tcp": 1, "invalid": 0}:
                break
            assert time.monotonic() < deadline, counts
            time.sleep(0.02)
        for record in log.read_bytes().splitlines():
            stamp, kind = record.split(b" ")
            assert stamp.isdigit() and kind in (b"http", b"tcp"), record


def check_rotation(log, previous):
    marker = b"1234567890 tcp\n"
    with log.open("wb") as seed:
        seed.seek(JOURNAL_LIMIT - len(marker))
        seed.write(marker)
    with observer(log) as address:
        request_http(address)
        assert previous.stat().st_size == JOURNAL_LIMIT
        with previous.open("rb") as rotated:
            rotated.seek(-len(marker), 2)
            assert rotated.read() == marker
        assert log.read_bytes().endswith(b" http\n")


def check_overload(root):
    log = root / "overload.log"
    with observer(log) as address, ExitStack() as clients:
        for _ in range(128):
            clients.enter_context(socket.create_connection(address, timeout=2))
        # Idle connections expire after five seconds and free slots for queued clients.
        started = time.monotonic()
        request_http(address, timeout=8)
        assert time.monotonic() - started >= 1, "request bypassed the session limit"

        # Verify the observer recovers and records concurrent requests after saturation.
        with ThreadPoolExecutor(max_workers=16) as workers:
            list(workers.map(lambda _: request_http(address), range(256)))
        assert len(log.read_bytes().splitlines()) == 257

        deadline = time.monotonic() + 7
        while True:
            lines = log.with_suffix(".health").read_text().splitlines()
            if lines and lines[-1].startswith("observer_health "):
                counts = dict(field.split("=") for field in lines[-1].split()[1:])
                if int(counts["observed"]) == 257:
                    assert int(counts["timed_out"]) == 128, counts
                    assert int(counts["closed_without_data"]) == 129, counts
                    assert int(counts["capacity_ms"]) > 0, counts
                    assert int(counts["accepted"]) == 386, counts
                    break
            assert time.monotonic() < deadline, lines
            time.sleep(0.05)


def check_journal_failure(root):
    result = subprocess.run(
        ["target/release/observer", f"{LOOPBACK}:0", str(root / "missing" / "events.log")],
        capture_output=True, text=True, timeout=2,
    )
    assert result.returncode != 0
    assert "observer_journal_error " in result.stderr, result.stderr



with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    check_records(root / "records.previous")
    check_rotation(root / "rotation.log", root / "rotation.previous")
    check_rotation(root / "rotation-special.previous", root / "rotation-special.previous.previous")
    check_overload(root)
    check_journal_failure(root)
    print("observer smoke tests passed (metadata, rotation, overload, health, journal errors)")
