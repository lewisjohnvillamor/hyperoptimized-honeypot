# Benchmarks

`run.py` starts each server on a free loopback port, drives it with `loadgen`, and reports throughput, latency, server CPU time per completed request (from `/proc/<pid>/stat`) and peak RSS.

- `loadgen/` — std-only load generator; one connection per request, optional pool of silent held connections.
- `baselines/` — the same job written with stock tooling: Rust thread-per-connection, Go `net/http`, Python `asyncio`.
- OpenCanary is included when `OPENCANARY_VENV` points at a venv with `pip install opencanary`.

`go net/http` and OpenCanary's HTTP module do not answer non-HTTP input, so their `tcp` rows are not comparable.
