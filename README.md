# Hyperoptimized Honeypot

Experimental defensive network observation project. Not a production-ready honeypot.

## Build
```sh
cargo build --release
cargo test
```

## Local testing
```sh
./target/release/observer 127.0.0.1:8089 ./events.log
curl -i http://127.0.0.1:8089/
```

The observer is a single-threaded epoll loop with fixed memory: a 4,096-entry session table (clamped to the descriptor limit), one shared scratch buffer, five-second deadlines and a two-file rotating metadata journal. Nothing is allocated per connection. When the table is full the oldest session is evicted, so silent connections cannot stop new ones from being observed. It does not retain credentials or payloads, and does not execute requests. The separate sentinelpot-uring binary is an experimental connection-counting sensor, not an application protocol engine.

The systemd example binds to loopback intentionally. Before any public deployment, review isolation, outbound firewall policy, resource limits, privacy requirements and hosting terms. Do not deploy alongside production workloads.

## Benchmark
```sh
(cd bench/loadgen && cargo build --release)
(cd bench/baselines/rust_threads && cargo build --release)
(cd bench/baselines/go_nethttp && go build -o baseline-go .)
python3 bench/run.py            # OPENCANARY_VENV=/path/to/venv adds OpenCanary
```

One short-lived connection per request, loopback, 4 vCPUs shared between client and server, 5 s per cell. Each baseline does the same job (read, classify, append a journal line, answer 404, close) with its stock tooling.

| 128 concurrent HTTP clients | req/s | p99 ms | server CPU µs/req | peak RSS MB |
|---|--:|--:|--:|--:|
| observer | 67,318 | 3.3 | 14.4 | 2.1 |
| Go net/http | 40,308 | 9.9 | 48.5 | 15.8 |
| Rust std, thread per connection | 12,110 | 15.2 | 169.7 | 2.8 |
| Python asyncio | 11,845 | 17.3 | 83.1 | 20.7 |
| OpenCanary 0.9 HTTP module | 6,914 | 23.5 | 139.2 | 66.1 |

| 64 HTTP clients while idle connections are held open | 1,000 idle: req/s | 8,000 idle: req/s | 8,000 idle: peak RSS MB |
|---|--:|--:|--:|
| observer | 68,250 | 42,692 | 2.3 |
| Go net/http | 46,779 | 45,083 | 210.1 |
| Rust std, thread per connection | 10,883 | 11,193 | 13.4 |
| Python asyncio | 12,449 | 10,874 | 77.2 |
| OpenCanary 0.9 HTTP module | 5,667 | 5,740 | 79.5 |

How to read this:
- These are loopback numbers with the load generator competing for the same cores. They rank the servers; they are not capacity figures for a real host. CPU per request is the column that transfers best.
- 8,000 idle connections exceed the session table, so the observer keeps evicting and the client keeps reconnecting. Its throughput drops below Go's there; Go holds every connection instead and pays for it in memory.
- OpenCanary logs far more per request (addresses, headers, credentials) than the observer's two-field record. The comparison shows cost per connection, not equivalent functionality.
- Under load the observer makes four syscalls per connection (accept4, recv, send, close) and spends about 98% of its CPU inside the kernel's TCP stack. Syscall entry is roughly 2% of the per-request cost, so an io_uring backend would not change these numbers materially and is not planned.

## Known limits
- One thread. Not measured on a real NIC, under real scan traffic, or on a dedicated VPS.
- The journal records only a timestamp and `http`/`tcp`. Connections that never send a byte are dropped at the deadline without a record, and no peer address is kept.
- Full protocol simulation and a dashboard remain unimplemented.
