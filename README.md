# Hyperoptimized Honeypot

Experimental defensive network observation project. Not a production-ready honeypot.

## Build
```sh
cargo build --locked --release --bins
cargo test --locked
python3 tests/observer_smoke.py
```

## Local testing
```sh
./target/release/observer 127.0.0.1:8089 ./events.log
curl -i http://127.0.0.1:8089/
```

The observer uses bounded poll-based sessions, a fixed scratch buffer, five-second deadlines and a two-file rotating metadata journal. It does not retain credentials or payloads, and does not execute requests. The separate sentinelpot-uring binary is an experimental connection-counting sensor, not an application protocol engine.

The systemd example binds to loopback intentionally. Before any public deployment, review isolation, outbound firewall policy, resource limits, privacy requirements and hosting terms. Do not deploy alongside production workloads.

## Detection and fingerprinting

A client can recognize the observer by probing its fixed HTTP response and
connection behavior. The source also exposes its limits and recognition rules.
Keep deployment addresses, placement, and alert routing in operator
configuration. Treat traffic to an unused decoy endpoint as a signal and
measure how consistently the observer records it.

The observer recognizes common HTTP method prefixes across TCP reads. Its
HTTP journal category indicates a recognized prefix and does not validate the
full request.

## Validation

The loopback smoke tests cover HTTP and TCP classification, split HTTP method prefixes, metadata-only
journaling, rotation at 8 MiB, and recovery when all 128 session slots are
occupied. CI also checks the connection-counting sensor on Linux with
`io_uring` enabled.

CPU, RSS, and throughput still need to be measured on a dedicated test host.
The observer and the `io_uring` sensor are separate experimental binaries.
Full protocol simulation, a unified application backend, a live dashboard, and
an epoll backend remain unimplemented.

## Self-hosting and health

The example systemd unit listens on loopback. For a decoy reachable across your
network, run it in a disposable VM on an isolated subnet and explicitly bind
to the intended interface. Allow inbound TCP only to the decoy port, keep
administration on a private management network, and block new outbound
connections from the decoy. Keep the service's unprivileged account and
resource limits.

The observer emits an `observer_health` line to stderr every five seconds,
including while idle. Under systemd, read it with
`journalctl -u observer.service`. Counters reset on restart. They report
accepted connections, observations, sessions closed without reading any data,
session deadlines, active sessions, and time spent waiting in poll at the
session limit. A timeout may also count as a session closed without data.
Connections dropped before the process accepts them are outside these counters.

An `observer_journal_error` line identifies a journal failure and the process
exits so systemd can restart it. Configure an external monitor to alert on
those errors, restarts, and missing health lines. From a controlled host on
the intended network, send a periodic benign HTTP request and verify that
it produces a journal record and reaches the alert collector. Keep its
source and schedule in deployment configuration.
