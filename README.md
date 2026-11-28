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
