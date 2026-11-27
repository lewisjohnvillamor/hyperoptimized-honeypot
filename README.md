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

The observer uses bounded poll-based sessions, a fixed scratch buffer, five-second deadlines and a two-file rotating metadata journal. It does not retain credentials or payloads, and does not execute requests. The separate sentinelpot-uring binary is an experimental connection-counting sensor, not an application protocol engine.

The systemd example binds to loopback intentionally. Before any public deployment, review isolation, outbound firewall policy, resource limits, privacy requirements and hosting terms. Do not deploy alongside production workloads.

## Validation still required
Compile and test both binaries, test journal rotation and overload behavior, measure RSS and CPU on a dedicated test VPS. No throughput claims have been validated. Full protocol simulation, unified io_uring application backend, dashboard and epoll backend remain unimplemented.
