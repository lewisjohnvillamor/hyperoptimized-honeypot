#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
cargo build --locked --release --bins
cargo test --locked
python3 tests/observer_smoke.py
install -d -m 0755 "${DESTDIR:-}/usr/local/bin"
install -m 0755 target/release/observer "${DESTDIR:-}/usr/local/bin/observer"
install -m 0755 target/release/status "${DESTDIR:-}/usr/local/bin/observer-status"
install -d -m 0755 "${DESTDIR:-}/etc/systemd/system"
install -m 0644 deploy/observer.service "${DESTDIR:-}/etc/systemd/system/observer.service"
printf '%s\n' 'Installed loopback service. Review configuration before enabling it.'
