#!/bin/sh
# Install or remove the sentinelpot observer.
#
#   sudo ./install.sh              build if needed, install, leave the service stopped
#   sudo ./install.sh --start      same, then enable and start the service
#   sudo ./install.sh --uninstall  remove everything except the journal
#
# Uses a prebuilt ./observer and ./observer-status next to this script when
# present (copy those three files to a server that has no Rust toolchain);
# otherwise builds with cargo. Set DESTDIR to stage into a directory.
set -eu
cd "$(dirname "$0")"

DESTDIR="${DESTDIR:-}"
BIN="$DESTDIR/usr/local/bin"
ETC="$DESTDIR/etc/sentinelpot"
UNIT="$DESTDIR/etc/systemd/system/observer.service"
action="${1:-install}"

have_systemd() { [ -z "$DESTDIR" ] && [ -d /run/systemd/system ]; }

case "$action" in
--uninstall)
    if have_systemd; then systemctl disable --now observer.service 2>/dev/null || true; fi
    rm -f "$BIN/observer" "$BIN/observer-status" "$UNIT"
    if have_systemd; then systemctl daemon-reload; fi
    echo "Removed binaries and unit. Kept $ETC and /var/lib/sentinelpot; delete them by hand if unwanted."
    exit 0 ;;
install|--start) ;;
*) echo "usage: $0 [--start|--uninstall]" >&2; exit 2 ;;
esac

if [ -x ./observer ] && [ -x ./observer-status ]; then
    observer=./observer status=./observer-status
else
    command -v cargo >/dev/null || { echo "cargo not found: install Rust, or copy prebuilt observer and observer-status next to this script" >&2; exit 1; }
    cargo build --release --locked --bin observer --bin status
    observer=target/release/observer status=target/release/status
fi

install -d -m 0755 "$BIN" "$ETC" "$(dirname "$UNIT")"
install -m 0755 "$observer" "$BIN/observer"
install -m 0755 "$status" "$BIN/observer-status"
install -m 0644 deploy/observer.service "$UNIT"
if [ -e "$ETC/observer.conf" ]; then
    echo "Keeping existing $ETC/observer.conf"
else
    install -m 0644 deploy/observer.conf "$ETC/observer.conf"
fi
"$BIN/observer" --check --config "$ETC/observer.conf" >/dev/null

if have_systemd; then
    systemctl daemon-reload
    if [ "$action" = --start ]; then
        systemctl enable --now observer.service
        systemctl --no-pager --lines=5 status observer.service || true
    fi
fi

cat <<TEXT

Installed. The default configuration listens on 127.0.0.1:8089 only.

  1. Edit    $ETC/observer.conf
  2. Check   observer --check --config /etc/sentinelpot/observer.conf
  3. Start   systemctl enable --now observer     (restart after each edit)
  4. Look    observer-status /var/lib/sentinelpot/events.log     (as root)
             journalctl -u observer
TEXT
