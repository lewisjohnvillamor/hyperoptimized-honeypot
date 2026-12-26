#!/bin/sh
# Install or remove the sentinelpot observer.
#
#   sudo ./install.sh              build if needed, install, leave the service stopped
#   sudo ./install.sh --start      same, then enable and start the service
#   sudo ./install.sh --uninstall  remove everything except the journal
#
# Uses a prebuilt ./observer and ./observer-status next to this script when
# present (for servers without a Rust toolchain); otherwise builds with cargo,
# or uses an existing target/release build when cargo is not on the path, as
# under sudo. Set DESTDIR to stage into a directory.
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
    rm -f "$BIN/observer" "$BIN/observer-status" "$DESTDIR/usr/local/sbin/sentinelpot-setup" "$UNIT"
    if have_systemd; then systemctl daemon-reload; fi
    echo "Removed binaries and unit. Kept $ETC and /var/lib/sentinelpot; delete them by hand if unwanted."
    exit 0 ;;
install|--start) ;;
*) echo "usage: $0 [--start|--uninstall]" >&2; exit 2 ;;
esac

if [ -x ./observer ] && [ -x ./observer-status ]; then
    observer=./observer status=./observer-status
elif command -v cargo >/dev/null; then
    cargo build --release --locked --bin observer --bin status
    observer=target/release/observer status=target/release/status
elif [ -x target/release/observer ] && [ -x target/release/status ]; then
    # Typical under sudo: built as an ordinary user, and root has no cargo on its path.
    observer=target/release/observer status=target/release/status
else
    echo "nothing to install: run 'cargo build --release --locked --bin observer --bin status' first," >&2
    echo "or copy prebuilt observer and observer-status next to this script" >&2
    exit 1
fi

install -d -m 0755 "$BIN" "$ETC" "$(dirname "$UNIT")"
install -m 0755 "$observer" "$BIN/observer"
install -m 0755 "$status" "$BIN/observer-status"
install -d -m 0755 "$DESTDIR/usr/local/sbin"
install -m 0755 deploy/sentinelpot-setup "$DESTDIR/usr/local/sbin/sentinelpot-setup"
install -m 0644 deploy/observer.service "$UNIT"
if [ -e "$ETC/observer.conf" ]; then
    echo "Keeping existing $ETC/observer.conf"
else
    install -m 0644 deploy/observer.conf "$ETC/observer.conf"
fi
# Secret for signing forwarded records. Always present so the unit can load it;
# unused until forward_key_file is set in the configuration.
if [ ! -s "$ETC/forward.key" ]; then
    (umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$ETC/forward.key")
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

Easiest: answer a few questions with   sudo sentinelpot-setup
Or by hand:

  1. Edit    $ETC/observer.conf
  2. Check   observer --check --config /etc/sentinelpot/observer.conf
  3. Start   systemctl enable --now observer     (restart after each edit)
  4. Look    observer-status /var/lib/sentinelpot/events.log     (as root)
             journalctl -u observer
TEXT
