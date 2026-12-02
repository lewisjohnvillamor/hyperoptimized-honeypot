#!/bin/sh
# Install or remove sentinelpot-blocklist on a server protected by ufw.
#
#   sudo ./install.sh              install; nothing is started and dry-run is on
#   sudo ./install.sh --uninstall  remove this tool's ufw rules, then its files
#
# Needs python3 and ufw, both already present on any server that uses ufw.
set -eu
cd "$(dirname "$0")"

DESTDIR="${DESTDIR:-}"
BIN="$DESTDIR/usr/local/sbin/sentinelpot-blocklist"
CONF="$DESTDIR/etc/sentinelpot/blocklist.conf"
UNIT="$DESTDIR/etc/systemd/system/sentinelpot-blocklist.service"
have_systemd() { [ -z "$DESTDIR" ] && [ -d /run/systemd/system ]; }

case "${1:-install}" in
--uninstall)
    if have_systemd; then systemctl disable --now sentinelpot-blocklist.service 2>/dev/null || true; fi
    if [ -x "$BIN" ] && [ -e "$CONF" ]; then
        "$BIN" --config "$CONF" --flush || { echo "could not remove every ufw rule; fix that first (see 'ufw status'), then rerun" >&2; exit 1; }
    fi
    rm -f "$BIN" "$UNIT"
    if have_systemd; then systemctl daemon-reload; fi
    echo "Removed. Kept $CONF and /var/lib/sentinelpot-blocklist."
    exit 0 ;;
install) ;;
*) echo "usage: $0 [--uninstall]" >&2; exit 2 ;;
esac

command -v python3 >/dev/null || { echo "python3 not found" >&2; exit 1; }
if [ -z "$DESTDIR" ]; then command -v ufw >/dev/null || { echo "ufw not found: this tool only manages ufw" >&2; exit 1; }; fi

install -d -m 0755 "$(dirname "$BIN")" "$(dirname "$CONF")" "$(dirname "$UNIT")"
install -m 0755 sentinelpot-blocklist "$BIN"
install -m 0644 sentinelpot-blocklist.service "$UNIT"
if [ -e "$CONF" ]; then echo "Keeping existing $CONF"; else install -m 0644 blocklist.conf "$CONF"; fi
"$BIN" --config "$CONF" --check >/dev/null
if have_systemd; then systemctl daemon-reload; fi

cat <<TEXT

Installed in dry-run mode; nothing is running and ufw is untouched.

  1. Edit    $CONF   (add your own addresses under 'allow' first)
  2. Check   sentinelpot-blocklist --check
  3. Start   systemctl enable --now sentinelpot-blocklist
  4. Watch   journalctl -fu sentinelpot-blocklist     ("dry-run: would run ufw ...")
  5. Go live set 'dry_run = no', then systemctl restart sentinelpot-blocklist

Full guide: docs/BLOCKLIST.md
TEXT
