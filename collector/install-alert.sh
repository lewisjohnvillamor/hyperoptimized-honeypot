#!/bin/sh
# Install or remove sentinelpot-alert on the machine that should raise alerts.
#
#   sudo ./install-alert.sh              install; nothing is started
#   sudo ./install-alert.sh --uninstall  remove the tool and its unit
#
# Needs only python3.
set -eu
cd "$(dirname "$0")"

DESTDIR="${DESTDIR:-}"
BIN="$DESTDIR/usr/local/sbin/sentinelpot-alert"
ETC="$DESTDIR/etc/sentinelpot"
UNIT="$DESTDIR/etc/systemd/system/sentinelpot-alert.service"
have_systemd() { [ -z "$DESTDIR" ] && [ -d /run/systemd/system ]; }

case "${1:-install}" in
--uninstall)
    if have_systemd; then systemctl disable --now sentinelpot-alert.service 2>/dev/null || true; fi
    rm -f "$BIN" "$(dirname "$BIN")/sentinelpot-decoy" "$UNIT"
    if have_systemd; then systemctl daemon-reload; fi
    echo "Removed. Kept $ETC/alert.conf."
    exit 0 ;;
install) ;;
*) echo "usage: $0 [--uninstall]" >&2; exit 2 ;;
esac

command -v python3 >/dev/null || { echo "python3 not found" >&2; exit 1; }
install -d -m 0755 "$(dirname "$BIN")" "$ETC" "$(dirname "$UNIT")"
install -m 0755 sentinelpot-alert "$BIN"
install -m 0755 sentinelpot-decoy "$(dirname "$BIN")/sentinelpot-decoy"
install -m 0644 sentinelpot-alert.service "$UNIT"
if [ -e "$ETC/alert.conf" ]; then echo "Keeping existing $ETC/alert.conf"; else install -m 0600 alert.conf "$ETC/alert.conf"; fi
# The unit always loads these files; they stay empty until you paste a secret into them.
for key in forward.key hub.key; do if [ ! -e "$ETC/$key" ]; then (umask 077; : > "$ETC/$key"); fi; done
if have_systemd; then systemctl daemon-reload; fi

cat <<TEXT

Installed; nothing is running yet.

  1. Edit    $ETC/alert.conf        (set webhook or command, and sensor)
  2. Check   sudo sentinelpot-alert --check
  3. Try     sudo sentinelpot-alert --test       (a test alert should arrive)
  4. Start   systemctl enable --now sentinelpot-alert
  5. Watch   journalctl -fu sentinelpot-alert

Full guide: docs/INTERNAL.md
TEXT
