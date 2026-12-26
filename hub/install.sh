#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Install sentinelpot-hub on the server that will run the console.
#   sudo ./install.sh        installs; starts nothing
set -eu
cd "$(dirname "$0")"
command -v python3 >/dev/null || { echo "python3 not found" >&2; exit 1; }
D="${DESTDIR:-}"
install -d -m 0755 "$D/usr/local/sbin" "$D/etc/sentinelpot-hub" "$D/etc/systemd/system"
install -m 0755 sentinelpot-hub "$D/usr/local/sbin/sentinelpot-hub"
install -m 0644 sentinelpot-hub.service "$D/etc/systemd/system/sentinelpot-hub.service"
[ -e "$D/etc/sentinelpot-hub/hub.conf" ] || install -m 0600 hub.conf "$D/etc/sentinelpot-hub/hub.conf"
if [ -z "$D" ]; then
    id sentinelpot-hub >/dev/null 2>&1 || useradd --system --home-dir /var/lib/sentinelpot-hub --shell /usr/sbin/nologin sentinelpot-hub
    install -d -m 0700 -o sentinelpot-hub -g sentinelpot-hub /var/lib/sentinelpot-hub
    if [ -d /run/systemd/system ]; then systemctl daemon-reload; fi
fi
echo "Installed. Next: hub/README.md, step 2."
