#!/bin/bash
# Install, exercise and remove the Debian packages in dist/. Run as root on a
# disposable Debian or Ubuntu machine (CI runner, VM, container): it installs
# packages system-wide and binds ports 21 and 445 on loopback.
#
#   sudo tests/deb_test.sh
#
# When systemd is running, the services are also started and checked live:
# sandboxing, privilege drop, low-port binding, signed forwarding from the
# sensor to sentinelpot-alert, and a webhook delivery.
set -euo pipefail
cd "$(dirname "$0")/.."

arch="$(dpkg --print-architecture)"
sensor="$(ls dist/sentinelpot_*_"$arch".deb)"
alert="$(ls dist/sentinelpot-alert_*_all.deb)"
blocklist="$(ls dist/sentinelpot-blocklist_*_all.deb)"
hub="$(ls dist/sentinelpot-hub_*_all.deb)"
live=false
[ -d /run/systemd/system ] && live=true
step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
on_error() {
    echo "---- diagnostics" >&2
    if $live; then
        for unit in observer sentinelpot-alert sentinelpot-blocklist sentinelpot-hub; do
            systemctl --no-pager status "$unit" 2>&1 | head -15 >&2 || true
            journalctl --no-pager -u "$unit" -n 30 2>&1 >&2 || true
        done
    fi
}
trap on_error ERR
apt_install() { DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$@" >/dev/null; }
apt_purge() { DEBIAN_FRONTEND=noninteractive apt-get purge -y -q "$@" >/dev/null; }

step "install all with apt, which resolves their dependencies"
apt_install "./$sensor" "./$alert" "./$blocklist" "./$hub"
for f in /usr/bin/observer /usr/bin/observer-status /usr/sbin/sentinelpot-alert /usr/sbin/sentinelpot-blocklist \
         /usr/lib/systemd/system/observer.service /usr/lib/systemd/system/sentinelpot-alert.service \
         /usr/lib/systemd/system/sentinelpot-blocklist.service /etc/sentinelpot/observer.conf; do
    [ -e "$f" ] || fail "missing $f"
done
key="$(cat /etc/sentinelpot/forward.key)"
[[ "$key" =~ ^[0-9a-f]{64}$ ]] || fail "forward.key is not 64 hex digits"
[ "$(stat -c %a /etc/sentinelpot/forward.key)" = 600 ] || fail "forward.key must be 0600"
[ "$(stat -c %a /etc/sentinelpot/alert.conf)" = 600 ] || fail "alert.conf must be 0600"
observer --version
observer --check --config /etc/sentinelpot/observer.conf >/dev/null
sentinelpot-blocklist --check >/dev/null 2>&1
head -1 /usr/sbin/sentinelpot-alert | grep -qx '#!/usr/bin/python3' || fail "collector shebang"
for unit in observer sentinelpot-alert sentinelpot-blocklist sentinelpot-hub; do
    out="$(systemd-analyze verify "/usr/lib/systemd/system/$unit.service" 2>&1 | grep "$unit\.service" || true)"
    [ -z "$out" ] || fail "systemd-analyze verify $unit: $out"
done

step "integration tests against the installed binaries"
bins="$(mktemp -d)"
ln -s /usr/bin/observer "$bins/observer"
ln -s /usr/bin/observer-status "$bins/status"
OBSERVER_BIN_DIR="$bins" python3 tests/observer_smoke.py | tail -1
rm -rf "$bins"

step "reinstalling keeps local edits and the key"
echo "# local edit" >> /etc/sentinelpot/observer.conf
dpkg -i "$sensor" >/dev/null
grep -q "# local edit" /etc/sentinelpot/observer.conf || fail "conffile edit lost on reinstall"
[ "$(cat /etc/sentinelpot/forward.key)" = "$key" ] || fail "key changed on reinstall"

step "guided setup, without touching this system"
trial="$(mktemp -d)"
cp /etc/sentinelpot/observer.conf "$trial/"
setup() { SENTINELPOT_ETC="$trial" sentinelpot-setup "$@"; }
for bad in "--look mac --yes" "--yes" "--look linux --name bad_name --yes" "--look linux --webhook http://chat.example --yes" "--look linux" "--nonsense"; do
    # shellcheck disable=SC2086
    if setup $bad </dev/null >/dev/null 2>&1; then fail "setup accepted: $bad"; fi
done
cmp -s /etc/sentinelpot/observer.conf "$trial/observer.conf" && [ "$(ls "$trial")" = observer.conf ] || fail "a refused setup changed something"
if ! $live; then
    python3 -c 'import socket, time; s = socket.socket(); s.bind(("0.0.0.0", 3306)); s.listen(); time.sleep(15)' & busy=$!
    sleep 1
    printf '1\ndb-07\nhttps://chat.example/T0/x\ny\n' > "$trial/answers"
    python3 - "$trial" <<'PY'
import os, pty, sys
answers = open(sys.argv[1] + "/answers").read().encode()
pid, fd = pty.fork()
if pid == 0:
    os.environ["SENTINELPOT_ETC"] = sys.argv[1]
    os.execvp("sentinelpot-setup", ["sentinelpot-setup"])
os.write(fd, answers)
out = b""
try:
    while True:
        out += os.read(fd, 4096)
except OSError:
    pass
assert os.waitpid(pid, 0)[1] == 0, out.decode()
assert b"Left alone, because another program uses them: 3306" in out, out.decode()
PY
    kill $busy
    observer --check --config "$trial/observer.conf" | grep -q "hostname = db-07" || fail "setup did not set the name"
    ! grep -q 3306 "$trial/observer.conf" || fail "setup took a port in use"
    [ "$(stat -c %a "$trial/alert.conf")" = 600 ] && grep -qx "webhook = https://chat.example/T0/x" "$trial/alert.conf" || fail "setup wrote a bad alert.conf"
    ls "$trial" | grep -q "observer.conf.20" || fail "setup kept no copy"
    setup --look windows --name db-07 --yes >/dev/null
    grep -q "^forward = 127.0.0.1:5515" "$trial/observer.conf" && grep -q "445 smb" "$trial/observer.conf" || fail "a second setup lost the alerts"
fi
rm -rf "$trial"

if $live; then
    step "live: sensor and alert services under systemd"
    received="$(mktemp)"
    start_hook() {
        python3 - "$received" <<'PY' &
import http.server, sys
out = sys.argv[1]
class Hook(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        with open(out, "ab") as f:
            f.write(self.rfile.read(int(self.headers["Content-Length"])) + b"\n")
        self.send_response(200); self.end_headers()
    def log_message(self, *_): pass
http.server.HTTPServer(("127.0.0.1", 18080), Hook).serve_forever()
PY
        hook=$!
    }
    start_hook
    trap 'kill $hook 2>/dev/null || true' EXIT
    cat > /etc/sentinelpot/observer.conf <<'CONF'
listen = 127.0.0.1:8089 http
listen = 127.0.0.1:445 smb
listen = 127.0.0.1:21 ftp
hostname = ci-fs02
journal = /var/lib/sentinelpot/events.log
rate_limit_per_minute = 0
forward = 127.0.0.1:5515
forward_key_file = /etc/sentinelpot/forward.key
CONF
    cat > /etc/sentinelpot/alert.conf <<'CONF'
name = ci
webhook = http://127.0.0.1:18080/hook
listen = 127.0.0.1:5515
sensor = 127.0.0.1
key_file = /etc/sentinelpot/forward.key
decoy = ci-bait account ci-planted
console = 127.0.0.1:8090
CONF
    systemctl start sentinelpot-alert observer
    sleep 2
    systemctl is-active --quiet observer || fail "observer did not start"
    systemctl is-active --quiet sentinelpot-alert || fail "sentinelpot-alert did not start"
    journalctl --no-pager -u observer -n 10 | grep -q "signed" || fail "observer is not signing forwarded records"

    pid="$(systemctl show -p MainPID --value observer)"
    status="/proc/$pid/status"
    uid="$(awk '/^Uid:/{print $2}' "$status")"
    [ "$uid" != 0 ] || fail "observer runs as root"
    [ "$(awk '/^NoNewPrivs:/{print $2}' "$status")" = 1 ] || fail "NoNewPrivs not set"
    [ "$(awk '/^CapEff:/{print $2}' "$status")" = 0000000000000400 ] || fail "effective capabilities are not exactly CAP_NET_BIND_SERVICE"
    echo "observer: pid $pid, uid $uid, capabilities CAP_NET_BIND_SERVICE only, NoNewPrivs"

    code="$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8089/ci-check)"
    [ "$code" = 404 ] || fail "http persona answered $code"
    python3 - <<'PY'
import ftplib, socket
f = ftplib.FTP(); assert f.connect("127.0.0.1", 21, timeout=3).startswith("220 (vsFTPd")
socket.create_connection(("127.0.0.1", 445), 3).close()
PY
    sleep 2
    observer-status --json /var/lib/sentinelpot/events.log | python3 -c '
import json, sys
s = json.load(sys.stdin)
# The FTP and SMB connections sent nothing, so they are journaled as silent.
assert s["kinds"]["http"] >= 1 and s["kinds"]["silent"] >= 2, s
assert {"21", "445", "8089"} <= {p["value"] for p in s["ports"]}, s
assert any(r["value"] == "GET /ci-check HTTP/1.1" for r in s["top_requests"]), s'
    for _ in $(seq 20); do grep -q "HONEYPOT HIT on ci" "$received" && break; sleep .5; done
    grep -q "HONEYPOT HIT on ci" "$received" || fail "no alert reached the webhook"
    echo "connection -> journal -> signed record -> sentinelpot-alert -> webhook: ok"

    step "live: an alert raised while the webhook is down survives a restart"
    kill $hook; wait $hook 2>/dev/null || true
    python3 -c '
import socket
s = socket.create_connection(("127.0.0.1", 21), 3); s.recv(64); s.sendall(b"USER ci-stolen\r\n"); s.recv(64)
t = socket.create_connection(("127.0.0.1", 21), 3); t.recv(64); t.sendall(b"USER ci-planted\r\n"); t.recv(64)'
    sleep 2
    systemctl restart sentinelpot-alert
    start_hook
    for _ in $(seq 40); do grep -q ci-stolen "$received" && break; sleep .5; done
    grep -q "HONEYPOT LOGIN" "$received" || fail "the alert was lost"
    curl -fsS http://127.0.0.1:8090/ | grep -q "DECOY USED: ci-bait" || fail "the console does not show the decoy alert after a restart"

    step "live: guided setup, from nothing to an alert"
    systemctl stop observer sentinelpot-alert
    rm /etc/sentinelpot/alert.conf
    : > "$received"
    sentinelpot-setup --look windows --name ci-setup --webhook http://127.0.0.1:18080/hook --yes
    grep -q "TEST alert" "$received" || fail "setup sent no test alert"
    python3 -c 'import socket; s = socket.create_connection(("127.0.0.1", 3389), 3); s.sendall(b"x"); s.close()'
    for _ in $(seq 20); do grep -q "HONEYPOT HIT on ci-setup" "$received" && break; sleep .5; done
    grep -q "HONEYPOT HIT on ci-setup" "$received" || fail "no alert after a guided setup"

    step "live: the hub hears from a site"
    printf 'url = http://127.0.0.1:8095\n' > /etc/sentinelpot-hub/hub.conf
    systemctl start sentinelpot-hub
    sleep 2
    systemctl is-active --quiet sentinelpot-hub || fail "sentinelpot-hub did not start"
    [ "$(curl -fsS http://127.0.0.1:8095/healthz)" = ok ] || fail "the hub is not healthy"
    link="$(sentinelpot-hub --add-provider ci@example.com 2>/dev/null)"
    python3 - "$link" <<'PY' > /etc/sentinelpot/hub.key
import re, sys, urllib.parse, urllib.request, http.cookiejar
browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
base, form = "http://127.0.0.1:8095", ""
def post(url, **fields):
    return browser.open(url, urllib.parse.urlencode({"form": form, **fields}).encode())
post(sys.argv[1], new="a long ci password", again="a long ci password")
form = re.search('name="form" value="([^"]+)', browser.open(base + "/clients").read().decode()).group(1)
page = post(base + "/clients", name="CI").geturl()
print(re.search(r"sp_[\w-]{43}", post(page + "/sites", name="Runner").read().decode()).group(0))
PY
    printf 'hub = http://127.0.0.1:8095\nhub_key_file = /etc/sentinelpot/hub.key\n' >> /etc/sentinelpot/alert.conf
    systemctl restart sentinelpot-alert
    sleep 2
    python3 -c 'import socket; s = socket.create_connection(("127.0.0.1", 445), 3); s.sendall(b"x"); s.close()'
    sleep 3
    sentinelpot-hub --backup /var/lib/sentinelpot-hub/ci.db 2>/dev/null
    python3 -c '
import sqlite3
db = sqlite3.connect("/var/lib/sentinelpot-hub/ci.db")
assert db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] >= 1, "no alert reached the hub"
assert db.execute("SELECT seen > 0 FROM sites").fetchone()[0] and db.execute("SELECT COUNT(*) FROM sensors").fetchone()[0] == 1, "no status reached the hub"'
    systemctl start observer

    step "live: blocklist service starts in dry-run"
    cat > /etc/sentinelpot/blocklist.conf <<'CONF'
listen = 127.0.0.1:5514
sensor = 127.0.0.1
key_file = /etc/sentinelpot/forward.key
allow = 192.0.2.1
CONF
    systemctl start sentinelpot-blocklist
    sleep 2
    systemctl is-active --quiet sentinelpot-blocklist || fail "sentinelpot-blocklist did not start"
    journalctl --no-pager -u sentinelpot-blocklist -n 5 | grep -q "DRY RUN" || fail "blocklist is not in dry-run"

    step "live: upgrading restarts a running service"
    systemctl enable observer >/dev/null 2>&1
    dpkg -i "$sensor" >/dev/null
    sleep 1
    systemctl is-active --quiet observer || fail "observer not running after upgrade"
    [ "$(systemctl show -p MainPID --value observer)" != "$pid" ] || fail "observer was not restarted by the upgrade"

    for unit in observer sentinelpot-alert sentinelpot-blocklist sentinelpot-hub; do
        printf '%-24s %s\n' "$unit" "$(systemd-analyze security "$unit.service" 2>/dev/null | tail -1)"
    done
fi

step "purge removes services, files and data"
rm -f /etc/sentinelpot/*.20*
apt_purge sentinelpot sentinelpot-alert sentinelpot-blocklist sentinelpot-hub
for f in /usr/bin/observer /usr/sbin/sentinelpot-alert /usr/sbin/sentinelpot-blocklist /usr/sbin/sentinelpot-hub /usr/sbin/sentinelpot-setup /etc/sentinelpot /etc/sentinelpot-hub /var/lib/sentinelpot-hub \
         /var/lib/sentinelpot /var/lib/private/sentinelpot /var/lib/sentinelpot-blocklist /var/lib/private/sentinelpot-alert \
         /etc/systemd/system/multi-user.target.wants/observer.service; do
    [ ! -e "$f" ] && [ ! -L "$f" ] || fail "$f left behind after purge"
done
if $live; then
    ! systemctl is-active --quiet observer || fail "observer still running after purge"
fi

step "alert installed before the sensor: the sensor still gets a real key"
apt_install "./$alert"
[ ! -s /etc/sentinelpot/forward.key ] || fail "sentinelpot-alert must not invent a key"
apt_install "./$sensor"
[[ "$(cat /etc/sentinelpot/forward.key)" =~ ^[0-9a-f]{64}$ ]] || fail "sensor did not fill in the empty key"
apt_purge sentinelpot sentinelpot-alert
[ ! -e /etc/sentinelpot ] || fail "/etc/sentinelpot left behind"

printf '\npackage tests passed (%s)\n' "$($live && echo "with live systemd" || echo "without systemd: services not started")"
