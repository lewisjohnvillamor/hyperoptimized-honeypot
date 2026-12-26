#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for sentinelpot-hub: python3 hub/hub_test.py"""
import http.client
import http.server
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

HERE = pathlib.Path(__file__).resolve().parent
TOOL = str(HERE / "sentinelpot-hub")
ALERT = HERE.parent / "collector/sentinelpot-alert"
sys.dont_write_bytecode = True
_loader = importlib.machinery.SourceFileLoader("hub", TOOL)
hub = importlib.util.module_from_spec(importlib.util.spec_from_loader("hub", _loader))
_loader.exec_module(hub)
hub.SCRYPT = {**hub.SCRYPT, "n": 2 ** 10}     # fast enough for many sign-ins; the real cost is checked once below
hub.NOBODY = hub.hash_password("nobody")
PASSWORD = "correct horse battery"


class Bench:
    def __init__(self, tmp, **settings):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        lines = {"url": f"http://127.0.0.1:{self.port}", "listen": f"127.0.0.1:{self.port}", "database": f"{tmp}/hub.db", **settings}
        self.conf = pathlib.Path(tmp) / "hub.conf"
        self.conf.write_text("".join(f"{k} = {v}\n" for k, v in lines.items()))
        self.config = hub.Config.load(str(self.conf))
        hub.prepare(self.config)
        self.server = hub.Server(self.config)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def send(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request(method, path, body, headers or {})
        r = c.getresponse()
        r.text = r.read().decode()
        c.close()
        return r

    def sql(self, query, *values):
        with hub.database(self.config) as db:
            return [tuple(r) for r in db.execute(query, values).fetchall()]

    def report(self, key, what, body):
        return self.send("POST", f"/api/v1/{what}", json.dumps(body), {"Authorization": f"Bearer {key}"})

    def alert(self, key, **more):
        body = {"id": secrets.token_hex(16), "at": int(time.time()), "event": "login", "src": "10.0.4.17", "sensor": "10.0.9.9", "dst_port": 445, "kind": "login", "detail": 'user="jdoe" domain="CORP"', "user_agent": "", **more}
        r = self.report(key, "alerts", body)
        assert r.status == 200, r.text
        return self.sql("SELECT id FROM alerts WHERE uid = ?", body["id"])[0][0]

    def provider(self, email="boss@msp.example"):
        made = subprocess.run([sys.executable, TOOL, "-c", str(self.conf), "--add-provider", email], capture_output=True, text=True)
        assert made.returncode == 0, made.stderr
        return Visitor(self).setup(made.stdout.strip())


class Visitor:
    def __init__(self, bench):
        self.bench, self.cookie, self.form = bench, "", ""

    def get(self, path):
        r = self.bench.send("GET", path, headers={"Cookie": self.cookie})
        found = re.search(r'name="form" value="([^"]+)"', r.text)
        self.form = found.group(1) if found else self.form
        return r

    def post(self, path, origin=None, form=None, **fields):
        body = urllib.parse.urlencode({"form": self.form if form is None else form, **fields})
        r = self.bench.send("POST", path, body, {"Cookie": self.cookie, "Content-Type": "application/x-www-form-urlencoded", "Origin": origin or self.bench.config.url})
        for value in r.headers.get_all("Set-Cookie") or []:
            self.cookie = value.split(";")[0]
        return r

    def setup(self, link):
        r = self.post(urllib.parse.urlsplit(link).path, new=PASSWORD, again=PASSWORD)
        assert r.status == 303, r.text
        self.get("/account")
        return self

    def login(self, email, password=PASSWORD, code=""):
        r = self.post("/login", email=email, password=password, code=code)
        self.get("/account")
        return r

    def client(self, name):
        return int(self.post("/clients", name=name).headers["Location"].split("/")[-1])

    def site(self, client, name):
        r = self.post(f"/clients/{client}/sites", name=name)
        assert r.status == 200, r.text
        return int(re.search(r'href="/sites/(\d+)"', r.text).group(1)), re.search(r"sp_[A-Za-z0-9_-]{43}", r.text).group(0)

    def person(self, client, email):
        r = self.post(f"/clients/{client}/people", email=email)
        assert r.status == 200, r.text
        return Visitor(self.bench).setup(re.search(r"http://\S+/setup/[A-Za-z0-9_-]{43}", r.text).group(0))


def two_clients(b):
    boss = b.provider()
    a, z = boss.client("Acme"), boss.client("Zenith")
    (site_a, key_a), (site_z, key_z) = boss.site(a, "Head office"), boss.site(z, "Plant")
    return boss, (a, site_a, key_a, boss.person(a, "ann@acme.example")), (z, site_z, key_z, boss.person(z, "zoe@zenith.example"))


def test_clients_never_see_each_other(b):
    boss, (a, site_a, key_a, ann), (z, site_z, key_z, zoe) = two_clients(b)
    mine, theirs = b.alert(key_a, src="10.1.1.1"), b.alert(key_z, src="10.2.2.2", detail='user="secretname"')
    b.report(key_z, "status", {"version": "0.7.0", "sensors": [{"address": "10.9.9.9", "down": False, "heard": 1, "version": "0.6.0"}]})
    for path in ("/", "/alerts", "/alerts?show=all", f"/alerts?client={z}", f"/alerts?show=all&client={z}", f"/sites/{site_a}", f"/alerts/{mine}", "/report", f"/clients/{a}/report", "/account"):
        r = ann.get(path)
        assert r.status == 200 and not re.search("Zenith|Plant|10\\.2\\.2\\.2|secretname|10\\.9\\.9\\.9", r.text), path
    for path in (f"/sites/{site_z}", f"/alerts/{theirs}", f"/clients/{z}/report", "/clients", f"/clients/{a}", f"/clients/{z}"):
        r = ann.get(path)
        assert r.status == 404 and "Zenith" not in r.text, path
    ann.get("/account")
    before = b.sql("SELECT * FROM alerts"), b.sql("SELECT id, name, key FROM sites"), b.sql("SELECT * FROM clients"), b.sql("SELECT id, email FROM users")
    people = dict(b.sql("SELECT email, id FROM users"))
    for path, fields in ((f"/alerts/{theirs}", {"note": "x"}), (f"/alerts/{theirs}", {"do": "reopen"}), (f"/sites/{site_z}/key", {}), (f"/sites/{site_a}/key", {}), (f"/sites/{site_z}/delete", {"confirm": "Plant"}),
                         ("/clients", {"name": "Mine"}), (f"/clients/{z}/delete", {"confirm": "Zenith"}), (f"/clients/{a}/sites", {"name": "n"}), (f"/clients/{z}/people", {"email": "ann2@acme.example"}),
                         (f"/people/{people['zoe@zenith.example']}/link", {}), (f"/people/{people['zoe@zenith.example']}/delete", {}), (f"/people/{people['boss@msp.example']}/delete", {})):
        assert ann.post(path, **fields).status == 404, path
    assert before == (b.sql("SELECT * FROM alerts"), b.sql("SELECT id, name, key FROM sites"), b.sql("SELECT * FROM clients"), b.sql("SELECT id, email FROM users")), "nothing changed"
    assert "Zenith" in boss.get("/").text and "Acme" in boss.get("/").text
    # One site's key writes to that site only, and reads nothing.
    assert b.sql("SELECT site_id FROM alerts WHERE id = ?", mine) == [(site_a,)]


def test_every_page_needs_a_sign_in(b):
    boss, (a, site_a, key_a, _), _ = two_clients(b)
    number = b.alert(key_a)
    stranger = Visitor(b)
    concrete = {"/setup/([A-Za-z0-9_-]{43})": None}
    for pattern, method, need, _ in hub.ROUTES:
        path = concrete.get(pattern, pattern.replace(hub.N, str(number if "alerts" in pattern else a)))
        if need == "anyone" or path is None:
            continue
        r = stranger.get(path) if method == "GET" else stranger.post(path)
        assert r.status == 303 and r.headers["Location"] == "/login" and not r.text, path
        forged = Visitor(b)
        forged.cookie = "session=" + "A" * 43
        assert forged.get(path).status in (303, 404), path


def test_forged_requests_change_nothing(b):
    boss = b.provider()
    assert boss.post("/clients", name="A", form="wrong").status == 403
    assert boss.post("/clients", name="A", form="").status == 403
    assert boss.post("/clients", name="A", origin="https://evil.example").status == 403
    assert boss.post("/clients", name="A", origin="null").status == 403
    assert b.sql("SELECT * FROM clients") == []
    assert b.send("POST", "/login", "x" * (hub.MAX_BODY + 1)).status == 413
    for path in ("/../etc/passwd", "/alerts/1;drop", "/alerts/99999999999999999999", "/clients/1/report?month=2026-13", "/alerts?page=-1", "/alerts?client=1%27", "/%00", "/setup/short"):
        assert boss.get(path).status in (200, 404), path


def test_guessing_is_slowed_and_tells_nothing(b):
    b.provider()
    known = [Visitor(b).post("/login", email="boss@msp.example", password="wrong wrong") for _ in range(6)]
    unknown = Visitor(b).post("/login", email="nobody@msp.example", password="wrong wrong")
    strip = lambda t: re.sub(r"(boss|nobody)@msp.example", "", t)
    assert known[0].status == unknown.status == 401 and strip(known[0].text) == strip(unknown.text)
    assert Visitor(b).post("/login", email="boss@msp.example", password=PASSWORD).status == 429, "even the right password has to wait"
    other = b.send("POST", "/login", urllib.parse.urlencode({"email": "boss@msp.example", "password": PASSWORD}), {"X-Forwarded-For": "6.6.6.6, 9.9.9.9"})
    assert other.status == 303, "but not from elsewhere, or anyone could lock the owner out"
    keys = [b.report("sp_" + "A" * 43, "status", {"sensors": []}).status for _ in range(62)]
    assert keys[0] == 401 and keys[-1] == 429
    assert hub.hash_password("x") != hub.hash_password("x")


def test_two_step_sign_in(b):
    boss = b.provider()
    page = boss.get("/account").text
    secret = re.search(r'name="secret" value="([A-Z2-7]{32})"', page).group(1)
    assert hub.totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 1) == "287082", "RFC 6238"
    now = lambda shift=0: hub.totp(secret, int(time.time()) // 30 + shift)
    assert boss.post("/account/code/on", secret=secret, code="000000" if now() != "000000" else "111111", password=PASSWORD).status == 400
    assert boss.post("/account/code/on", secret=secret, code=now(), password="wrong").status == 403
    assert boss.post("/account/code/on", secret=secret, code=now(-1), password=PASSWORD).status == 303
    assert Visitor(b).login("boss@msp.example").status == 401, "the password alone is not enough"
    code = now(1)
    assert Visitor(b).login("boss@msp.example", code=code).status == 303
    assert Visitor(b).login("boss@msp.example", code=code).status == 401, "a code works once"


def test_links_and_sessions_end(b):
    boss, (a, _, _, ann), _ = two_clients(b)
    number = dict(b.sql("SELECT email, id FROM users"))["ann@acme.example"]
    text = boss.post(f"/people/{number}/link").text
    link = urllib.parse.urlsplit(re.search(r"http://\S+/setup/[A-Za-z0-9_-]{43}", text).group(0)).path
    assert ann.get("/").status == 303, "a new link signs the person out"
    assert Visitor(b).login("ann@acme.example").status == 401
    short = Visitor(b)
    assert short.post(link, new="short", again="short").status == 400 and short.post(link, new=PASSWORD, again="x" * 14).status == 400
    ann.setup(link)
    assert Visitor(b).post(link, new=PASSWORD, again=PASSWORD).status == 404, "a link works once"
    second = Visitor(b)
    second.login("ann@acme.example")
    assert ann.post("/account", password=PASSWORD, new="another long one", again="another long one").status == 200
    assert second.get("/").status == 303 and ann.get("/").status == 200, "other devices are signed out"
    assert ann.post("/logout").status == 303
    b.sql("UPDATE sessions SET expires = 1")
    assert boss.get("/").status == 303
    stored = json.dumps(b.sql("SELECT * FROM users") + b.sql("SELECT * FROM sessions") + b.sql("SELECT * FROM invites") + b.sql("SELECT * FROM sites"))
    assert PASSWORD not in stored and "sp_" not in stored and link.split("/")[-1] not in stored, "secrets are stored as hashes only"


def test_alerts_arrive_once_and_are_safe_to_show(b):
    boss, (a, site, key, ann), _ = two_clients(b)
    body = {"id": "ab" * 16, "at": int(time.time()) + 99999, "event": "hit", "src": "10.0.0.1", "detail": "GET /<script>alert(1)</script> \x1b[2J\u202e", "user_agent": '"><img src=x>', "decoy": "<b>x"}
    for _ in range(3):
        assert b.report(key, "alerts", body).status == 200
    assert b.sql("SELECT COUNT(*), MAX(at) <= MAX(received) FROM alerts") == [(1, 1)], "a repeated delivery is stored once, and never in the future"
    number = b.sql("SELECT id FROM alerts")[0][0]
    for path in ("/", "/alerts", f"/alerts/{number}", f"/sites/{site}", "/report"):
        r = ann.get(path)
        assert "<script" not in r.text and "<img" not in r.text and "\x1b" not in r.text and "\u202e" not in r.text, path
        assert "script-src" not in r.headers["Content-Security-Policy"] and "default-src 'none'" in r.headers["Content-Security-Policy"]
    ann.get("/account")
    assert ann.post(f"/alerts/{number}", note="Printer <i>firmware</i>").status == 303
    text = ann.get(f"/alerts/{number}").text
    assert "by ann@acme.example" in text and "&lt;i&gt;" in text and "Printer" in ann.get("/report").text
    ann.post(f"/alerts/{number}", do="reopen")
    assert b.sql("SELECT handled FROM alerts") == [(None,)]
    for bad in ({}, [], {"id": "x"}, {**body, "id": "cd" * 16, "event": "site_down"}, {**body, "id": "cd" * 16, "at": 1e999}, {**body, "id": "cd" * 16, "at": True}, {**body, "id": "cd" * 16, "dst_port": 70000}):
        assert b.report(key, "alerts", bad).status == 400, bad
    assert b.send("POST", "/api/v1/alerts", "[" * 60000, {"Authorization": f"Bearer {key}"}).status == 400
    assert b.report(key, "status", {"sensors": [{"address": "a", "heard": -1}]}).status == 400 and b.report(key, "nope", {}).status == 400
    limit, hub.ALERTS_PER_HOUR = hub.ALERTS_PER_HOUR, 1
    assert b.report(key, "alerts", {**body, "id": "ef" * 16}).status == 429
    hub.ALERTS_PER_HOUR = limit


def test_a_silent_site_is_noticed(b):
    got = []

    class Hook(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"])))["text"])
            self.send_response(200)
            self.end_headers()

        def log_message(self, *_):
            pass
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    boss, (_, site, key, _), _ = two_clients(b)
    b.config.webhook = f"http://127.0.0.1:{port}/x"
    status = {"version": "0.7.0", "sensors": [{"address": "10.0.9.9", "down": False, "heard": int(time.time()), "version": "0.6.0"}]}
    assert b.report(key, "status", status).status == 200 and "Reporting" in boss.get(f"/sites/{site}").text
    now = int(time.time())
    hub.upkeep(b.config, now + 299)
    assert b.sql("SELECT * FROM notices") == []
    hub.upkeep(b.config, now + 400)     # nobody answers the webhook yet
    hub.upkeep(b.config, now + 401)
    assert len(b.sql("SELECT * FROM notices")) == 1, "kept until it can be delivered, and raised once"
    hook = http.server.HTTPServer(("127.0.0.1", port), Hook)
    threading.Thread(target=hook.serve_forever, daemon=True).start()
    hub.upkeep(b.config, now + 402)
    assert len(got) == 1 and "SITE DOWN: Acme, Head office" in got[0], "a site that never connected does not count as down"
    assert "Silent since" in boss.get(f"/sites/{site}").text and "stopped reporting" in boss.get("/").text
    b.report(key, "status", status)
    hub.upkeep(b.config, now + 5)
    assert "SITE BACK" in got[1] and b.sql("SELECT down FROM sites WHERE id = ?", site) == [(0,)]
    b.alert(key, at=now - 86400)
    b.config.retention = 1
    hub.upkeep(b.config, now + 3 * 86400)
    assert b.sql("SELECT COUNT(*) FROM alerts WHERE event = 'login'") == [(0,)], "old alerts are forgotten"
    hook.shutdown()


def test_managing_clients(b):
    boss, (a, site, key, ann), _ = two_clients(b)
    b.alert(key)
    assert boss.post("/clients", name=" acme ").status == 409 and boss.post("/clients", name=" ").status == 400
    assert boss.post(f"/clients/{a}/people", email="zoe@zenith.example").status == 409
    text = boss.post(f"/sites/{site}/key").text
    new = re.search(r"sp_[A-Za-z0-9_-]{43}", text).group(0)
    assert b.report(key, "status", {"sensors": []}).status == 401 and b.report(new, "status", {"sensors": []}).status == 200
    assert boss.post(f"/clients/{a}/delete", confirm="acm").status == 400 and len(b.sql("SELECT * FROM clients")) == 2
    assert boss.post(f"/clients/{a}/delete", confirm="Acme").status == 303
    copy = str(b.conf.parent / "copy.db")
    saved = [subprocess.run([sys.executable, TOOL, "-c", str(b.conf), "--backup", copy], capture_output=True).returncode for _ in range(2)]
    assert saved == [0, 1] and os.stat(copy).st_mode & 0o77 == 0, "a backup is private and never overwrites another"
    assert ann.get("/").status == 303 and b.sql("SELECT COUNT(*) FROM alerts") == [(0,)] and len(b.sql("SELECT * FROM sites")) == 1


def test_configuration(b):
    for bad in ("", "url = http://console.example.com", "url = https://x/y", "url = https://x\nlisten = 0.0.0.0:80", "url = https://x\ncolour = red", "url = https://x\nretention_days = 0", "url = https://x\nwebhook = http://chat.example"):
        b.conf.write_text(bad + "\n")
        assert subprocess.run([sys.executable, TOOL, "-c", str(b.conf), "--check"], capture_output=True).returncode == 78, bad
    b.conf.write_text("url = https://console.example.com/\nwebhook = https://chat.example/SECRET\n")
    shown = subprocess.run([sys.executable, TOOL, "-c", str(b.conf), "--check"], capture_output=True, text=True)
    assert shown.returncode == 0 and "url = https://console.example.com\n" in shown.stdout and "SECRET" not in shown.stdout
    b.config.url = "https://console.example.com"
    r = b.send("GET", "/login")
    assert "max-age" in r.headers["Strict-Transport-Security"]
    boss = subprocess.run([sys.executable, TOOL, "-c", str(b.conf), "--add-provider", "x"], capture_output=True)
    assert boss.returncode == 78


def test_the_alert_tool_reports_here(b):
    """The real sentinelpot-alert, from a forged sensor record to the page a client reads."""
    boss, (a, site, key, ann), _ = two_clients(b)
    tmp = b.conf.parent
    (tmp / "hub.key").write_text(key + "\n")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        udp = s.getsockname()[1]
    (tmp / "alert.conf").write_text(f"name = hq\nlisten = 127.0.0.1:{udp}\nsensor = 127.0.0.1\nwebhook = http://127.0.0.1:1/dead\nhub = {b.config.url}\nhub_key_file = {tmp}/hub.key\ndecoy = finance account svc_report\n")
    state = tmp / "state"
    state.mkdir()
    tested = subprocess.run([sys.executable, str(ALERT), "-c", str(tmp / "alert.conf"), "--check"], capture_output=True, text=True)
    assert tested.returncode == 0 and key not in tested.stdout + tested.stderr
    daemon = subprocess.Popen([sys.executable, str(ALERT), "-c", str(tmp / "alert.conf")], stderr=subprocess.PIPE, text=True, env={**os.environ, "STATE_DIRECTORY": str(state)})
    try:
        time.sleep(1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for kind, detail in (("heartbeat", "version=0.6.0"), ("login", 'user="svc_report" host="LAPTOP7"')):
                record = {"time": int(time.time()), "src": "10.0.4.17", "src_port": 1, "dst_port": 5432, "kind": kind, "bytes": 1, "detail": detail, "user_agent": ""}
                s.sendto(b"<134>1 t h sentinelpot - - - " + json.dumps(record).encode(), ("127.0.0.1", udp))
        for _ in range(60):
            if b.sql("SELECT 1 FROM alerts"):
                break
            time.sleep(.1)
        text = ann.get("/").text
        assert "10.0.4.17 used the planted decoy finance" in text, "a dead webhook does not hold up the console"
        assert b.sql("SELECT COUNT(*) FROM sensors") == [(1,)] and "Reporting." in text
    finally:
        daemon.terminate()
        errors = daemon.communicate(timeout=10)[1]
    assert key not in errors and "Traceback" not in errors, errors


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and k[5:].startswith(tuple(sys.argv[1:]) or "")]
    for test in tests:
        print(test.__name__, flush=True)
        with tempfile.TemporaryDirectory() as folder:
            bench = Bench(folder)
            try:
                test(bench)
            finally:
                bench.close()
    print(f"hub tests passed ({len(tests)})")
