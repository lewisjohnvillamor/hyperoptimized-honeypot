# Internal tripwire: get told when something inside your network goes looking

Put a sensor on an address inside your network that no person and no system has any reason to contact. From then on, any connection to it means something on your network is exploring where it should not: a compromised machine, malware spreading, an intruder mapping the network, or occasionally a misconfigured tool. This is the highest-value way to use a honeypot, because it produces almost no false alarms.

```text
   your network                                        where your team looks
  ┌───────────────────────────┐   signed records   ┌────────────────────────┐
  │ sensor: observer          │ ─────────────────▶ │ sentinelpot-alert ─────┼──▶ Slack / webhook / your script
  │ (spare VM or small box)   │        UDP         │ (any always-on host)   │
  └───────────────────────────┘                    └────────────────────────┘
        ▲ a compromised laptop scans the subnet
```

Both parts are small. The sensor is a 560 KB binary using about 3 MB of memory; the alert tool is one Python file with no dependencies. They can share one machine or sit on two.

> **In a hurry?** With `sentinelpot` and `sentinelpot-alert` installed on one spare machine, `sudo sentinelpot-setup` does steps 2 and 3 for you: it asks what to look like and where to send alerts, and starts everything. The steps below explain each part, and are what you need for several sensors.

## 1. Choose where the sensor goes

- **One per network segment you care about**: the server VLAN, the office LAN, the management network. A sensor only sees traffic that can reach it.
- **Give it an address in the middle of real ranges**, not at the edge, and a dull, plausible name in DNS and your inventory if you keep one (`fs02`, `backup-01`). Do not name it "honeypot".
- **Tell nobody's tooling about it.** It should appear in no load balancer, no monitoring target list, no documentation that staff follow.
- **Use a machine that holds nothing.** A small VM, a container host, or a single-board computer is enough.

## 2. Install and configure the sensor

Install as in the [walkthrough](WALKTHROUGH.md#2-install-the-observer), then set `/etc/sentinelpot/observer.conf` to listen on the ports an intruder moving through a network tries first.

**Make each sensor tell one story.** A machine that offers Windows file sharing, an Ubuntu SSH banner and Redis at once looks wrong to anyone paying attention. Pick the set that matches what the sensor is pretending to be.

A decoy Windows server:

```ini
hostname = fs02                   # shown as the server's name over SMB
listen = 0.0.0.0:445 smb          # Windows file sharing
listen = 0.0.0.0:3389 rdp         # Remote Desktop
listen = 0.0.0.0:1433 mssql       # SQL Server

journal = /var/lib/sentinelpot/events.log

# Send every record to the alert host, signed.
forward = 10.0.0.5:5515
forward_key_file = /etc/sentinelpot/forward.key
```

A decoy Linux server uses these instead:

```ini
listen = 0.0.0.0:22 ssh           # move the sensor's own sshd to another port first
listen = 0.0.0.0:21 ftp
listen = 0.0.0.0:80 http
listen = 0.0.0.0:3306 mysql
listen = 0.0.0.0:5432 postgres
listen = 0.0.0.0:6379 redis
```

Each persona answers just enough that a scanner such as `nmap -sV`, or a real client, takes it for the service, then refuses the login. For any other port, the `raw` persona accepts the connection and records what arrives without pretending to be anything, which is still enough to raise the alarm.

```sh
observer --check --config /etc/sentinelpot/observer.conf
sudo systemctl enable observer && sudo systemctl restart observer
sudo cat /etc/sentinelpot/forward.key        # you will paste this on the alert host
```

## 3. Install the alert tool

On any always-on Linux host your sensors can reach (it can be the sensor itself; then use `127.0.0.1` for both addresses):

```sh
sudo apt install ./sentinelpot-alert_*_all.deb     # from the releases page; or: sudo collector/install-alert.sh
sudo sh -c 'umask 077; cat > /etc/sentinelpot/forward.key'      # paste the sensor's key, Enter, Ctrl-D
sudo nano /etc/sentinelpot/alert.conf
```

```ini
name = office-lan
webhook = https://hooks.slack.com/services/XXX/YYY/ZZZ
listen = 10.0.0.5:5515
sensor = 10.0.9.9
key_file = /etc/sentinelpot/forward.key
```

Several sensors can report to one alert host: add a `sensor` line for each and give them all the same key.

Check, send yourself a test alert, then start it:

```sh
sudo sentinelpot-alert --check
sudo sentinelpot-alert --test                 # a "TEST alert" message should arrive
sudo systemctl enable --now sentinelpot-alert
```

If a firewall sits between sensor and alert host, allow UDP port 5515 from the sensor.

## 4. Prove the whole chain

From any other machine on the network, touch the sensor:

```sh
nc -vz SENSOR_ADDRESS 445
```

Within a few seconds the channel should show:

```text
HONEYPOT HIT on office-lan
10.0.4.17 connected and sent nothing on port 445 of sensor 10.0.9.9 at 2026-12-02 09:14:03Z
Nothing legitimate connects to this address. Find out what that machine is doing.
```

Do this before relying on it. After that, the alert tool tells you if a sensor goes silent.

## 5. Tune out the known noise

In the first days you will find the few things on your network that legitimately touch everything. Add each to `ignore` on the alert host:

```ini
ignore = 10.0.0.50        # vulnerability scanner
ignore = 10.0.8.0/24      # network monitoring
```

Ignore narrowly, by exact address where you can. An attacker who compromises an ignored machine is invisible to this tripwire.

After that, every alert deserves a person's attention.

## 6. Plant decoys

A sensor waits to be found. Decoys lead an intruder to it, and tell you where they have been: each is a file worth stealing that points at your sensor. `sentinelpot-decoy`, installed with the alert tool, makes them:

```sh
sentinelpot-decoy env  --sensor 10.0.9.9 --label web01-home    --account svc_report -o .env.bak
sentinelpot-decoy note --sensor 10.0.9.9 --label ops-share     --account svc_backup -o passwords.txt
sentinelpot-decoy rdp  --sensor 10.0.9.9 --label it-desktop    --account adm_fs02   -o fs02.rdp
sentinelpot-decoy html --sensor 10.0.9.9 --label finance-share --title "Payroll portal" -o "Payroll portal.html"
```

| Kind | What it is | The sensor needs |
|---|---|---|
| `env` | Application settings with database credentials | `postgres` on 5432 |
| `note` | A text file with a file-share login and a web link | `smb` on 445, `weblogin` on 80 |
| `rdp` | A Remote Desktop shortcut | `rdp` on 3389 |
| `html` | A shortcut that takes the browser to a sign-in page | `weblogin` on 80 |

Each command writes the file and prints one or two `decoy = ...` lines. Add them to `/etc/sentinelpot/alert.conf`, restart the alert tool, and leave the file where its label says. When it is used:

```text
DECOY USED: web01-home (office-lan)
10.0.4.17 used it against sensor 10.0.9.9, port 5432, at 2026-12-24 16:51:30Z
user="svc_report" database="reporting" app="psql"
Someone found and used this bait. Investigate that machine, and the place the decoy was left.
```

This is as certain as an alarm gets, so it ignores the quiet period, the hourly limit and the `ignore` list.

- **Use account names that do not exist** and never will. A decoy account that is real would be a way in.
- **Give each place its own label and account**, so the alert says which machine was searched.
- **Use every decoy once yourself**, from another machine, before relying on it.
- **Keep `capture` at `summary`** on the sensor. With `none`, no account name or web address is recorded and decoys cannot be recognised.
- **Tell whoever administers those machines**, so that a colleague does not open one out of curiosity.

## 7. Watch it on a page (optional)

Set `console = 127.0.0.1:8090` in `alert.conf` for a read-only page with the state of each sensor and the last 100 alerts. It has no login, so the tool refuses any address other than loopback; view it through SSH:

```sh
ssh -L 8090:127.0.0.1:8090 ALERT_HOST        # then open http://127.0.0.1:8090/
```

Anyone with an account on the alert host can read the page.

For several offices or clients on one page, with separate logins, see the [hub](../hub/README.md).

## How alerts behave

| Situation | What you get |
|---|---|
| A source touches the sensor for the first time | One alert, at once. |
| The same source keeps going | Nothing for `quiet_minutes` (default 30), then one follow-up with how many more connections and which ports. |
| Many sources at once, such as a worm | Up to `max_alerts_per_hour` (default 20) alerts, then one notice saying how many were held back. The sensor journal has the rest. |
| A planted decoy is used | `DECOY USED` with its label, whatever the limits say; repeats from the same machine are held back for the quiet period. |
| Someone tries to log in | A `HONEYPOT LOGIN` alert naming the account, even within the quiet period; up to five accounts per source, the rest are counted. |
| A sensor sends nothing for 5 minutes, not even its heartbeat | `SENSOR DOWN`, and `SENSOR BACK` when it returns. Never held back by the hourly limit. |
| The webhook or command fails | The alert is kept on disk and retried, at growing intervals, for a day. Each has its own queue, so one failing does not hold up the other. |
| A record that is unsigned, forged, altered, stale or repeated | Ignored and counted in the service log. |

Alerts go to a `webhook`, a `command`, or both:

- **`webhook`** receives a JSON POST with a `text` field, which Slack and Mattermost incoming webhooks display directly, plus the full record under `sentinelpot` for anything that wants structured data.
- **`command`** is a program of yours, run once per alert with that same JSON on standard input and no arguments. Use it for email, PagerDuty, a ticket system, or a chat service with a different format. For example, to send mail:

  ```sh
  #!/bin/sh
  python3 -c 'import json,sys; print(json.load(sys.stdin)["text"])' | mail -s "Honeypot alert" security@example.com
  ```

Text that came from the connecting machine is cleaned before it goes into the chat message, so it cannot mention a channel, forge a link or break formatting. The structured copy is unmodified; treat it as untrusted input in your own scripts.

## When an alert fires

1. **Identify the source machine** from its address: owner, purpose, who is logged in.
2. **Decide whether it is expected.** A new scanner, a misconfigured backup job or a curious engineer does happen. If so, fix the cause or add it to `ignore`.
3. **If an account is named, reset it.** The client claimed that name; if the account exists, assume its password is stolen.
4. **If it is not expected, treat the source as compromised.** Isolate it from the network before investigating, preserve what is on it, and follow your incident process.
5. **Look at what it tried.** `sudo observer-status /var/lib/sentinelpot/events.log` on the sensor, or `grep` the journal for the address, shows every port and the first bytes it sent.

## Limits

- **It sees only what reaches it.** An intruder who goes straight to a known target never touches the sensor. Tripwires complement, and do not replace, logging and endpoint protection.
- **It detects, it does not block.** Internal sources are private addresses, which [`sentinelpot-blocklist`](BLOCKLIST.md) deliberately never blocks; isolating an internal machine is a decision for a person.
- **Low interaction.** It records the first thing a client sends and closes. It will not capture what an intruder would do after logging in.
- **Records travel over UDP**, signed but not encrypted, and one lost on the way is not resent; it is still in the sensor's journal. A lasting break in the path shows up as `SENSOR DOWN`. Nothing watches the alert host itself, so include it in your ordinary monitoring.
- **A careful intruder can still recognise it.** The personas pass a service scan and repeated login attempts, but no login ever succeeds, nothing offers TLS, and the machine's network fingerprint is Linux even when it presents Windows services. Most internal scanning is automated or hurried and does not check.
- **Not yet exercised on a production network.** The whole chain runs under systemd on a fresh machine in CI, on loopback.
