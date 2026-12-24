# sentinelpot

A small, low-interaction honeypot sensor for Linux. It listens on the ports you choose, pretends just enough to make scanners and bots reveal themselves, and writes one line per connection to a size-bounded journal.

- **One static binary, one dependency.** About 560 KB, built from this repository plus the `libc` crate. No runtime, no database, no interpreter.
- **Bounded footprint.** About 3 MB of memory in normal use, at most about 40 MB under a deliberate attack, and at most 16 MB of disk.
- **Cannot be blinded or filled up.** Thousands of idle connections do not stop it observing new ones, and one noisy source cannot push everyone else out of the journal.
- **Contained.** Drops root before reading from the network, never opens outbound connections, never executes or stores what it receives beyond a short escaped summary.

## What it is for

| Use | What you get | Guide |
|---|---|---|
| **Internal tripwire** (recommended) | A decoy inside your network that nothing should ever touch. Any connection raises an alert: a compromised machine, spreading malware or an intruder looking around. Almost no false alarms. | [docs/INTERNAL.md](docs/INTERNAL.md) |
| Internet-facing sensor | A record of who scans you and what they ask for, optionally turned into temporary firewall blocks on your real servers. | [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md), [docs/BLOCKLIST.md](docs/BLOCKLIST.md) |

It records *who connected, to which port, and what they opened with*. It does not emulate a shell or a login, so it will not capture what an attacker does after "logging in". If you need that, use a high-interaction honeypot such as Cowrie.

## Try it in one minute

```sh
cargo build --release
./target/release/observer 127.0.0.1:8089 ./events.log &
curl -i http://127.0.0.1:8089/wp-login.php
./target/release/status ./events.log
```

```text
records   1   distinct sources 1   unparseable lines 0
period    2026-12-01 19:14:34Z .. 2026-12-01 19:14:34Z (0.0 h)

by kind
         1  http

by local port
         1  8089

top sources
         1  127.0.0.1

top HTTP requests
         1  GET /wp-login.php HTTP/1.1

top user agents
         1  curl/8.5.0
```

Run this as an ordinary user. Started as root, the observer switches to an unprivileged identity that cannot write to your working directory, and says so.

## Install on a server

New to this? Follow the step-by-step [walkthrough](docs/WALKTHROUGH.md), which goes from a fresh VPS to reading your first results.

Needs Linux with systemd.

**Debian and Ubuntu:** install the package from the [releases page](https://github.com/lewisjohnvillamor/hyperoptimized-honeypot/releases). `apt` resolves everything it needs, and upgrades and removal work like any other package:

```sh
curl -LO https://github.com/lewisjohnvillamor/hyperoptimized-honeypot/releases/latest/download/sentinelpot_VERSION-1_amd64.deb
sudo apt install ./sentinelpot_*_amd64.deb          # arm64 for ARM servers
```

| Package | Install it on | Contains |
|---|---|---|
| `sentinelpot` | the sensor | `observer`, `observer-status`, the systemd unit, `/etc/sentinelpot/observer.conf` |
| `sentinelpot-alert` | the machine that should raise alerts | `sentinelpot-alert`, `sentinelpot-decoy` and the unit; needs `python3` |
| `sentinelpot-blocklist` | servers to protect with `ufw` | `sentinelpot-blocklist` and its unit; needs `python3` and `ufw` |

Installing never starts a service or exposes a port. Your edits to files in `/etc/sentinelpot` are kept across upgrades, an upgrade restarts a service that is enabled and running, and `sudo apt purge sentinelpot` removes everything including the journal. If you used `install.sh` before, run `sudo ./install.sh --uninstall` first: its copies in `/usr/local` and `/etc/systemd/system` would take precedence over the package's.

**Any other Linux with systemd:** the simplest route is a release archive, which contains static binaries for x86_64 or ARM64 and needs nothing else on the server:

```sh
curl -LO https://github.com/lewisjohnvillamor/hyperoptimized-honeypot/releases/latest/download/sentinelpot-VERSION-x86_64-linux.tar.gz
tar xzf sentinelpot-*.tar.gz && cd sentinelpot-*/
sudo ./install.sh --start
```

Replace `VERSION` with the release number shown on the [releases page](https://github.com/lewisjohnvillamor/hyperoptimized-honeypot/releases), and check the download against the `.sha256` file published beside it.

To build from source instead, with a Rust toolchain on the server:

```sh
git clone https://github.com/lewisjohnvillamor/hyperoptimized-honeypot
cd hyperoptimized-honeypot
cargo build --release --locked --bin observer --bin status
sudo ./install.sh --start
```

Or build the same archive yourself on any Linux machine and copy it over; no cross compiler is needed for ARM:

```sh
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
scripts/package.sh                               # dist/sentinelpot-VERSION-x86_64-linux.tar.gz
scripts/package.sh aarch64-unknown-linux-musl    # dist/sentinelpot-VERSION-aarch64-linux.tar.gz
```

`install.sh` installs `/usr/local/bin/observer`, `/usr/local/bin/observer-status`, `/etc/sentinelpot/observer.conf` (never overwritten once it exists) and the systemd unit. **A fresh install listens on `127.0.0.1:8089` only**, so nothing is exposed until you edit the configuration.

`sudo ./install.sh --uninstall` removes the binaries and the unit and keeps your configuration and journal.

## Configure

Edit `/etc/sentinelpot/observer.conf`, then:

```sh
observer --check --config /etc/sentinelpot/observer.conf   # validate and print the effective settings
sudo systemctl restart observer
```

A typical internet-facing sensor:

```ini
listen = 0.0.0.0:22 ssh        # move your real sshd to another port first
listen = 0.0.0.0:23 telnet
listen = 0.0.0.0:80 http
listen = 0.0.0.0:8080 http
journal = /var/lib/sentinelpot/events.log
```

| Setting | Default | Meaning |
|---|---|---|
| `listen = ADDR:PORT [persona]` | `127.0.0.1:8089 http` | Repeat for each port, up to 64. Addresses are numeric; use `[::]:PORT` for IPv6. |
| `hostname` | the machine's | Name shown where a protocol reveals one, such as the SMB server name. Up to 15 letters, digits or hyphens. |
| `journal` | `events.log` | Journal path. A `.previous` file is kept beside it. |
| `journal_max_bytes` | `8M` | Size at which the journal rotates. Disk use is at most twice this. |
| `max_sessions` | `4096` | Connections tracked at once. When full, the oldest is dropped. |
| `timeout_seconds` | `30` | Close a connection after this long without activity. A connection that sends nothing is journaled after 3 seconds, whatever this says. |
| `capture` | `summary` | `none`, `summary` or `prefix`; see below. |
| `rate_limit_per_minute` | `120` | Journal records per source address per minute; login attempts have a separate budget of the same size, so a flood cannot hide one. `0` disables. |
| `forward = IP:PORT` | off | Also send each record to a syslog collector over UDP. See [Forward records](#forward-records). |
| `forward_key_file = PATH` | off | Sign each forwarded record with the secret in this file. |
| `heartbeat_seconds` | `60` | While forwarding, how often to tell the receiver the sensor is alive. `0` disables. |
| `run_as = UID:GID` | `65534:65534` | Identity to switch to when started as root outside systemd. |

Unknown settings and malformed values are errors with a line number; the observer refuses to start rather than guess.

**Personas** decide what a port says. Each holds the conversation a real client expects up to the login, refuses it after a realistic pause, and allows as many further tries as the original.

| Persona | Usual port | Presents | Identified by `nmap -sV` as |
|---|---|---|---|
| `ssh` | 22 | OpenSSH 9.6. Completes the encrypted handshake, takes passwords and keys, refuses them all. | OpenSSH 9.6p1 Ubuntu 3ubuntu13.20 |
| `http` | 80, 8080 | A freshly installed nginx 1.24 with its welcome page | nginx 1.24.0 (Ubuntu) |
| `weblogin` | 80, 8080 | A sign-in page titled with `hostname`, behind nginx | nginx 1.24.0 (Ubuntu) |
| `telnet` | 23 | BusyBox telnet daemon with an Ubuntu login | BusyBox telnetd 1.14.0 or later |
| `ftp` | 21 | vsftpd 3.0.5 | vsftpd 3.0.5 |
| `mysql` | 3306 | MySQL 8.0 | MySQL 8.0.46-0ubuntu0.24.04.6 |
| `postgres` | 5432 | PostgreSQL 16 with password logins | PostgreSQL DB 9.6.0 or later |
| `redis` | 6379 | Redis 7.0 that requires a password | Redis key-value store |
| `smb` | 445 | Windows file sharing, SMB 2.0.2 to 3.1.1, NTLM login; SMB1 is off | microsoft-ds? |
| `rdp` | 3389 | Remote Desktop requiring network-level login | Microsoft Terminal Services |
| `mssql` | 1433 | SQL Server 2019 | Microsoft SQL Server 2019 15.00.2000 |
| `raw` | any | Nothing unprompted; still answers HTTP | - |

**How close is it?** The Linux personas were built by recording the genuine programs of Ubuntu 24.04 and are checked against them with `tools/compare_real.py`, which sends both the same bytes and prints every difference, including pauses. The answers are byte for byte the same except that the decoys do not offer encryption for MySQL and PostgreSQL, and offer neither post-quantum key exchange nor RSA and ECDSA host keys for SSH. The Windows personas follow the published protocols and satisfy `smbclient`, Impacket and a SQL Server client, but have **not** been compared with a real Windows.

Each installation has its own identity (SSH host key, server identifiers, installation date), kept in `identity.key` beside the journal, so that sensors cannot be matched to each other.

**Login attempts are recorded by name, never by password.** When a client names an account over SSH, SMB, RDP, SQL Server, MySQL, PostgreSQL, FTP, telnet or the sign-in page, a second record of kind `login` follows, with whatever else the client reveals about itself:

```text
login  496  user="jdoe" domain="CORP" host="LAPTOP7"
login  194  user="sa" host="laptop7" app="sqlcmd"
login   60  user="deploy" client="OpenSSH_9.6p1 Ubuntu-3ubuntu13.20"
```

On an internal sensor this is the most useful line there is: it says whose credentials are in the wrong hands. Passwords and password hashes sent in the same exchange are answered and discarded. The first message of every connection is journaled; later ones are not, apart from account names and further HTTP requests.

**Capture levels** decide what is kept besides addresses, ports, kind and byte count:

| Level | Keeps |
|---|---|
| `none` | Nothing else. |
| `summary` | HTTP request line (256 bytes) and User-Agent (160 bytes); SSH identification string; account name of login attempts. Other headers, including `Authorization` and cookies, and all request bodies are never kept. |
| `prefix` | Also the first 64 bytes of anything else. On a telnet port this is usually the username or password a bot typed. |

## Read the results

```sh
sudo observer-status /var/lib/sentinelpot/events.log          # human summary
sudo observer-status --json --top 50 /var/lib/sentinelpot/events.log
journalctl -u observer                                        # startup and error messages
python3 tools/report.py /var/lib/sentinelpot/events.log report.html
```

The journal is plain text, one record per line, eight tab-separated fields:

```text
unix_seconds  source_ip  source_port  local_port  kind  bytes  detail  user_agent
1796152474    203.0.113.9  56012  80  http    123  GET /wp-login.php HTTP/1.1  Mozilla/5.0
1796152474    203.0.113.9  34050  22  ssh     12   SSH-2.0-Go                  -
1796152475    198.51.100.4 56048  80  silent  0    -                           -
```

| Kind | Meaning |
|---|---|
| `http`, `ssh`, `tls` | The first bytes looked like that protocol. |
| `tcp` | The client sent something else. |
| `silent` | The client connected and sent nothing (a port scan or banner grab). |
| `login` | The client named an account; follows the connection's first record. |
| `ratelimited` | This source used up its per-minute budget; written once, then nothing until the next minute. |

`detail` and `user_agent` are attacker-controlled. Every byte outside printable ASCII, and the backslash, is written as `\xNN`, so a record cannot contain a tab, a newline or a terminal escape sequence. That makes the file safe to `cut`, `awk`, `grep` and `tail`:

```sh
cut -f2 events.log | sort | uniq -c | sort -rn | head      # busiest sources
awk -F'\t' '$5=="http"{print $7}' events.log | sort | uniq -c | sort -rn | head
```

## Forward records

The journal on the sensor is small and is the first thing an intruder on that machine would delete. To keep history and to react to what the sensor sees, send records somewhere else as they happen:

```ini
forward = 10.0.0.5:514
```

Each journal record is then also sent as one UDP datagram: an RFC 5424 syslog header (`local0.info`, app name `sentinelpot`) with a JSON body.

```text
<134>1 2026-12-02T06:26:02Z sensor1 sentinelpot - - - {"time":1796192762,"src":"203.0.113.9","src_port":37074,"dst_port":80,"kind":"http","bytes":83,"detail":"GET /.env HTTP/1.1","user_agent":"Mozilla/5.0"}
```

See it arrive before wiring up a real collector: run `nc -ul 5514` on the receiving machine and set `forward` to its address and port 5514.

rsyslog, syslog-ng, Vector, Fluent Bit, Graylog, Splunk and most SIEMs accept this as a plain UDP syslog input. A minimal rsyslog receiver, as a starting point:

```text
module(load="imudp")
input(type="imudp" port="514" ruleset="sentinelpot")
ruleset(name="sentinelpot") { action(type="omfile" file="/var/log/sentinelpot.log" template="RSYSLOG_FileFormat") }
```

### Signed records

UDP sender addresses can be forged. If anything acts on the forwarded records, such as the [ufw blocklist](docs/BLOCKLIST.md), and they cross a network you do not control, sign them:

```ini
forward = 203.0.113.20:5514
forward_key_file = /etc/sentinelpot/forward.key
```

`install.sh` creates that secret, readable by root only. The observer reads it before giving up root; under systemd, where it never has root, the unit passes it a private copy. Copy the file's contents to the receiver.

Each message then carries an HMAC-SHA256 of its JSON body as RFC 5424 structured data, and the body is unchanged:

```text
<134>1 2026-12-02T06:26:02Z sensor1 sentinelpot - - [sentinelpot@32473 mac="9f2c…64 hex digits"] {"time":1796192762,"src":"203.0.113.9",…}
```

A receiver that holds the key can reject forged or altered records, and, because the signed body includes the time, stale replays. Signing does not hide anything: records are still readable in transit, and someone on the path can still drop them. The SHA-256 and HMAC code is in `src/lib.rs` and is tested against the published FIPS and RFC 4231 vectors and against Python's `hmac`.

What to know before relying on it:

- **It is UDP: unencrypted and lossy.** Send to a collector on a private network or over a VPN such as WireGuard, or to a log agent on `127.0.0.1` that relays over TLS. Do not send across the open internet.
- **Delivery is best effort.** If the collector is down or slow, datagrams are dropped; the observer never waits and never retries. The local journal is always written and stays the record of truth.
- **The per-source budget applies.** A flood against the sensor cannot be turned into a flood against the collector.
- **Fields are the journal's, escaped the same way**, so `detail` and `user_agent` never contain control characters. Empty fields are empty strings.
- **Heartbeats.** Once a minute the sensor also sends a record of kind `heartbeat`, with source `0.0.0.0`, so a receiver can tell "nothing happened" from "the sensor is dead". `sentinelpot-alert` does this for you. Heartbeats are not journaled.
- **The destination is a numeric address.** The observer does not resolve names.

## Acting on detections

Nothing legitimate ever connects to a honeypot, so every record is a signal. What that signal is worth depends entirely on where the sensor sits.

| Where the sensor is | What a hit means | Sensible response |
|---|---|---|
| **Inside your network**, on an address nothing should talk to | A machine you own is scanning or has been compromised, or someone is inside. Rare and serious. | Alert a person immediately on any record. Identify the source host and investigate it. |
| **On the public internet** | Background noise: thousands of bots a day, none of them aimed at you. | Do not alert per record. Collect, summarise, and use the data. |

For a public sensor, in rough order of value:

1. **Keep the evidence off the box.** Turn on `forward`. Everything else builds on this.
2. **Look for change, not volume.** Review `observer-status` daily or chart the forwarded data. A new URL in the top requests often tracks a newly exploited vulnerability; a new port in demand shows what is being hunted this week.
3. **Protect your real servers with what it learns.** An address that touched the honeypot has no business reaching production. Feed sources into a firewall set on those servers, with care:
   - Block for hours or days, never permanently. Addresses are reassigned and shared.
   - Keep an allowlist of your own addresses, monitoring services and partners, checked before any block.
   - Prefer sources seen doing something specific (requesting `/.env`, speaking SSH) over every `silent` scan, which includes benign research scanners.
   - Cap the size of the blocklist and expire entries automatically.
4. **Report or share**, if you want to contribute: abuse contacts and community blocklists accept this kind of data. Check their submission rules first.

This repository includes both collector-side pieces. For internal sensors, [`collector/sentinelpot-alert`](docs/INTERNAL.md) posts to a webhook or runs your own command when a sensor is touched, with grouping and an hourly cap, reports sensors that fall silent, recognises planted decoy files and credentials (`sentinelpot-decoy` makes them), and has an optional read-only console. For servers protected by `ufw`: [`collector/sentinelpot-blocklist`](docs/BLOCKLIST.md) turns honeypot records into temporary `ufw deny` rules, with an allowlist, a cap, automatic expiry and a dry-run mode that is on by default.

What not to do:

- **Do not strike back.** Scanning, exploiting or flooding a source is illegal in most places, and the source is usually someone else's compromised machine.
- **Do not let the sensor take action itself.** It only observes and forwards, by design. Anything that blocks or alerts should run on the collector, where a bug or a compromise of the sensor cannot be turned against your network.
- **Do not act on a single record automatically** where the action is disruptive. Automated blocking belongs on addresses you could afford to block by mistake.

## What to expect

**Footprint**, with default settings:

| Resource | Expectation |
|---|---|
| Memory | About 3 MB. If an attacker fills all 4,096 connections with unfinished requests, about 40 MB; the unit caps it at 64 MB. |
| Disk | At most 16 MB (two 8 MB files). A record is typically under 120 bytes and never more than about 1.8 KB. |
| CPU | 10 to 17 µs per connection in the measurements below. An internet-facing sensor seeing a few connections per second uses effectively none. |
| Descriptors | `max_sessions` plus about 16. The unit allows 8,192. |
| Threads | One. |

**Throughput**, measured on loopback with 4 vCPUs shared between the load generator and the server, one short-lived connection per request, 5 s per cell. Each baseline does the same job (read, classify, log the source and request line, answer 404, close) with its stock tooling.

| 128 concurrent HTTP clients | req/s | p99 ms | server CPU µs/req | peak RSS MB |
|---|--:|--:|--:|--:|
| **observer** | 59,300 | 3.4 | 16.2 | 2.5 |
| Go `net/http` | 47,528 | 8.5 | 42.2 | 16.2 |
| Rust std, thread per connection | 12,509 | 14.5 | 167.9 | 2.7 |
| Python asyncio | 12,148 | 15.6 | 81.4 | 20.7 |
| OpenCanary 0.9 HTTP module | 6,893 | 25.4 | 140.5 | 64.0 |

| 64 HTTP clients while idle connections are held open | 1,000 idle: req/s | 8,000 idle: req/s | 8,000 idle: peak RSS MB |
|---|--:|--:|--:|
| **observer** | 71,660 | 31,700 | 2.7 |
| Go `net/http` | 50,022 | 45,576 | 216.6 |
| Rust std, thread per connection | 10,343 | 10,833 | 12.0 |
| Python asyncio | 12,134 | 10,573 | 77.5 |
| OpenCanary 0.9 HTTP module | 5,825 | 5,946 | 77.7 |

How to read this:

- These are loopback numbers with the load generator competing for the same cores. They rank the servers; they are not capacity figures for your host. Nothing here has been measured on a real network interface. CPU per request is the column that transfers best.
- 8,000 idle connections exceed the 4,096-session table, so the observer keeps evicting, journaling each eviction, while the client keeps reconnecting. Its throughput falls below Go's there. Go holds every connection instead and uses 80 times the memory. Raise `max_sessions` if you prefer that trade.
- OpenCanary logs more per request and emulates more services. The comparison shows cost per connection, not equivalent features.
- These figures were taken with version 0.2. Since 0.6 the replies are complete nginx pages and cost roughly 15% more processor time per request.
- Under load the observer makes four system calls per connection (`accept4`, `recv`, `send`, `close`) and spends about 98% of its CPU inside the kernel's TCP stack. System-call entry is about 2% of the cost, so an io_uring version would not be measurably faster and is not planned.

Reproduce with `python3 bench/run.py`; see [bench/README.md](bench/README.md).

## Security model

What the observer does to protect the host it runs on:

| Risk | Mitigation |
|---|---|
| Memory-safety bug reachable from the network | Written in Rust. The `unsafe` blocks are direct system calls on buffers the process owns. Input is only ever compared against fixed prefixes and copied, escaped, into the journal. |
| Compromised process used to attack others | The process never calls `connect()`, with or without forwarding. The systemd unit removes that system call entirely, along with every privileged one, so no outbound TCP connection is possible. The unit cannot restrict UDP by destination; if that matters, add a firewall rule that drops outbound traffic from the sensor except to your collector. |
| Running as root | With systemd: a throwaway `DynamicUser` holding only the capability to bind low ports. Without systemd: binds, then permanently switches to `run_as` and sets `no_new_privs` before reading any network data. |
| Filesystem access | The unit makes the whole filesystem read-only except `/var/lib/sentinelpot`, hides `/home`, `/proc` entries of other processes and devices. `systemd-analyze security` rates it 1.5 ("OK"). |
| Memory or descriptor exhaustion | All memory is allocated at startup. Sessions are capped; the oldest is evicted when full. |
| Disk exhaustion | The journal is two files of bounded size. A full disk makes the observer report the error and keep running. |
| One source flooding the journal to erase evidence | Per-source record budget per minute. |
| Log injection, terminal escapes, HTML injection in reports | Journal fields are escaped to printable ASCII; `tools/report.py` HTML-escapes every value. |
| Journal exposure | Created with mode `0640`, never written through a symlink. |
| Forged records driving a downstream blocker | Optional HMAC-SHA256 signature on every forwarded record; the key is root-only on disk. |
| SSH handshakes used to exhaust the processor | Half a millisecond each, and at most 200 per second. |
| Supply chain | One direct dependency (`libc`), pinned by `Cargo.lock`. |

### Before exposing it to the internet

1. **Use a dedicated machine or VM.** Never run a honeypot next to production workloads or data.
2. **Check your hosting terms.** Some providers restrict honeypots.
3. **Free the ports you want.** To take port 22, move the real `sshd` first and confirm you can still log in.
4. **Keep the firewall default-deny for everything you did not list**, and restrict your own management access by source address.
5. **Decide what you are allowed to keep.** Source addresses are personal data in many jurisdictions. Use `capture = none` if in doubt, and avoid `prefix` unless you intend to keep typed credentials.
6. **Keep the host patched.** The observer's hardening does not protect the rest of the machine.

### Container

```sh
docker build -t sentinelpot .
docker run -d --name sentinelpot --read-only --cap-drop ALL --security-opt no-new-privileges \
    -p 80:80 -p 3306:3306 -p 5432:5432 -v sentinelpot:/var/lib/sentinelpot sentinelpot
docker exec sentinelpot /status /var/lib/sentinelpot/events.log
```

The image holds the static binaries and nothing else: no shell, no package manager, no root user. Mount your own file over `/etc/sentinelpot/observer.conf` to change what it listens on. Docker's default port publishing can hide the real source address in some setups (rootless mode, IPv6 to IPv4); check with a connection from another machine, and use `--network host` if it does.

### Without systemd

```sh
sudo install -d -o 65534 -g 65534 -m 0750 /var/lib/sentinelpot
sudo observer --config /etc/sentinelpot/observer.conf
```

Started as root, the observer binds its ports, switches to `run_as` (default `65534:65534`) and only then opens the journal, so the journal directory must be writable by that identity. The system-call and filesystem restrictions in the table above come from the systemd unit and do not apply here; run it in a container or VM instead.

## Development

```sh
cargo test --release                 # unit tests
python3 tools/compare_real.py 31000 32000   # decoys against the genuine programs, if you have them running
python3 tests/observer_smoke.py      # observer integration tests against target/release
python3 tests/blocklist_test.py      # ufw blocklist collector
python3 tests/alert_test.py          # alert collector, including observer-to-webhook end to end
```

The integration tests cover each persona, journal escaping, capture levels, an idle-connection flood, rate limiting, rotation, forwarding to a live and to a dead collector, configuration errors and, when run as root, the privilege drop.

Build the Debian packages locally with `scripts/package-deb.sh` (add `aarch64-unknown-linux-musl` for ARM); they land in `dist/`. `sudo tests/deb_test.sh` installs, exercises and purges them, and on a machine with systemd running also starts the services and checks their sandboxing. Run it only on a disposable machine.

Publishing a release: set the version in `Cargo.toml`, commit, then push a matching tag (`git tag v0.6.0 && git push origin v0.6.0`). The release workflow tests, builds the archives and Debian packages for both architectures, installs and runs the packages under systemd, and attaches everything with checksums.

`cargo build --release --features uring` also builds `sentinelpot-uring`, an experimental io_uring sensor that only counts connections. It is not installed and is the only code that uses the optional `io-uring` crate.

## License and security

Licensed under the [Apache License 2.0](LICENSE). To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Known limits

- Linux only, one thread, one process.
- Low interaction: every login is refused. There is no shell and no file to open.
- A careful attacker can still tell. TLS is not offered anywhere, so `rdp` ends where encryption would start. The software versions are those of late 2026 and will age. An operating-system fingerprint says Linux whatever the Windows personas claim. Choose personas that tell one story per sensor.
- The SSH cryptography in `src/bin/observer/crypto.rs` is written for this decoy: correct against the published test vectors and OpenSSH, but not hardened against timing attacks. It protects only the attacker's own session. Do not reuse it.
- At most 200 SSH handshakes per second are completed; beyond that connections are closed, so that a flood cannot take the processor.
- Release archives are built and tested for x86_64 and ARM64; the ARM64 build has only been run under emulation.
- A request that arrives split across packets is classified from its first packet only.
- The per-source budget is best-effort: it uses a fixed 4,096-entry table, so two sources that share an entry reset each other's count.
- Forwarding is UDP syslog only: optionally signed, but not encrypted, with no delivery guarantee and no resending of records missed while the collector was down.
- Throughput has been measured only on loopback. The systemd unit has been verified with `systemd-analyze`, not yet exercised on a running host.
