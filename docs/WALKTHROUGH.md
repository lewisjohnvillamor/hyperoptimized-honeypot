# Walkthrough: from a fresh server to a running honeypot

This takes about 15 minutes. It assumes a new Ubuntu or Debian VPS that you reach over SSH as a user with `sudo`. Other systemd distributions work the same way apart from the package and firewall commands.

You will:

1. [Prepare the server](#1-prepare-the-server)
2. [Install the observer](#2-install-the-observer)
3. [Test it on loopback](#3-test-it-on-loopback)
4. [Move your real SSH out of the way](#4-move-your-real-ssh-out-of-the-way) (only if you want the honeypot on port 22)
5. [Choose the ports to expose](#5-choose-the-ports-to-expose)
6. [Open the firewall and start](#6-open-the-firewall-and-start)
7. [Confirm it works from outside](#7-confirm-it-works-from-outside)
8. [Read what it catches](#8-read-what-it-catches)
9. [Day-to-day management](#9-day-to-day-management)

If something goes wrong, see [Troubleshooting](#troubleshooting) at the end.

> **Use a server that holds nothing else.** A honeypot invites hostile traffic on purpose. Do not put it on a machine with production services or data, and check that your hosting provider allows honeypots.

## 1. Prepare the server

Bring the system up to date and confirm it runs systemd:

```sh
sudo apt update && sudo apt upgrade -y
systemctl --version | head -1
```

Any systemd from 247 onward (Debian 11, Ubuntu 22.04 or newer) supports every option the service uses.

## 2. Install the observer

Pick one of the routes.

### Quickest: the Debian package

On Debian or Ubuntu, download `sentinelpot_VERSION-1_amd64.deb` (or `_arm64.deb`) from the [releases page](https://github.com/lewisjohnvillamor/hyperoptimized-honeypot/releases), check it against its `.sha256`, then:

```sh
sudo apt install ./sentinelpot_*.deb
```

It installs exactly what the table further down lists, under `/usr/bin` instead of `/usr/local/bin`, and does not start anything. Continue at [step 3](#3-test-it-on-loopback).

### Also quick: a release archive

No compiler or toolchain needed. Download the archive for your server's architecture (`x86_64` or `aarch64`) from the [releases page](https://github.com/lewisjohnvillamor/hyperoptimized-honeypot/releases), check it against the published `.sha256`, then:

```sh
tar xzf sentinelpot-*-linux.tar.gz && cd sentinelpot-*/
sudo ./install.sh
```

If there is no release for the version you want, use one of the routes below.

### Route A: build on the server

Simplest if you do not mind installing a compiler on the server.

```sh
sudo apt install -y git gcc curl
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
. "$HOME/.cargo/env"

git clone https://github.com/lewisjohnvillamor/hyperoptimized-honeypot
cd hyperoptimized-honeypot
cargo build --release --locked --bin observer --bin status
sudo ./install.sh
```

Build as your own user, then run only `install.sh` with `sudo`; root does not have `cargo` on its path.

### Route B: build elsewhere, copy one archive

Keeps the server free of build tools. On your own Linux machine:

```sh
git clone https://github.com/lewisjohnvillamor/hyperoptimized-honeypot
cd hyperoptimized-honeypot
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl --bin observer --bin status
cp target/x86_64-unknown-linux-musl/release/observer ./observer
cp target/x86_64-unknown-linux-musl/release/status ./observer-status
tar czf sentinelpot.tgz observer observer-status install.sh deploy
scp sentinelpot.tgz you@your-server:
```

For an ARM server, use `aarch64-unknown-linux-musl` in both places; you will also need a cross-linker for that target.

Then on the server:

```sh
mkdir sentinelpot && tar xzf sentinelpot.tgz -C sentinelpot && cd sentinelpot
sudo ./install.sh
```

### What the installer did

| Installed | Purpose |
|---|---|
| `/usr/local/bin/observer` | The honeypot. |
| `/usr/local/bin/observer-status` | Summarises the journal. |
| `/etc/sentinelpot/observer.conf` | Your configuration. Never overwritten by a later install. |
| `/etc/systemd/system/observer.service` | The service definition, not yet started. |

Nothing is listening yet, and the default configuration only listens on loopback.

## 3. Test it on loopback

Start the service with the default configuration and make sure the whole chain works before exposing anything:

```sh
sudo systemctl start observer
systemctl is-active observer
curl -i http://127.0.0.1:8089/hello
sudo observer-status /var/lib/sentinelpot/events.log
```

You should see `active`, an `HTTP/1.1 404 Not Found` reply, and a summary listing one `http` record for `GET /hello HTTP/1.1` from `127.0.0.1`.

If `is-active` prints `failed`, stop here and read [The service will not start](#the-service-will-not-start).

## 4. Move your real SSH out of the way

Skip this step if you do not want the honeypot on port 22.

Port 22 is the most scanned port on the internet, so it is the most valuable one to give the honeypot. Your real SSH daemon must move first. **Keep your current SSH session open throughout** and test the new port from a second terminal before closing it.

Choose a port, for example 2222, and set it:

```sh
echo 'Port 2222' | sudo tee /etc/ssh/sshd_config.d/10-port.conf
sudo sshd -t
```

`sshd -t` prints nothing when the configuration is valid. Apply it:

```sh
# Ubuntu 22.10 and newer, where SSH is socket-activated:
sudo systemctl daemon-reload && sudo systemctl restart ssh.socket

# Debian, older Ubuntu, and most other distributions:
sudo systemctl restart ssh        # the unit is called sshd on some systems
```

If a firewall is already active, allow the new port now (`sudo ufw allow 2222/tcp`). Also allow it in your provider's cloud firewall or security group if you use one.

From a **second terminal** on your own machine:

```sh
ssh -p 2222 you@your-server
```

Only continue once that login works. Then confirm port 22 is free:

```sh
sudo ss -ltnp | grep ':22 ' || echo "port 22 is free"
```

If SSH is still listening on 22, `/etc/ssh/sshd_config` has its own uncommented `Port 22` line. SSH listens on every `Port` it finds, so comment that one out and apply again.

## 5. Choose the ports to expose

Edit the configuration:

```sh
sudo nano /etc/sentinelpot/observer.conf
```

Replace the loopback `listen` line with the ports you want. A common starting set:

```ini
listen = 0.0.0.0:22 ssh
listen = 0.0.0.0:23 telnet
listen = 0.0.0.0:80 http
listen = 0.0.0.0:8080 http

journal = /var/lib/sentinelpot/events.log
```

Leave out the port 22 line if you skipped step 4. To cover IPv6 as well, write a line as `listen = [::]:80 http`; on Linux that normally accepts IPv4 on the same port, so do not list both forms for one port.

The other settings have sensible defaults. The two most worth a decision now:

| Setting | Choose |
|---|---|
| `capture` | `summary` (default) keeps the HTTP request line, User-Agent and SSH client string. `none` keeps addresses and ports only. `prefix` also keeps the first 64 bytes of anything else, which on the telnet port means the usernames and passwords bots type. |
| `journal_max_bytes` | `8M` (default) holds roughly 70,000 to 100,000 records per file, two files. Raise it if you want longer history. |

To send a copy of every record to another machine as it happens, add `forward = COLLECTOR_IP:514`. This is strongly recommended for a public sensor; see [Forward records](REFERENCE.md#forward-records) for the format and its limits, and [Acting on detections](REFERENCE.md#acting-on-detections) for what to do with the data.

Validate before applying. This prints the effective settings, or the line number of any mistake:

```sh
observer --check --config /etc/sentinelpot/observer.conf
```

## 6. Open the firewall and start

Allow exactly the ports you listed, plus your management SSH port. With `ufw`:

```sh
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 2222/tcp        # your real SSH port; use 22 if you skipped step 4
sudo ufw allow 22,23,80,8080/tcp
sudo ufw enable
sudo ufw status
```

Double-check that your real SSH port is in the list **before** running `ufw enable`, or you will lock yourself out. If your provider has its own firewall or security groups, open the same ports there.

Apply the new configuration and make the service start on boot:

```sh
sudo systemctl enable observer
sudo systemctl restart observer
journalctl -u observer -n 10 --no-pager
```

The log should show one `listening on` line per port and a line with the journal path and the unprivileged uid it runs as.

## 7. Confirm it works from outside

From your own machine, not the server:

```sh
curl -i http://YOUR_SERVER_IP/test-from-outside
nc YOUR_SERVER_IP 22        # prints an SSH-2.0-OpenSSH banner; press Ctrl-C
```

Back on the server:

```sh
sudo tail -n 5 /var/lib/sentinelpot/events.log
```

You should see your own public address with an `http` record for `/test-from-outside` and a `silent` or `tcp` record on port 22.

On a public address, real scanners usually appear within minutes.

## 8. Read what it catches

```sh
sudo observer-status /var/lib/sentinelpot/events.log
```

```text
records   1842   distinct sources 311   unparseable lines 0
period    2026-12-01 19:14:34Z .. 2026-12-02 07:02:10Z (11.8 h)

by kind
       911  silent
       502  http
       263  ssh
       166  tcp

by local port
       798  22
       611  80
       ...

top sources
       120  203.0.113.9
       ...

top HTTP requests
        41  GET /.env HTTP/1.1
        37  GET /wp-login.php HTTP/1.1
       ...
```

Other views:

```sh
sudo observer-status --top 50 /var/lib/sentinelpot/events.log     # longer rankings
sudo observer-status --json /var/lib/sentinelpot/events.log       # for scripts
sudo tail -f /var/lib/sentinelpot/events.log                      # live
```

Each line of the journal is tab-separated:

```text
unix_seconds  source_ip  source_port  local_port  kind  bytes  detail  user_agent
```

so ordinary tools work on it:

```sh
# every SSH client string seen, most common first
sudo awk -F'\t' '$5=="ssh"{print $7}' /var/lib/sentinelpot/events.log | sort | uniq -c | sort -rn | head

# everything one address did
sudo grep -P '\t203\.0\.113\.9\t' /var/lib/sentinelpot/events.log
```

The `kind` column means:

| Kind | Meaning |
|---|---|
| `http`, `ssh`, `tls` | The client opened with that protocol. |
| `tcp` | The client sent something else. |
| `silent` | The client connected and sent nothing: a port scan or banner grab. |
| `ratelimited` | That address exceeded its per-minute budget. Written once; its further connections that minute are answered but not recorded. |

## 9. Day-to-day management

| Task | Command |
|---|---|
| Is it running? | `systemctl status observer` |
| Service messages and errors | `journalctl -u observer` |
| Change settings | Edit `/etc/sentinelpot/observer.conf`, run `observer --check --config /etc/sentinelpot/observer.conf`, then `sudo systemctl restart observer` |
| Stop temporarily | `sudo systemctl stop observer` |
| Stop and disable on boot | `sudo systemctl disable --now observer` |
| Upgrade | `git pull`, rebuild, `sudo ./install.sh`, `sudo systemctl restart observer`. Your configuration and journal are kept. |
| Keep a copy of the journal | `sudo cp /var/lib/sentinelpot/events.log* /somewhere/safe/` |
| Clear the journal | `sudo systemctl stop observer && sudo rm /var/lib/sentinelpot/events.*; sudo systemctl start observer` |
| Remove | `sudo ./install.sh --uninstall`, then delete `/etc/sentinelpot` and `/var/lib/sentinelpot` if you no longer want them |

The journal never grows past twice `journal_max_bytes`. When the live file is full it becomes `events.previous`, replacing the older one, so copy the files elsewhere on a schedule if you want history beyond that.

## Troubleshooting

### The service will not start

Look at the reason first:

```sh
journalctl -u observer -n 20 --no-pager
```

| Message | Cause and fix |
|---|---|
| `cannot listen on 0.0.0.0:22: Address already in use` | Something else holds the port. Find it with `sudo ss -ltnp \| grep ':22 '`. For port 22, complete step 4. |
| `observer.conf: line N: ...` | A mistake in the configuration at that line. Fix it and run `observer --check` again. |
| `cannot open journal ...: Permission denied` or `Read-only file system` | The `journal` path is outside `/var/lib/sentinelpot`. The service may only write there; set `journal = /var/lib/sentinelpot/events.log`. |
| `cannot listen on ...: Cannot assign requested address` | The address in a `listen` line is not one this server has. Use `0.0.0.0` to mean all of them. |
| No message from the observer, status shows `code=killed, signal=SYS` or an immediate exit | A sandbox setting in the unit is rejecting something on your system. See below. |

The service file applies a strict sandbox that has been checked with `systemd-analyze` but not yet exercised on every distribution. If the observer runs fine by hand but not as a service, relax the system-call filter to find out whether that is the cause:

```sh
sudo systemctl edit observer
```

Add, save and restart:

```ini
[Service]
SystemCallFilter=
SystemCallFilter=@system-service
```

If that fixes it, please open an issue with your distribution and `systemctl --version`. The rest of the sandbox stays in force; what you lose is the block on outbound connections, so add an equivalent rule to your firewall.

### It runs, but nothing arrives from outside

Work inwards:

1. On the server, `curl -i http://127.0.0.1/` (or whichever port). If this fails, the observer is not listening there: check `journalctl -u observer` for the `listening on` lines.
2. `sudo ss -ltnp | grep observer` should show each port bound to `0.0.0.0`, not `127.0.0.1`.
3. `sudo ufw status` should list each port.
4. Check your provider's cloud firewall or security group. This is the most common cause.

### Forwarded records do not arrive

1. `journalctl -u observer` should show `forwarding records to IP:PORT`. If not, the `forward` line is missing or commented out.
2. On the collector, run `sudo tcpdump -ni any udp port 514` and make a test request to the sensor. Nothing arriving means a firewall between the two is dropping UDP; check the collector's firewall and any cloud security group.
3. If packets arrive but your collector shows nothing, its UDP syslog input is not enabled or is bound to a different port or address.

The observer cannot tell whether a UDP datagram was received, so it reports only local send failures.

### Records are missing for my own tests

The default budget is 120 records per minute per source address. Past that the journal shows one `ratelimited` line for you and nothing more until the next minute. Set `rate_limit_per_minute = 0` while testing.

### I locked myself out of SSH

Use your provider's web or serial console to log in, then either restore port 22 for SSH (`sudo rm /etc/ssh/sshd_config.d/10-port.conf`, comment out the port 22 `listen` line, restart both services) or allow your SSH port in the firewall.

### Run it without systemd

See [Without systemd](REFERENCE.md#without-systemd) in the reference.
