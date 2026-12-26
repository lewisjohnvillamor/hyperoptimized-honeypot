# sentinelpot

**Find out when someone is inside your network.**

sentinelpot turns a spare machine into a decoy: a server that looks real, holds nothing, and that nobody has a reason to touch. When something does touch it, you get a message saying which machine it was and, often, whose account it tried.

```text
HONEYPOT LOGIN on fs02
10.0.4.17 tried to log in on port 445 of sensor 10.0.9.9 at 2026-12-24 09:14:03Z
account: user="jdoe" domain="CORP" host="LAPTOP7"
The name is what the client claimed. If the account is real, treat its password as stolen.
```

Because nothing legitimate ever connects, there are almost no false alarms. It is free, open source and runs entirely on your own machines.

![The console, showing three sites that need attention](docs/images/hub-overview.png)

<sub>The optional console for several sites, with made-up data.</sub>

## What you get

- **Convincing decoys:** SSH, web sign-in, telnet, FTP, MySQL, PostgreSQL and Redis checked against the real programs; Windows file sharing, Remote Desktop and SQL Server.
- **Whose account was used,** never the password.
- **Planted bait:** fake credentials and shortcuts to leave around your network, which tell you where an intruder has been.
- **Alerts** to Slack, Mattermost or your own script. They survive restarts and outages, and you are told if a sensor goes quiet.
- **Tiny and contained:** one 560 KB program using about 3 MB of memory, with no way to open connections of its own under systemd.
- **A console for many sites,** with a separate login for each office or client.

## Start in ten minutes

You need a spare Linux machine or small VM that holds nothing important, with systemd (Ubuntu 22.04 or Debian 12, or newer).

```sh
sudo apt update && sudo apt install -y git gcc curl python3
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
. "$HOME/.cargo/env"
git clone https://github.com/lewisjohnvillamor/hyperoptimized-honeypot
cd hyperoptimized-honeypot
cargo build --release --locked --bin observer --bin status

sudo ./install.sh                     # the decoy
sudo collector/install-alert.sh       # the alerts
sudo sentinelpot-setup                # asks what to look like, and where to send alerts
```

Then touch it from another computer, and a message should arrive within seconds:

```sh
nc -vz ADDRESS_OF_THE_DECOY 445       # or 22, for a Linux decoy
```

When there is a [release](https://github.com/lewisjohnvillamor/hyperoptimized-honeypot/releases), its `.deb` packages replace everything before `sentinelpot-setup`, and no compiler is needed.

## Where to next

| I want to | Read |
|---|---|
| Watch my office network properly, and plant decoys | [docs/INTERNAL.md](docs/INTERNAL.md) |
| See several offices or clients on one page | [hub/README.md](hub/README.md) |
| Put a sensor on the internet to see who scans me | [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md) |
| Block those scanners on my real servers | [docs/BLOCKLIST.md](docs/BLOCKLIST.md) |
| Look up a setting, a file format or how it is secured | [docs/REFERENCE.md](docs/REFERENCE.md) |

## Is it for you?

It is an alarm, not a lock: it tells you about an intruder who looks around, and does not stop them. It sees only what reaches it. A patient, skilled attacker can recognise it.

It is also young. It is tested heavily, on every change, but few people have run it on real networks yet. If you do, [tell us how it went](https://github.com/lewisjohnvillamor/hyperoptimized-honeypot/issues/new/choose): that is the most useful thing you can contribute now.

To study what attackers do after they get in, use [Cowrie](https://github.com/cowrie/cowrie) or [T-Pot](https://github.com/telekom-security/tpotce) instead.

## License

[Apache 2.0](LICENSE). The console in `hub/` is under the [GNU AGPL](hub/LICENSE): use and host it freely; if you change it and offer it to others, share your changes. To report a vulnerability, see [SECURITY.md](SECURITY.md). To help, see [CONTRIBUTING.md](CONTRIBUTING.md).
