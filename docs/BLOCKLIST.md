# Blocking honeypot sources with ufw

`sentinelpot-blocklist` runs on the servers you want to protect. It reads what the honeypot sees and, for sources that hit the honeypot repeatedly, adds a temporary `ufw deny from ADDRESS` rule, which it removes again when the block ends.

```text
  honeypot sensor (separate, disposable machine)         your server (ufw)
  ┌────────────────────────┐   records    ┌──────────────────────────────────┐
  │ observer               │ ───────────▶ │ sentinelpot-blocklist ──▶ ufw    │
  └────────────────────────┘              └──────────────────────────────────┘
```

**Install only this tool on a production server. The honeypot itself stays on its own machine**: it exists to attract hostile traffic, and that does not belong next to real services.

It is one Python file using only the standard library. Python and `ufw` are the only requirements, and any server that has `ufw` has both.

## Read this before turning it on

An automatic blocker on a live server can lock out the wrong people. The tool is built to make that hard, but three things are yours to get right:

1. **Fill in `allow` first.** List the addresses you administer the server from, office and VPN ranges, monitoring, payment and partner systems. Allowlisted addresses are never blocked, whatever the honeypot reports.
2. **Run in dry-run for a few days.** It is the default. The log shows every block it would have made; check that none of them is someone you know.
3. **Protect the path the records travel.** Whoever can feed this tool records can make it block addresses. Over the internet, use signed forwarding. See [Choosing how records arrive](#choosing-how-records-arrive).

It will not help if your server sits behind a load balancer, CDN or reverse proxy on another machine: `ufw` then only ever sees the proxy's address, never the attacker's. Block at the proxy instead.

## What it will and will not do

| Behaviour | Detail |
|---|---|
| Blocks after repeated hits | 3 counted records from one source within 10 minutes, by default. One `ratelimited` record from the sensor blocks at once. |
| Ignores bare scans | `silent` records (connected, sent nothing) do not count unless you add them to `block_kinds`. |
| Blocks are temporary | 24 hours by default, then removed. |
| Never blocks | Allowlisted networks, private, loopback, link-local and other non-public addresses, this server's own addresses, and the sensors. |
| Bounded | At most 500 blocks (configurable to 5,000) and at most 30 new blocks a minute. When full, the block closest to expiry makes room. |
| Only touches its own rules | It adds rules tagged with the comment `sentinelpot` and removes only addresses recorded in its state file. Your other `ufw` rules are never modified. |
| Your own bans | If you already have a `ufw deny from` rule for an address, the tool leaves it alone and never removes it. |
| Rule position | Rules are added with `ufw prepend`, so they take effect ahead of your `allow` rules. |
| Existing connections | A block stops new connections. A connection already open when the block lands is not cut. |

## Install

On the server to protect, from a checkout or a copy of the `collector/` directory:

```sh
sudo apt install ./sentinelpot-blocklist_*_all.deb   # Debian or Ubuntu, from the releases page
```

Or, from a checkout or a copy of the `collector/` directory:

```sh
sudo collector/install.sh
```

This installs `/usr/local/sbin/sentinelpot-blocklist`, `/etc/sentinelpot/blocklist.conf` and a systemd unit. Nothing is started, and dry-run is on.

## Choosing how records arrive

| | Signed UDP | Plain UDP | Pulled over SSH |
|---|---|---|---|
| How | The sensor sends each record as it happens, with an HMAC-SHA256 signature. | The same, unsigned. | This server fetches the sensor's journal every few minutes. |
| Delay before a block | Seconds | Seconds | Up to the schedule interval |
| Proof the record came from the sensor | Yes, by shared secret | **No.** Sender addresses can be forged. | Yes, by SSH |
| Use when | The machines reach each other over the internet. **The usual choice.** | Both are on a private network or VPN you control. | You would rather not open a UDP port at all. |

Never use plain UDP across the internet: anyone who learns the port could forge records from the sensor's address and have this server block addresses of their choosing.

### Method 1: forwarded over UDP, signed

**On the sensor.** `install.sh` already created a secret in `/etc/sentinelpot/forward.key`. In `/etc/sentinelpot/observer.conf`, with this server's public address:

```ini
forward = 203.0.113.20:5514
forward_key_file = /etc/sentinelpot/forward.key
```

```sh
sudo systemctl restart observer
journalctl -u observer -n 5 --no-pager      # expect: forwarding records to ... (syslog over UDP, signed)
sudo cat /etc/sentinelpot/forward.key       # copy this one line
```

**On this server.** Save the same secret, readable by root only:

```sh
sudo install -d -m 0755 /etc/sentinelpot
sudo sh -c 'umask 077; cat > /etc/sentinelpot/forward.key'      # paste the line, press Enter, then Ctrl-D
```

In `/etc/sentinelpot/blocklist.conf`, with this server's address and the sensor's public address:

```ini
allow = YOUR.ADMIN.ADDRESS
listen = 203.0.113.20:5514
sensor = 198.51.100.30
key_file = /etc/sentinelpot/forward.key
```

Let only the sensor reach the port, then start:

```sh
sudo ufw allow from 198.51.100.30 to any port 5514 proto udp
sentinelpot-blocklist --check
sudo systemctl enable --now sentinelpot-blocklist
journalctl -fu sentinelpot-blocklist          # expect: ... signed records only ...
```

With `key_file` set, the collector refuses any record that is unsigned, signed with a different key, altered after signing, dated more than two minutes from its own clock, or a copy of one it already counted. Both machines therefore need roughly correct clocks; the default time synchronisation on Ubuntu and Debian is enough.

What signing does not do: it does not encrypt (the addresses of whoever probed your honeypot are visible in transit), and it cannot stop someone on the network path from dropping records. Treat the secret like a password. If the sensor is ever compromised, generate a new one on both sides; until then an intruder holding it could have this server block addresses, within the cap, the allowlist and the per-minute limit.

To use plain UDP on a private network instead, leave out `forward_key_file` and `key_file`.

### Method 2: pulled over SSH

Leave `listen` unset. The collector then runs once per invocation, reading journal lines from standard input, and skips records it has already processed.

On this server, create a key used for nothing else:

```sh
sudo ssh-keygen -t ed25519 -N '' -f /root/.ssh/sentinelpot_pull
```

On the sensor, add the public key to `/root/.ssh/authorized_keys` as a single line that can do exactly one thing, print the journal:

```text
restrict,command="cat /var/lib/sentinelpot/events.previous /var/lib/sentinelpot/events.log 2>/dev/null" ssh-ed25519 AAAA...the-public-key...
```

The journal is readable only by root on the sensor, which is why the key is installed for root; the `restrict,command=` prefix means the key cannot open a shell, forward ports or run anything else.

Test it from this server. It should print journal lines and return:

```sh
sudo ssh -i /root/.ssh/sentinelpot_pull root@SENSOR_ADDRESS | tail -3
```

Then schedule it in `/etc/cron.d/sentinelpot-blocklist`:

```text
*/5 * * * * root ssh -i /root/.ssh/sentinelpot_pull -o BatchMode=yes root@SENSOR_ADDRESS | /usr/local/sbin/sentinelpot-blocklist --journal - 2>&1 | logger -t sentinelpot-blocklist
```

Do not enable the systemd service with this method; cron is what runs the tool. Read its output with `journalctl -t sentinelpot-blocklist`.

## Going live

1. With `dry_run = yes`, let it run for a few days. Look at what it would have done:

   ```sh
   journalctl -u sentinelpot-blocklist | grep 'would run'     # -t instead of -u for the cron method
   sentinelpot-blocklist --list
   ```

2. Look up any address you are unsure of. If it belongs to you, a customer or a service you rely on, add it to `allow`.
3. Keep a second way in, such as your provider's console, in case you block yourself anyway.
4. Set `dry_run = no`, then `sudo systemctl restart sentinelpot-blocklist` (nothing to restart for the cron method).
5. Confirm with `sudo ufw status | grep sentinelpot`.

Dry-run decisions are kept in a separate state file, so going live starts from an empty blocklist rather than assuming those blocks exist.

## Day to day

| Task | Command |
|---|---|
| What is blocked, and until when | `sudo sentinelpot-blocklist --list` |
| The same, as ufw sees it | `sudo ufw status \| grep sentinelpot` |
| Unblock one address now | `sudo sentinelpot-blocklist --unblock 203.0.113.9`, then add it to `allow` if it should never be blocked |
| Remove every block this tool made | `sudo sentinelpot-blocklist --flush` |
| Why something was blocked | `journalctl -u sentinelpot-blocklist \| grep 203.0.113.9` |
| Change settings | Edit `/etc/sentinelpot/blocklist.conf`, `sentinelpot-blocklist --check`, restart the service |
| Remove the tool | `sudo apt remove sentinelpot-blocklist`, or `sudo collector/install.sh --uninstall`; either flushes its rules first |

If you are locked out: log in through your provider's console and run `sudo sentinelpot-blocklist --flush`, or `sudo ufw status numbered` and `sudo ufw delete N` for the rule.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `dry_run` | `yes` | Log intended changes without touching ufw. |
| `allow = ADDRESS or CIDR` | none | Never block. Repeatable. |
| `listen = IP:PORT` | unset | Receive forwarded records over UDP on this address. |
| `sensor = IP` | none | Accept forwarded records only from this address. Repeatable; required with `listen`. |
| `key_file = PATH` | unset | The sensor's signing secret. When set, only correctly signed, fresh records are accepted. |
| `block_kinds` | `http ssh tls tcp ratelimited` | Record kinds that count against a source. Add `silent` to count bare scans. |
| `threshold` | `3` | Counted records within the window before a block. |
| `window_minutes` | `10` | The counting window. |
| `block_hours` | `24` | How long a block lasts. |
| `max_blocks` | `500` | Blocks held at once, up to 5,000. |
| `state` | `/var/lib/sentinelpot-blocklist/state.json` | Where blocks and counts are remembered across restarts. |

## Limits

- **Blocks only expire while the tool runs.** If the service is stopped or the cron job removed, existing blocks stay until you run `--flush`.
- **Each block is one ufw rule.** Adding or removing one takes ufw a moment, and thousands of rules slow packet filtering. That is why the cap is modest. For blocklists in the tens of thousands, use an nftables or ipset set instead of this tool.
- **Shared addresses.** A block on an address used by many people (mobile carriers, corporate gateways, VPN exits) blocks all of them. Short blocks and a threshold above 1 keep the cost of that low.
- **The pull method skips late records.** A record written in the same second as the newest one already processed is not counted.
- **Not yet exercised on a live host.** The tool is tested against the real `ufw` command on an inactive firewall and against a stand-in; the systemd units, the credential hand-off for the signing key and the SSH pull recipe have not been run on a real server. Dry-run first.
