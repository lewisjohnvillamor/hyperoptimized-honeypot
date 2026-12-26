# sentinelpot hub

One console for the honeypot sensors of many clients. Each client's site keeps
running on its own; its alert tool also reports here, outward over HTTPS, so
nothing has to be opened at the client.

```text
client A:  sensors ──▶ sentinelpot-alert ──┐
client B:  sensors ──▶ sentinelpot-alert ──┼──HTTPS──▶ hub ◀── you (all clients)
client C:  sensors ──▶ sentinelpot-alert ──┘               ◀── each client (only their own)
```

- **Overview** of every site, what needs attention first.
- **Alerts** in plain words, with what to do about each, and a note when closed.
- **Silent sites** are noticed, which nothing at the site itself can do.
- **Monthly report** per client, made to be printed or saved as PDF.
- **Separate access:** a client's people see that client and nothing else.

One Python file (3.8 or later), no packages, data in one SQLite file.

## Set it up

For one site you do not need this: the console built into `sentinelpot-alert` is enough. You need a small server and a name pointing to it, such as `console.example.com`.

1. **Install** the hub and Caddy, which provides HTTPS:

   ```sh
   sudo apt install -y caddy
   sudo apt install ./sentinelpot-hub_*_all.deb      # or, from a checkout: sudo hub/install.sh
   ```

2. **Configure.** Set `url`, `name` and `webhook` in `/etc/sentinelpot-hub/hub.conf`. Copy `Caddyfile.example` (in `/usr/share/doc/sentinelpot-hub/` or `hub/`) to `/etc/caddy/Caddyfile` with your name in it. Then:

   ```sh
   sudo sentinelpot-hub --check
   sudo systemctl enable --now sentinelpot-hub
   sudo systemctl reload caddy
   ```

   Open ports 80 and 443 in the firewall. Port 8095 stays closed.

3. **Make your own account.** This prints a link to choose your password:

   ```sh
   sudo sentinelpot-hub --add-provider you@example.com
   ```

   Then turn on two-step sign-in under **Account**. Your account sees every client.

4. **Connect a site.** In the console: **Clients**, add the client, add a site. It shows the key and the exact lines for that site's alert host, which needs sentinelpot-alert 0.7 or later.

5. **Invite the client's people** from the same page. The console sends no email: it shows you a link, and you pass it on.

## Look after it

| Task | How |
|---|---|
| Back up, while it runs | `sudo sentinelpot-hub --backup /var/lib/sentinelpot-hub/backup-$(date +%F).db`, then copy it elsewhere |
| Lost your password or phone | Step 3 again; it resets both |
| A client's person lost theirs | **Reset sign-in** on the client's page |
| A site key leaked | **Replace the key** on the site's page |
| Is it up? | `https://console.example.com/healthz` answers `ok`. Watch this from outside: nothing else tells you if the hub itself is down. |

## What protects the data

- Every query for client data carries the reader's own client; the tests try every page and action across two clients.
- Passwords are stored with scrypt; site keys, sessions and links as hashes only. Sign-ins end after 12 hours. Guessing is slowed per address and per account.
- Forms carry a token and must come from the console's own address. Pages run no script at all and escape everything sites send.
- A site key can only add alerts and status for its own site. It cannot read anything.
- Actions on a client are listed under its **History**.

## Before real customers depend on it

This is a first version. It has been tested by its author only.

- Have someone else review its security. It holds, in one place, news of break-ins at every client.
- Encrypt backups. The database is readable to whoever has the file, including the two-step sign-in secrets.
- You will be processing personal data for your clients (addresses, account names). That usually needs a written agreement with each of them.
- One server, one process, no failover. When it is down, sites keep their alerts for a day and still notify through their own webhook.
- There is no email, and no separate roles among your own staff: every provider account can do everything.

## License

The hub is licensed under the [GNU AGPL, version 3 or later](LICENSE). You may host it for paying clients. If you change it, offer your users the changed source.
