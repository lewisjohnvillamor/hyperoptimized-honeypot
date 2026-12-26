# Security policy

sentinelpot is a security tool that is meant to be attacked, so reports of weaknesses in it are especially welcome.

## Reporting a vulnerability

Please report privately, not in a public issue:

1. Open the repository's **Security** tab and choose **Report a vulnerability**.
2. Describe what you found, how to reproduce it, and which version or commit you tested.

You should get a first reply within a week. Please allow a reasonable time for a fix before publishing details.

## What counts

- Anything that lets network input crash the observer, exhaust its memory or descriptors beyond the configured bounds, or stop it recording.
- Escapes from the journal's field escaping: a record that can contain a tab, newline or control character, or forge another record.
- Ways to make `sentinelpot-blocklist` or `sentinelpot-alert` act on records that were not produced by a configured sensor, or to block an allowlisted or non-public address.
- In the hub: seeing or changing anything of another client, signing in without the right, or a site key doing more than reporting for its own site.
- Weaknesses in the forwarded-record signature (`src/lib.rs`, `collector/`).
- Privilege, sandbox or file-permission mistakes in the binaries, installers or systemd units.

## What does not

- The sensor can be identified as a honeypot. It is low-interaction by design.
- Forwarded records are readable in transit. Signing provides authenticity, not confidentiality; this is documented.
- Findings that require root on the machine running the tool.

## Supported versions

Only the latest commit on `main` is supported.
