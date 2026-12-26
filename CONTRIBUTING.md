# Contributing

Thank you for looking. In order of how much they help right now:

1. **Run it and tell us how it went**, good or bad. Open an issue with the "I tried it" form.
2. **Compare a decoy with the real thing**, above all Windows: `smb`, `rdp` and `mssql` have never been compared with a real Windows server. `tools/compare_real.py` shows how it is done for the others.
3. **Review the security** of the hub and of the parsers that face the network. Please report weaknesses privately; see [SECURITY.md](SECURITY.md).
4. **Fix something.** For anything large, open an issue first, so that no work is wasted.

## Working on the code

```sh
cargo test --release                              # sensor, unit tests
cargo build --release --bins
python3 tests/observer_smoke.py                   # sensor, with real clients where installed
python3 tests/alert_test.py                       # alert tool
python3 tests/blocklist_test.py                   # ufw blocklist
python3 hub/hub_test.py                           # console
```

What we hold to:

- **Few dependencies.** The sensor uses `libc` and nothing else; the Python tools use the standard library and run on 3.8.
- **Nothing an attacker sends is trusted**, kept beyond a short escaped summary, or able to stop the sensor. A change to a parser comes with hostile input in its test.
- **Passwords are never recorded.**
- **Claims are checked.** If the documentation says it, something tests it, or it says that it is untested.
- A bug fix comes with a test that fails without it.

## Licenses

Contributions to `hub/` are under the GNU AGPL 3.0 or later, all others under the Apache License 2.0, the same as the files they change.
