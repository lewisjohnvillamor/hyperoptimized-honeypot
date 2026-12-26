#!/bin/sh
# Build Debian packages (for Debian, Ubuntu and derivatives):
#
#   sentinelpot            the sensor: static binaries, systemd unit, sample config
#   sentinelpot-alert      notify when a sensor is touched (Python, no other dependencies)
#   sentinelpot-blocklist  temporary ufw blocks from sensor records
#   sentinelpot-hub        console for many sites (AGPL)
#
#   scripts/package-deb.sh [TARGET]    default: x86_64-unknown-linux-musl
#
# Writes dist/<package>_<version>-1_<arch>.deb, each with a .sha256 beside it.
# Set DEB_MAINTAINER to "Name <address>" to put a real contact in the packages.
# Needs dpkg-deb (present on any Debian or Ubuntu system).
set -eu
cd "$(dirname "$0")/.."

target="${1:-x86_64-unknown-linux-musl}"
case "$target" in
x86_64-*) arch=amd64 ;;
aarch64-*) arch=arm64 ;;
*) echo "unsupported target $target" >&2; exit 2 ;;
esac
upstream="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
version="$upstream-1"
maintainer="${DEB_MAINTAINER:-sentinelpot maintainers <maintainers@sentinelpot.invalid>}"
homepage="https://github.com/lewisjohnvillamor/hyperoptimized-honeypot"
# Timestamps come from the last commit, so the same commit gives the same packages.
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 1577836800)}"
export SOURCE_DATE_EPOCH

case "$target" in
"$(rustc -vV | sed -n 's/^host: //p' | sed 's/-gnu$/-musl/')") ;;
*) export RUSTFLAGS="${RUSTFLAGS:-} -C linker=rust-lld" ;;
esac
cargo build --release --locked --target "$target" --bin observer --bin status

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
umask 022
mkdir -p dist

# Arguments: package name, root directory. Adds the files every package carries.
common() {
    doc="$2/usr/share/doc/$1"
    install -d "$doc"
    {
        license=Apache-2.0 where="the full text of the Apache License 2.0 can be found in
 /usr/share/common-licenses/Apache-2.0"
        if [ "$1" = sentinelpot-hub ]; then license=AGPL-3.0-or-later where="see also
 /usr/share/doc/sentinelpot-hub/LICENSE; the full text is at https://www.gnu.org/licenses/"; fi
        cat <<TEXT
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: sentinelpot
Source: $homepage

Files: *
Copyright: $(date -u -d "@$SOURCE_DATE_EPOCH" +%Y) sentinelpot contributors
License: $license
 On Debian systems, $where.
TEXT
        if [ "$1" = sentinelpot ]; then
            cat <<'TEXT'

Files: statically linked into /usr/bin/observer and /usr/bin/observer-status
Comment: The binaries include the Rust standard library, the `libc` crate and
 musl libc.
Copyright: The Rust Project Developers
 2005-2020 Rich Felker, et al. (musl)
License: MIT
 Permission is hereby granted, free of charge, to any person obtaining a copy
 of this software and associated documentation files (the "Software"), to deal
 in the Software without restriction, including without limitation the rights
 to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 copies of the Software, and to permit persons to whom the Software is
 furnished to do so, subject to the following conditions:
 .
 The above copyright notice and this permission notice shall be included in
 all copies or substantial portions of the Software.
 .
 THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 SOFTWARE.
TEXT
        fi
    } > "$doc/copyright"
    printf '%s (%s) unstable; urgency=medium\n\n  * Upstream release %s.\n    %s/releases\n\n -- %s  %s\n' \
        "$1" "$version" "$upstream" "$homepage" "$maintainer" "$(date -u -R -d "@$SOURCE_DATE_EPOCH")" \
        | gzip -9n > "$doc/changelog.Debian.gz"
    # Findings that are deliberate, with the reason, so lintian output shows only real problems.
    overrides="$2/usr/share/lintian/overrides/$1"
    install -d "$(dirname "$overrides")"
    {
        echo "# Released from the upstream repository, not uploaded to the Debian archive."
        echo "$1: initial-upload-closes-no-bugs"
        case "$1" in
        sentinelpot)
            # Lintian versions report the static binaries under one tag or the other.
            echo "# Statically linked against musl on purpose: one package then runs on every"
            echo "# Debian and Ubuntu release, with no shared libraries to load or keep patched."
            for binary in observer observer-status; do
                echo "sentinelpot: statically-linked-binary [usr/bin/$binary]"
                echo "sentinelpot: shared-library-lacks-prerequisites [usr/bin/$binary]"
            done ;;
        sentinelpot-hub)
            echo "# Holds the webhook address."
            echo "sentinelpot-hub: non-standard-file-perm 0600 != 0644 [etc/sentinelpot-hub/hub.conf]" ;;
        sentinelpot-alert)
            echo "# Holds the webhook address, which for most chat services is a credential."
            echo "sentinelpot-alert: non-standard-file-perm 0600 != 0644 [etc/sentinelpot/alert.conf]" ;;
        esac
    } > "$overrides"
    install -d "$2/DEBIAN"
    for script in postinst prerm postrm; do
        install -m 0755 "packaging/deb/$1/$script" "$2/DEBIAN/$script"
    done
}

# Arguments: package name, root directory, architecture, dependencies, summary, description.
build() {
    root="$2"
    (cd "$root" && find etc -type f 2>/dev/null | sed 's|^|/|' | sort) > "$root/DEBIAN/conffiles"
    [ -s "$root/DEBIAN/conffiles" ] || rm "$root/DEBIAN/conffiles"
    (cd "$root" && find . -path ./DEBIAN -prune -o -path ./etc -prune -o -type f -print | sed 's|^\./||' | sort | xargs md5sum) > "$root/DEBIAN/md5sums"
    size="$(du -sk --exclude=DEBIAN "$root" | cut -f1)"
    {
        echo "Package: $1"
        echo "Version: $version"
        echo "Architecture: $3"
        echo "Maintainer: $maintainer"
        echo "Installed-Size: $size"
        [ -n "$4" ] && echo "Depends: $4"
        echo "Section: net"
        echo "Priority: optional"
        echo "Homepage: $homepage"
        echo "Description: $5"
        printf '%s\n' "$6" | fold -s -w 72 | sed 's/ *$//; s/^/ /'
    } > "$root/DEBIAN/control"
    find "$root" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
    out="dist/${1}_${version}_$3.deb"
    dpkg-deb --root-owner-group -Zxz --build "$root" "$out" >/dev/null
    (cd dist && sha256sum "$(basename "$out")" > "$(basename "$out").sha256")
    echo "$out"
}

# --- sentinelpot: the sensor -------------------------------------------------
root="$work/sentinelpot"
install -d "$root/usr/bin" "$root/usr/lib/systemd/system" "$root/etc/sentinelpot"
install -m 0755 "target/$target/release/observer" "$root/usr/bin/observer"
install -m 0755 "target/$target/release/status" "$root/usr/bin/observer-status"
install -d "$root/usr/sbin"
install -m 0755 deploy/sentinelpot-setup "$root/usr/sbin/sentinelpot-setup"
sed 's|/usr/local/bin/|/usr/bin/|g' deploy/observer.service > "$root/usr/lib/systemd/system/observer.service"
install -m 0644 deploy/observer.conf "$root/etc/sentinelpot/observer.conf"
common sentinelpot "$root"
install -m 0644 README.md NOTICE SECURITY.md docs/REFERENCE.md docs/WALKTHROUGH.md docs/INTERNAL.md docs/BLOCKLIST.md "$root/usr/share/doc/sentinelpot/"
build sentinelpot "$root" "$arch" "" \
    "lightweight low-interaction honeypot sensor" \
    "A single-threaded epoll sensor that listens on chosen ports, presents just enough of SSH, HTTP, FTP, SMB, RDP, MySQL, PostgreSQL, Redis or SQL Server to be taken for the real service, refuses every login, and writes one escaped line per connection to a size-bounded journal. Records can be forwarded as signed syslog over UDP. Statically linked; drops privileges before reading network input. Intended as an internal tripwire or an internet-facing scan sensor."

# --- sentinelpot-alert -------------------------------------------------------
root="$work/sentinelpot-alert"
install -d "$root/usr/sbin" "$root/usr/lib/systemd/system" "$root/etc/sentinelpot"
sed '1s|^#!/usr/bin/env python3$|#!/usr/bin/python3|' collector/sentinelpot-alert > "$root/usr/sbin/sentinelpot-alert"
sed '1s|^#!/usr/bin/env python3$|#!/usr/bin/python3|' collector/sentinelpot-decoy > "$root/usr/sbin/sentinelpot-decoy"
chmod 0755 "$root/usr/sbin/sentinelpot-alert" "$root/usr/sbin/sentinelpot-decoy"
sed 's|/usr/local/sbin/|/usr/sbin/|g' collector/sentinelpot-alert.service > "$root/usr/lib/systemd/system/sentinelpot-alert.service"
install -m 0600 collector/alert.conf "$root/etc/sentinelpot/alert.conf"
common sentinelpot-alert "$root"
install -m 0644 docs/INTERNAL.md "$root/usr/share/doc/sentinelpot-alert/"
build sentinelpot-alert "$root" all "python3 (>= 3.8)" \
    "alerts when a sentinelpot sensor is touched" \
    "Receives signed records from sentinelpot sensors and posts an alert to a webhook (Slack, Mattermost or anything accepting JSON) or runs a command, grouping repeats per source and capping alerts per hour. For sensors used as internal tripwires, where any connection deserves a look."

# --- sentinelpot-blocklist ---------------------------------------------------
root="$work/sentinelpot-blocklist"
install -d "$root/usr/sbin" "$root/usr/lib/systemd/system" "$root/etc/sentinelpot"
sed '1s|^#!/usr/bin/env python3$|#!/usr/bin/python3|' collector/sentinelpot-blocklist > "$root/usr/sbin/sentinelpot-blocklist"
chmod 0755 "$root/usr/sbin/sentinelpot-blocklist"
sed 's|/usr/local/sbin/|/usr/sbin/|g' collector/sentinelpot-blocklist.service > "$root/usr/lib/systemd/system/sentinelpot-blocklist.service"
install -m 0644 collector/blocklist.conf "$root/etc/sentinelpot/blocklist.conf"
common sentinelpot-blocklist "$root"
install -m 0644 docs/BLOCKLIST.md "$root/usr/share/doc/sentinelpot-blocklist/"
build sentinelpot-blocklist "$root" all "python3 (>= 3.8), ufw" \
    "temporary ufw blocks from sentinelpot sensor records" \
    "Turns records from sentinelpot sensors, received as signed UDP or pulled over SSH, into ufw deny rules that expire. Dry-run by default; never blocks allowlisted, private or local addresses; caps and throttles the number of blocks. Runs on the servers being protected, not on the sensor."

# --- sentinelpot-hub ---------------------------------------------------------
root="$work/sentinelpot-hub"
install -d "$root/usr/sbin" "$root/usr/lib/systemd/system" "$root/etc/sentinelpot-hub"
sed '1s|^#!/usr/bin/env python3$|#!/usr/bin/python3|' hub/sentinelpot-hub > "$root/usr/sbin/sentinelpot-hub"
chmod 0755 "$root/usr/sbin/sentinelpot-hub"
sed 's|/usr/local/sbin/|/usr/sbin/|g' hub/sentinelpot-hub.service > "$root/usr/lib/systemd/system/sentinelpot-hub.service"
install -m 0600 hub/hub.conf "$root/etc/sentinelpot-hub/hub.conf"
common sentinelpot-hub "$root"
install -m 0644 hub/README.md hub/LICENSE hub/Caddyfile.example "$root/usr/share/doc/sentinelpot-hub/"
build sentinelpot-hub "$root" all "python3 (>= 3.8), adduser" \
    "one console for the sentinelpot sensors of many sites" \
    "Collects alerts and sensor status that sentinelpot-alert reports from each site over HTTPS, shows what needs attention, notices sites that fall silent, and makes monthly reports. Each client's people see only their own sites. Runs on loopback behind a web server that provides HTTPS, such as Caddy."
