#!/bin/sh
# Build a self-contained release archive: static binaries plus everything
# needed to install and run them. No Rust toolchain is needed on the target.
#
#   scripts/package.sh [TARGET]      default: x86_64-unknown-linux-musl
#
# Writes dist/sentinelpot-VERSION-ARCH-linux.tar.gz and a .sha256 beside it.
set -eu
cd "$(dirname "$0")/.."

target="${1:-x86_64-unknown-linux-musl}"
arch="${target%%-*}"
version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
name="sentinelpot-$version-$arch-linux"

# Static musl targets link with the linker bundled in the Rust toolchain, so
# building for another architecture needs no cross compiler.
case "$target" in
"$(rustc -vV | sed -n 's/^host: //p' | sed 's/-gnu$/-musl/')") ;;
*) export RUSTFLAGS="${RUSTFLAGS:-} -C linker=rust-lld" ;;
esac
cargo build --release --locked --target "$target" --bin observer --bin status

stage="dist/$name"
rm -rf "$stage" "dist/$name.tar.gz" "dist/$name.tar.gz.sha256"
mkdir -p "$stage"
cp "target/$target/release/observer" "$stage/observer"
cp "target/$target/release/status" "$stage/observer-status"
cp -R install.sh deploy collector hub docs README.md LICENSE NOTICE SECURITY.md "$stage/"
find "$stage" -name __pycache__ -prune -exec rm -rf {} +

# Fixed ordering, ownership and timestamps, so the same commit gives the same archive.
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime='2020-01-01 00:00:00Z' -C dist -cf - "$name" | gzip -n > "dist/$name.tar.gz"
(cd dist && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
rm -rf "$stage"
echo "dist/$name.tar.gz"
