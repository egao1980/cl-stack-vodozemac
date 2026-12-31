#!/usr/bin/env bash
# Build the shim, vodozemac compiled in, into lib/<os>-<arch>/.
# Requires: Rust (the version in shim/Cargo.toml or later) and a C linker.
# Usage: ./scripts/build-vodozemac.sh
# Env: DEST_DIR (optional),
#      TARGET_ARCH (amd64|arm64, default: host; cross build on macOS only)
#
# vodozemac and its crates come from crates.io, at the versions and hashes of
# shim/Cargo.lock (--locked). Change both build scripts together.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export CARGO_HOME
command -v cargo >/dev/null || PATH="$CARGO_HOME/bin:$PATH"
command -v cargo >/dev/null || { echo "cargo not found: https://rustup.rs" >&2; exit 1; }

case "$(uname -m)" in
  x86_64|amd64) host_arch=amd64 ;;
  aarch64|arm64) host_arch=arm64 ;;
  *) echo "unsupported arch: $(uname -m)" >&2; exit 1 ;;
esac
arch="${TARGET_ARCH:-$host_arch}"
case "$arch" in
  amd64) cpu=x86_64 ;;
  arm64) cpu=aarch64 ;;
  *) echo "TARGET_ARCH must be amd64 or arm64" >&2; exit 1 ;;
esac
# The remapped paths keep the name of the machine's user out of the library.
flags=("--remap-path-prefix=$CARGO_HOME=/cargo" "--remap-path-prefix=$(rustc --print sysroot)=/rust" "--remap-path-prefix=$ROOT=/src")
case "$(uname -s)" in
  Linux)
    os=linux target="$cpu-unknown-linux-gnu" file=libvodozemac_shim.so
    [[ "$arch" == "$host_arch" ]] || { echo "cross build only on macOS" >&2; exit 1; }
    flags+=("-Clink-arg=-Wl,-soname,$file")
    ;;
  Darwin)
    os=darwin target="$cpu-apple-darwin" file=libvodozemac_shim.dylib
    export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-11.0}"
    flags+=("-Clink-arg=-Wl,-install_name,@rpath/$file")
    ;;
  *) echo "unsupported OS: $(uname -s) (Windows: build-vodozemac.ps1)" >&2; exit 1 ;;
esac
out="${DEST_DIR:-$ROOT/lib/$os-$arch}"

# The separator of CARGO_ENCODED_RUSTFLAGS, which allows spaces in paths.
CARGO_ENCODED_RUSTFLAGS="$(IFS=$'\x1f'; echo "${flags[*]}")"
export CARGO_ENCODED_RUSTFLAGS

echo "==> $(rustc --version), $target"
cargo build --release --locked --target "$target" --manifest-path "$ROOT/shim/Cargo.toml" --target-dir "$ROOT/build/cargo"

mkdir -p "$out"
cp "$ROOT/build/cargo/$target/release/$file" "$out/$file"

if grep -qF "$HOME/" "$out/$file"; then
  echo "the library names $HOME" >&2
  exit 1
fi
echo "OK: $out/$file ($(wc -c < "$out/$file" | tr -d ' ') bytes)"