#!/bin/sh
# Rebuild the prebuilt agents in dist/ and refresh dist/SHA256SUMS.
#
# Builds both targets from the current source tree:
#   dist/fleetinv-agent-linux-x86_64        Linux x86-64, static (musl)
#   dist/fleetinv-agent-windows-x86_64.exe  Windows x86-64 (mingw-w64)
#
# These are generic builds: no fleet CA is embedded (FLEETINV_CA_PEM is
# not set), so the agent needs --ca-file <ca.pem>, or ca.pem in its data
# dir. See dist/README.md.
#
# Requires:
#   - cargo, and both Rust targets:
#       rustup target add x86_64-unknown-linux-musl x86_64-pc-windows-gnu
#   - a musl C compiler for the Linux build: x86_64-linux-musl-gcc or
#     musl-gcc (Debian/Ubuntu: sudo apt install musl-tools)
#   - a MinGW-w64 C compiler for the Windows build:
#     x86_64-w64-mingw32-gcc
#     (Debian/Ubuntu: sudo apt install gcc-mingw-w64-x86-64)
#
# Usage:
#   ./deploy/build-dist-agents.sh
#
# The old binaries stay in dist/ if a build fails, because each copy
# happens only after its build succeeds.
set -eu

cd "$(dirname "$0")/.."

LINUX_TARGET=x86_64-unknown-linux-musl
WINDOWS_TARGET=x86_64-pc-windows-gnu
LINUX_OUT=dist/fleetinv-agent-linux-x86_64
WINDOWS_OUT=dist/fleetinv-agent-windows-x86_64.exe

die() { echo "error: $*" >&2; exit 1; }

find_tool() {
    for t in "$@"; do
        if command -v "$t" >/dev/null 2>&1; then
            command -v "$t"
            return 0
        fi
    done
    return 1
}

command -v cargo >/dev/null 2>&1 \
    || die "cargo not found — install Rust first (https://rustup.rs)"
command -v sha256sum >/dev/null 2>&1 \
    || die "sha256sum not found — install coreutils"

MUSL_CC=$(find_tool x86_64-linux-musl-gcc musl-gcc) \
    || die "no musl C compiler found (x86_64-linux-musl-gcc or musl-gcc) — Debian/Ubuntu: sudo apt install musl-tools"
WIN_CC=$(find_tool x86_64-w64-mingw32-gcc) \
    || die "no MinGW-w64 C compiler found (x86_64-w64-mingw32-gcc) — Debian/Ubuntu: sudo apt install gcc-mingw-w64-x86-64"

if command -v rustup >/dev/null 2>&1; then
    installed=$(rustup target list --installed)
    for target in "$LINUX_TARGET" "$WINDOWS_TARGET"; do
        echo "$installed" | grep -qx "$target" \
            || die "Rust target $target is missing — run: rustup target add $target"
    done
fi

mkdir -p dist

echo "== Linux ($LINUX_TARGET) — C compiler: $MUSL_CC =="
CC_x86_64_unknown_linux_musl="$MUSL_CC" \
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$MUSL_CC" \
    cargo build --release --target "$LINUX_TARGET" -p fleetinv-agent
cp "target/$LINUX_TARGET/release/fleetinv-agent" "$LINUX_OUT"
chmod 755 "$LINUX_OUT"

echo "== Windows ($WINDOWS_TARGET) — C compiler: $WIN_CC =="
CC_x86_64_pc_windows_gnu="$WIN_CC" \
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER="$WIN_CC" \
    cargo build --release --target "$WINDOWS_TARGET" -p fleetinv-agent
cp "target/$WINDOWS_TARGET/release/fleetinv-agent.exe" "$WINDOWS_OUT"
chmod 755 "$WINDOWS_OUT"

echo "== checks =="
"$LINUX_OUT" --version >/dev/null \
    || die "$LINUX_OUT does not run on this machine"
if command -v file >/dev/null 2>&1; then
    file "$LINUX_OUT" | grep -q "static" \
        || die "$LINUX_OUT is not statically linked — check the musl compiler"
    file "$WINDOWS_OUT" | grep -q "PE32+" \
        || die "$WINDOWS_OUT is not a Windows x86-64 executable — check the MinGW compiler"
fi

echo "== checksums =="
(
    cd dist
    sha256sum fleetinv-agent-linux-x86_64 fleetinv-agent-windows-x86_64.exe > SHA256SUMS
    cat SHA256SUMS
)

echo "done: $LINUX_OUT, $WINDOWS_OUT, dist/SHA256SUMS"
