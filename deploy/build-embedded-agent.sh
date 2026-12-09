#!/bin/sh
# Build fleetinv-agent with the fleet CA embedded in the binary.
#
# The CA is generated per-server at first run, so the agent must be
# built per fleet. Run this on the server host (e.g. 1070-d), where
# the CA lives, after every CA change.
#
# Usage:
#   ./deploy/build-embedded-agent.sh [ca.pem] [target]
#   ca.pem defaults to ~/fleetinv-data/ca.pem
#   target defaults to x86_64-unknown-linux-musl (static binary);
#          use "gnu" for the glibc build, or a full triple.
#
# Output:
#   target/<triple>/release/fleetinv-agent   (musl)
#   target/release/fleetinv-agent            (gnu)
#
# The embedded build needs the musl target + musl-tools:
#   rustup target add x86_64-unknown-linux-musl
#   sudo apt install musl-tools        # Debian/Ubuntu
set -eu

CA="${1:-$HOME/fleetinv-data/ca.pem}"
TARGET="${2:-x86_64-unknown-linux-musl}"
[ -f "$CA" ] || { echo "CA cert not found: $CA" >&2; exit 1; }
head -1 "$CA" | grep -q "BEGIN CERTIFICATE" || { echo "not a PEM certificate: $CA" >&2; exit 1; }

cd "$(dirname "$0")/.."
export FLEETINV_CA_PEM="$CA"
if [ "$TARGET" = "gnu" ]; then
    cargo build --release -p fleetinv-agent
    echo "built: target/release/fleetinv-agent (CA embedded from $CA)"
else
    cargo build --release --target "$TARGET" -p fleetinv-agent
    echo "built: target/$TARGET/release/fleetinv-agent (CA embedded from $CA)"
fi
