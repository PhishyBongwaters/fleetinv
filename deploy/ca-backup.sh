#!/bin/sh
# Back up the fleetinv CA key separately from the server.
# Run as the fleetinv user (or root), with the backup destination
# mounted / reachable. The CA key is the crown jewel: losing it means
# re-enrolling every host; leaking it means anyone can mint client certs.
# Usage: ./ca-backup.sh /path/to/offline/backup-dir
set -eu
DEST="${1:?usage: ca-backup.sh <backup-dir>}"
DATA_DIR="${FLEETINV_DATA_DIR:-/var/lib/fleetinv}"
mkdir -p "$DEST"
cp "$DATA_DIR/ca.pem" "$DEST/fleetinv-ca.pem"
cp "$DATA_DIR/ca-key.pem" "$DEST/fleetinv-ca-key.pem"
chmod 600 "$DEST/fleetinv-ca-key.pem" "$DEST/fleetinv-ca.pem"
echo "CA backed up to $DEST — store it offline, separate from the server."
echo "Also back up fleetinv.db (stop the server first, or copy while stopped)."
