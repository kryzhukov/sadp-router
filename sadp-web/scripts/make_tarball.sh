#!/bin/sh
set -e
VERSION="${1:-0.5.1}"
DIST="${2:-../dist}"
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
DIST=$(CDPATH= cd -- "$DIST" && pwd)
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/sadp-web-entware"
cp "$DIST/sadp-web-linux-arm64" "$STAGE/sadp-web-entware/"
cp "$DIST/sadp-web-linux-mipsle" "$STAGE/sadp-web-entware/"
cp "$ROOT/packaging/entware/install.sh" "$ROOT/packaging/entware/S99sadp-web" "$ROOT/packaging/entware/sadp-web.conf" "$STAGE/sadp-web-entware/"
cat > "$STAGE/sadp-web-entware/README.txt" <<'TXT'
SADP Router for Entware Keenetic
================================
1. Copy this directory to the router, for example /tmp/sadp-web-entware
2. Run: sh install.sh
3. Open: http://<router-LAN-IP>:8088/
4. Remove: sh install.sh remove

The installer selects aarch64 or mipsel automatically.
Only discovery is performed; device settings are never changed.
TXT
tar -czf "$DIST/sadp-web-entware-${VERSION}.tar.gz" -C "$STAGE" sadp-web-entware
echo "$DIST/sadp-web-entware-${VERSION}.tar.gz"
