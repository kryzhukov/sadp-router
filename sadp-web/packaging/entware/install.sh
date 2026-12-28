#!/bin/sh
# Install SADP Router from this directory onto Entware.
set -e

PREFIX="${PREFIX:-/opt}"
DIR=$(CDPATH= cd "$(dirname "$0")" && pwd)
ARCH=$(uname -m)

case "$ARCH" in
  aarch64|arm64) BIN="sadp-web-linux-arm64" ;;
  mips|mipsel|mipsle) BIN="sadp-web-linux-mipsle" ;;
  *) echo "Unsupported architecture: $ARCH (need aarch64 or mipsel)" >&2; exit 1 ;;
esac

if [ "$1" = "remove" ]; then
  [ -x "$PREFIX/etc/init.d/S99sadp-web" ] && "$PREFIX/etc/init.d/S99sadp-web" stop || true
  rm -f "$PREFIX/bin/sadp-web" "$PREFIX/etc/init.d/S99sadp-web"
  echo "Removed. Config kept at $PREFIX/etc/sadp-web.conf"
  exit 0
fi

[ -f "$DIR/$BIN" ] || { echo "Missing $DIR/$BIN" >&2; exit 1; }
mkdir -p "$PREFIX/bin" "$PREFIX/etc/init.d"

cp "$DIR/$BIN" "$PREFIX/bin/sadp-web.new"
chmod 0755 "$PREFIX/bin/sadp-web.new"
mv "$PREFIX/bin/sadp-web.new" "$PREFIX/bin/sadp-web"

cp "$DIR/S99sadp-web" "$PREFIX/etc/init.d/S99sadp-web"
chmod 0755 "$PREFIX/etc/init.d/S99sadp-web"

if [ ! -f "$PREFIX/etc/sadp-web.conf" ]; then
  cp "$DIR/sadp-web.conf" "$PREFIX/etc/sadp-web.conf"
  chmod 0600 "$PREFIX/etc/sadp-web.conf"
fi

"$PREFIX/etc/init.d/S99sadp-web" restart >/dev/null 2>&1 || "$PREFIX/etc/init.d/S99sadp-web" start

IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
echo "SADP Router installed."
echo "Open: http://${IP:-<router-LAN-IP>}:8088/"
