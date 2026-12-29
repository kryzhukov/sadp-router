#!/bin/sh
# SADP Router one-command installer for Entware on Keenetic.
#
#   opkg update && opkg install curl
#   curl -fsSL https://github.com/kryzhukov/sadp-router/releases/latest/download/install.sh | sh
#
# The script detects the Entware package architecture (aarch64-3.10,
# mipsel-3.4 or mipselsf-3.4), downloads the matching .ipk from the latest
# GitHub release, installs it with opkg and starts the service.
#
# Safer alternative: download first, inspect, then run.
#   curl -fsSL .../install.sh -o /tmp/install-sadp.sh
#   sh /tmp/install-sadp.sh
#
# Options:
#   --dry-run     print the detected architecture and download URL, do not install
#   --uninstall   stop and remove the package (configuration is kept)
#   -h, --help    show this help
#
# Environment overrides (mainly for testing):
#   SADP_RELEASE_BASE  base URL of release assets
#   SADP_ARCH          force aarch64, mipsel or mipselsf
#   SADP_DRY_RUN=1     same as --dry-run
set -eu

PREFIX="${PREFIX:-/opt}"
RELEASE_BASE="${SADP_RELEASE_BASE:-https://github.com/kryzhukov/sadp-router/releases/latest/download}"
TMP="${TMPDIR:-/tmp}"
DRY_RUN="${SADP_DRY_RUN:-0}"
ACTION="install"

PATH="/opt/bin:/opt/sbin:/opt/usr/bin:/opt/usr/sbin:$PATH"
export PATH

usage() {
  cat <<'TXT'
SADP Router installer for Entware Keenetic

Usage:
  opkg update && opkg install curl
  curl -fsSL https://github.com/kryzhukov/sadp-router/releases/latest/download/install.sh | sh
  sh install.sh [--dry-run] [--uninstall]

The script selects aarch64-3.10, mipsel-3.4 or mipselsf-3.4 automatically,
installs the matching .ipk from the latest GitHub release and starts the Web UI.
TXT
}

for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --uninstall) ACTION="uninstall" ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $arg" >&2; usage >&2; exit 2 ;;
  esac
done

die() {
  echo "ERROR: $*" >&2
  exit 1
}

if [ "$ACTION" = "uninstall" ]; then
  [ "$(id -u)" = "0" ] || die "run as root"
  command -v opkg >/dev/null 2>&1 || die "opkg not found; is Entware installed?"
  if [ -x "$PREFIX/etc/init.d/S99sadp-web" ]; then
    "$PREFIX/etc/init.d/S99sadp-web" stop >/dev/null 2>&1 || true
  fi
  opkg remove sadp-web || die "opkg remove sadp-web failed"
  echo "SADP Router removed. Configuration kept at $PREFIX/etc/sadp-web.conf"
  exit 0
fi

[ "$DRY_RUN" = "1" ] || [ "$(id -u)" = "0" ] || die "run as root (or use --dry-run)"
if [ "$DRY_RUN" = "1" ] && [ -n "${SADP_ARCH:-}" ]; then
  : # local dry-run with a forced architecture, no Entware needed
else
  command -v opkg >/dev/null 2>&1 || die "opkg not found; install Entware first"
fi

# Prefer the package manager's architecture list: it is authoritative for the
# feed and is more reliable than uname on MIPS builds.
ARCH="${SADP_ARCH:-}"
if [ -z "$ARCH" ]; then
  for a in $(opkg print-architecture 2>/dev/null | awk '{print $2}' || true); do
    case "$a" in
      mipselsf-*) ARCH="mipselsf"; break ;;
      mipsel-*)   ARCH="mipsel";   break ;;
      aarch64-*)  ARCH="aarch64";  break ;;
    esac
  done
fi
if [ -z "$ARCH" ]; then
  case "$(uname -m 2>/dev/null || true)" in
    aarch64|arm64) ARCH="aarch64" ;;
    mipsel|mipsle) ARCH="mipsel" ;;
    *) die "unsupported architecture: $(uname -m 2>/dev/null || echo unknown); need aarch64 or mipsel" ;;
  esac
fi

case "$ARCH" in
  aarch64)  ASSET="sadp-web-aarch64.ipk" ;;
  mipsel)   ASSET="sadp-web-mipsel.ipk" ;;
  mipselsf) ASSET="sadp-web-mipselsf.ipk" ;;
  *) die "unsupported architecture: $ARCH" ;;
esac
URL="$RELEASE_BASE/$ASSET"
PKG="$TMP/$ASSET"

echo "SADP Router installer"
echo "  architecture: $ARCH"
echo "  package:      $URL"

download() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 2 --connect-timeout 15 -o "$PKG" "$URL"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$PKG" "$URL"
  else
    [ "$DRY_RUN" = "1" ] && die "curl/wget not found (dry run: cannot download)"
    echo "curl/wget not found, installing curl via opkg..."
    opkg update >/dev/null 2>&1 || true
    opkg install curl || die "cannot install curl"
    curl -fsSL --retry 2 --connect-timeout 15 -o "$PKG" "$URL"
  fi
}

download || die "download failed: $URL"
[ -s "$PKG" ] || die "downloaded package is empty: $PKG"

if [ "$DRY_RUN" = "1" ]; then
  echo "  saved:        $PKG ($(wc -c < "$PKG" | tr -d ' ') bytes)"
  echo "Dry run: package downloaded, installation skipped."
  exit 0
fi

# Keep a user-edited configuration even on package managers that do not treat
# it as a conffile.
if [ -f "$PREFIX/etc/sadp-web.conf" ]; then
  cp -p "$PREFIX/etc/sadp-web.conf" "$TMP/sadp-web.conf.bak" 2>/dev/null || true
fi

if ! opkg install --force-reinstall "$PKG"; then
  echo "Direct install failed, refreshing package lists and retrying..."
  opkg update || true
  opkg install --force-reinstall "$PKG" || die "opkg install failed"
fi

if [ -f "$TMP/sadp-web.conf.bak" ]; then
  if ! cmp -s "$TMP/sadp-web.conf.bak" "$PREFIX/etc/sadp-web.conf"; then
    cp -p "$TMP/sadp-web.conf.bak" "$PREFIX/etc/sadp-web.conf"
    echo "Restored previous $PREFIX/etc/sadp-web.conf"
  fi
fi

if [ -x "$PREFIX/etc/init.d/S99sadp-web" ]; then
  "$PREFIX/etc/init.d/S99sadp-web" restart >/dev/null 2>&1 || "$PREFIX/etc/init.d/S99sadp-web" start >/dev/null 2>&1 || true
else
  die "init script was not installed"
fi

sleep 1
# Keenetic's LAN bridge is br0; prefer it over a VPN/WAN default route.
IP=$(ip -4 addr show br0 2>/dev/null | awk '/inet /{sub(/\/.*/,"",$2); print $2; exit}' || true)
[ -n "$IP" ] || IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}' || true)
VERSION=$("$PREFIX/bin/sadp-web" -version 2>/dev/null || echo "sadp-web")
echo
echo "SADP Router installed: $VERSION"
echo "Open: http://${IP:-<router-LAN-IP>}:8088/"
echo "Login: Keenetic Web Panel/CLI account with the 'http' tag (usually admin)."
echo "Config: $PREFIX/etc/sadp-web.conf"
echo "Health: curl http://127.0.0.1:8088/healthz"
