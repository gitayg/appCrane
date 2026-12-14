#!/usr/bin/env bash
# Install, check or remove the FIPS build of Caddy (docs/FIPS-GO.md).
#
#   fips-caddy.sh install [--binary FILE | --url URL] [--sha256 HEX] [--no-restart]
#   fips-caddy.sh status
#   fips-caddy.sh pinned
#   fips-caddy.sh revert [--no-restart]
#
# install: download the pinned Caddy built with GOFIPS140 (infra/fips/caddy,
# released by .github/workflows/fips-go.yml), verify its SHA-256, put it at
# /usr/bin/caddy in place of the apt package's binary and add a systemd drop-in
# with Environment=GODEBUG=fips140=on. On a dpkg host the apt binary is moved
# aside with dpkg-divert, so an `apt upgrade` of caddy writes to the diverted
# path and does not put a non-FIPS binary back. Running it again with the same
# binary changes nothing and does not restart Caddy. Before replacing the
# binary, the new one must validate the live Caddyfile as the caddy user with
# GODEBUG=fips140=on; if Caddy is not active after the restart, the previous
# binary (and diversion, drop-in and marker) is put back and Caddy restarted.
#
# pinned: print the pinned version and this architecture's SHA-256
# (AppCrane's host update reads it to decide whether to run install).
#
# revert: remove the drop-in and the FIPS binary and give /usr/bin/caddy back
# to the package (dpkg-divert --remove), then restart Caddy.
#
# Caddy is restarted, not reloaded: a reload keeps the old process and so the
# old binary. The restart drops connections for the second it takes.
set -euo pipefail

# ---- pinned release ------------------------------------------------------
# Change these together with infra/fips/caddy and docs/FIPS-GO.md.
CADDY_VERSION="2.11.9"
GOFIPS140="v1.0.0"
RELEASE_TAG="fips-go-v3"
RELEASE_BASE="https://github.com/gitayg/appCrane/releases/download/${RELEASE_TAG}"
# shellcheck disable=SC2034 # read through ${!var} in cmd_install
SHA256_amd64="2db94e221c9f69b09a2521587415727c094f4f27744aa9c7df86cdc1867b9868"
# shellcheck disable=SC2034
SHA256_arm64="edca694749f1c8449ad333fed3c13d884f8ff89598804e2bfcc3efed2b772f01"
# -------------------------------------------------------------------------

BIN="${FIPS_CADDY_BIN:-/usr/bin/caddy}"
DIVERTED="${BIN}.apt"
BACKUP="${BIN}.pre-fips"
DROPIN_DIR="${FIPS_CADDY_DROPIN_DIR:-/etc/systemd/system/caddy.service.d}"
DROPIN="${DROPIN_DIR}/fips.conf"
STATE_DIR="${FIPS_CADDY_STATE_DIR:-/var/lib/appcrane-fips}"
MARKER="${STATE_DIR}/caddy.sha256"
CADDYFILE="${FIPS_CADDY_CONFIG:-/etc/caddy/Caddyfile}"
SYSTEMCTL="${FIPS_CADDY_SYSTEMCTL:-systemctl}"
SYSTEMD_RUN="${FIPS_CADDY_SYSTEMD_RUN:-/run/systemd/system}"
TMPD=""

log()  { printf '[fips-caddy] %s\n' "$*"; }
die()  { printf '[fips-caddy] ERROR: %s\n' "$*" >&2; exit 1; }

need_root() { [ "$(id -u)" -eq 0 ] || die "run as root"; }

arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    *) die "unsupported architecture $(uname -m): FIPS Caddy is built for linux amd64 and arm64" ;;
  esac
}

sha256_of() { sha256sum "$1" | awk '{print $1}'; }

has_systemd() { command -v "$SYSTEMCTL" >/dev/null 2>&1 && [ -d "$SYSTEMD_RUN" ]; }

dropin_content() {
  printf '%s\n' \
    '# Written by AppCrane scripts/fips-caddy.sh; removed by: fips-caddy.sh revert' \
    '[Service]' \
    'Environment=GODEBUG=fips140=on'
}

restart_caddy() {
  has_systemd || { log "no systemd: start Caddy yourself with GODEBUG=fips140=on"; return 0; }
  "$SYSTEMCTL" daemon-reload
  "$SYSTEMCTL" restart caddy
  "$SYSTEMCTL" is-active --quiet caddy || die "caddy did not come back after restart: systemctl status caddy"
}

# 0 when Caddy is active after the restart (or there is no systemd to ask).
restart_caddy_ok() {
  has_systemd || { log "no systemd: start Caddy yourself with GODEBUG=fips140=on"; return 0; }
  "$SYSTEMCTL" daemon-reload || true
  "$SYSTEMCTL" restart caddy || true
  "$SYSTEMCTL" is-active --quiet caddy
}

running_state() {
  has_systemd || { echo "running=unknown (no systemd)"; return 0; }
  local pid exe env
  pid=$("$SYSTEMCTL" show caddy -p MainPID --value 2>/dev/null || echo 0)
  if [ -z "$pid" ] || [ "$pid" = 0 ]; then echo "running=no"; return 0; fi
  exe=$(readlink "/proc/$pid/exe" || true)
  env=$(tr '\0' '\n' < "/proc/$pid/environ" | grep '^GODEBUG=' || true)
  echo "running=yes pid=$pid exe=$exe ${env:-GODEBUG=(unset)}"
}

cmd_status() {
  local cur="(missing)"
  [ -e "$BIN" ] && cur=$(sha256_of "$BIN")
  echo "binary=$BIN sha256=$cur"
  if [ -f "$MARKER" ] && [ "$(cat "$MARKER")" = "$cur" ]; then echo "installed=fips"; else echo "installed=not-fips"; fi
  if command -v dpkg-divert >/dev/null 2>&1; then
    echo "divert=$(dpkg-divert --listpackage "$BIN" 2>/dev/null | head -1 || true)"
  fi
  [ -f "$DROPIN" ] && echo "dropin=$DROPIN" || echo "dropin=(none)"
  if [ -e "$BIN" ]; then
    echo "version=$(GODEBUG=fips140=on "$BIN" version 2>&1 | head -1)"
  fi
  running_state
}

cmd_install() {
  need_root
  local src="" url="" want="" restart=1 a
  while [ $# -gt 0 ]; do
    case "$1" in
      --binary) src="$2"; shift 2 ;;
      --url) url="$2"; shift 2 ;;
      --sha256) want="$2"; shift 2 ;;
      --no-restart) restart=0; shift ;;
      *) die "unknown option: $1" ;;
    esac
  done
  a=$(arch)
  if [ -z "$want" ]; then
    local var="SHA256_${a}"
    want="${!var}"
  fi
  printf '%s' "$want" | grep -Eq '^[0-9a-f]{64}$' || die "no pinned SHA-256 for linux/$a (got '$want'): pass --sha256"
  [ -z "$url" ] && [ -z "$src" ] && url="${RELEASE_BASE}/caddy-fips-${CADDY_VERSION}-linux-${a}"
  [ -e "$BIN" ] || die "$BIN not found: install the caddy package first (install.sh does)"

  TMPD=$(mktemp -d)
  trap 'rm -rf "$TMPD"' EXIT
  local tmp="$TMPD"
  if [ -n "$src" ]; then
    cp "$src" "$tmp/caddy"
  else
    log "downloading $url"
    curl -fsSL --proto '=https,file' -o "$tmp/caddy" "$url"
  fi
  local got
  got=$(sha256_of "$tmp/caddy")
  [ "$got" = "$want" ] || die "SHA-256 mismatch: got $got, expected $want; nothing was changed"
  chmod 0755 "$tmp/caddy"
  GODEBUG=fips140=on "$tmp/caddy" version >/dev/null || die "the downloaded binary does not run on this host"

  local changed=0 bin_changed=0 added_divert=0 had_marker=0 had_dropin=0
  [ -f "$MARKER" ] && { had_marker=1; cp -p "$MARKER" "$tmp/marker.previous"; }
  [ -f "$DROPIN" ] && { had_dropin=1; cp -p "$DROPIN" "$tmp/dropin.previous"; }
  if [ "$(sha256_of "$BIN")" != "$want" ]; then
    # As the caddy user: validating as root can create log files Caddy then cannot open.
    if [ -f "$CADDYFILE" ]; then
      chmod 0755 "$tmp"
      runuser -u caddy -- env GODEBUG=fips140=on "$tmp/caddy" validate --config "$CADDYFILE" --adapter caddyfile >"$tmp/validate.log" 2>&1 \
        || die "the new Caddy does not accept $CADDYFILE, so nothing was changed: $(grep -v '^[[:space:]]*$' "$tmp/validate.log" | tail -1)"
    fi
    cp -p "$BIN" "$tmp/caddy.previous"
    if command -v dpkg-divert >/dev/null 2>&1; then
      if ! dpkg-divert --list "$BIN" | grep -q "$DIVERTED"; then
        log "diverting the package's $BIN to $DIVERTED"
        dpkg-divert --local --rename --divert "$DIVERTED" --add "$BIN"
        added_divert=1
      fi
    elif [ ! -e "$BACKUP" ]; then
      cp -p "$BIN" "$BACKUP"
    fi
    install -m 0755 -o root -g root "$tmp/caddy" "$BIN.new"
    mv -f "$BIN.new" "$BIN"
    changed=1
    bin_changed=1
  fi
  mkdir -p "$STATE_DIR"
  echo "$want" > "$MARKER"

  if [ ! -f "$DROPIN" ] || [ "$(cat "$DROPIN")" != "$(dropin_content)" ]; then
    mkdir -p "$DROPIN_DIR"
    dropin_content > "$DROPIN"
    changed=1
  fi

  if [ "$changed" = 0 ]; then
    log "already installed: Caddy ${CADDY_VERSION} GOFIPS140=${GOFIPS140} ($want)"
  elif [ "$restart" = 1 ]; then
    log "restarting caddy"
    if ! restart_caddy_ok; then
      log "caddy is not active after the restart: putting the previous binary back"
      if [ "$bin_changed" = 1 ]; then
        if [ "$added_divert" = 1 ]; then
          rm -f "$BIN"
          dpkg-divert --local --rename --divert "$DIVERTED" --remove "$BIN"
        else
          install -m 0755 -o root -g root "$tmp/caddy.previous" "$BIN.new"
          mv -f "$BIN.new" "$BIN"
        fi
      fi
      if [ "$had_marker" = 1 ]; then cp -p "$tmp/marker.previous" "$MARKER"; else rm -f "$MARKER"; fi
      if [ "$had_dropin" = 1 ]; then cp -p "$tmp/dropin.previous" "$DROPIN"; else rm -f "$DROPIN"; fi
      local state="NOT running: journalctl -u caddy"
      restart_caddy_ok && state="running"
      die "Caddy ${CADDY_VERSION} did not stay up after the restart; the previous binary was put back and Caddy is $state"
    fi
  else
    log "installed; restart caddy to run it (systemctl daemon-reload && systemctl restart caddy)"
  fi
  running_state
}

cmd_pinned() {
  local a var
  a=$(arch)
  var="SHA256_${a}"
  echo "version=${CADDY_VERSION}"
  echo "sha256=${!var}"
}

cmd_revert() {
  need_root
  local restart=1
  [ "${1:-}" = "--no-restart" ] && restart=0
  local changed=0
  [ -f "$DROPIN" ] && changed=1
  rm -f "$DROPIN" "$MARKER"
  rmdir "$DROPIN_DIR" 2>/dev/null || true
  if command -v dpkg-divert >/dev/null 2>&1 && dpkg-divert --list "$BIN" | grep -q "$DIVERTED"; then
    rm -f "$BIN"
    dpkg-divert --local --rename --divert "$DIVERTED" --remove "$BIN"
    log "restored the package's $BIN"
    changed=1
  elif [ -e "$BACKUP" ]; then
    mv -f "$BACKUP" "$BIN"
    log "restored $BIN from $BACKUP"
    changed=1
  fi
  if [ "$changed" = 0 ]; then log "nothing to revert"; elif [ "$restart" = 1 ]; then restart_caddy; fi
  running_state
}

case "${1:-}" in
  install) shift; cmd_install "$@" ;;
  status) shift; cmd_status ;;
  pinned) shift; cmd_pinned ;;
  revert) shift; cmd_revert "$@" ;;
  *) echo "usage: $0 install [--binary FILE | --url URL] [--sha256 HEX] [--no-restart] | status | pinned | revert [--no-restart]" >&2; exit 2 ;;
esac
