#!/usr/bin/env bash
# Puts AppCrane's own Node process into FIPS 140-3 mode with the OpenSSL FIPS
# provider AppCrane ships (scripts/fips/provider.env), on any Linux with
# systemd, whatever the distribution. docs/FIPS.md describes the result.
#
#   sudo scripts/fips-enable.sh                  install, configure, restart
#   sudo scripts/fips-enable.sh --from-source    build the provider here instead of downloading it
#   sudo scripts/fips-enable.sh --tarball FILE   use a provider tarball already on this machine
#   sudo scripts/fips-enable.sh --verify         check the installed provider with this Node; change nothing
#   sudo scripts/fips-enable.sh --disable        remove the systemd drop-in and restart (--purge also deletes the provider)
#
# Other options: --mode require|prefer (APPCRANE_FIPS, default require),
# --unit NAME (default appcrane), --node PATH (repeatable; default: every Node
# safe-boot.sh may start), --prefix DIR (default /opt/appcrane/fips),
# --sha256 HEX (accept a tarball whose architecture has no pin in
# scripts/fips/provider.sha256), --no-restart, --no-systemd (print the
# environment instead of writing a drop-in).
#
# Running it again is safe: an installed provider whose fips.so still matches
# its BUILDINFO is kept, `openssl fipsinstall` runs again on this machine, and
# the drop-in is rewritten only when it changes.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$HERE/.." && pwd)"
# shellcheck source=fips/provider.env
. "$HERE/fips/provider.env"
PINS="$HERE/fips/provider.sha256"

PREFIX=/opt/appcrane/fips
UNIT=appcrane
MODE=require
ACTION=enable
TARBALL=""
FROM_SOURCE=0
EXTRA_SHA=""
RESTART=1
SYSTEMD=1
PURGE=0
NODES=()

die() { echo "fips-enable: $*" >&2; exit 1; }
say() { echo "fips-enable: $*"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tarball) TARBALL="${2:?--tarball needs a file}"; shift 2 ;;
    --from-source) FROM_SOURCE=1; shift ;;
    --sha256) EXTRA_SHA="${2:?--sha256 needs a value}"; shift 2 ;;
    --mode) MODE="${2:?--mode needs require or prefer}"; shift 2 ;;
    --unit) UNIT="${2:?--unit needs a name}"; shift 2 ;;
    --node) NODES+=("${2:?--node needs a path}"); shift 2 ;;
    --prefix) PREFIX="${2:?--prefix needs a directory}"; shift 2 ;;
    --verify) ACTION=verify; shift ;;
    --disable) ACTION=disable; shift ;;
    --purge) PURGE=1; shift ;;
    --no-restart) RESTART=0; shift ;;
    --no-systemd) SYSTEMD=0; RESTART=0; shift ;;
    -h|--help) sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done

[[ "$MODE" == require || "$MODE" == prefer ]] || die "--mode must be require or prefer, not $MODE"
[[ "$UNIT" =~ ^[A-Za-z0-9_.@-]+$ ]] || die "--unit $UNIT is not a systemd unit name"
[[ "$PREFIX" == /* ]] || die "--prefix must be an absolute path"
[[ "$(uname -s)" == Linux ]] || die "this script is for Linux; on $(uname -s) see docs/FIPS.md"

case "$(uname -m)" in
  x86_64) ARCH=x64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "no FIPS provider build for $(uname -m)" ;;
esac

NAME="appcrane-fips-provider-${FIPS_PROVIDER_VERSION}-linux-${ARCH}"
DEST="$PREFIX/$FIPS_PROVIDER_VERSION"
DROPIN_DIR="/etc/systemd/system/${UNIT}.service.d"
DROPIN="$DROPIN_DIR/fips.conf"

need_root() { [[ "$(id -u)" == 0 ]] || die "run as root (sudo $0 ...): the provider lives in a root-owned directory and the systemd unit is changed"; }

restart_unit() {
  [[ "$RESTART" == 1 ]] || { say "not restarting $UNIT (--no-restart); run: systemctl restart $UNIT"; return 0; }
  local since
  since="$(date '+%Y-%m-%d %H:%M:%S')"
  systemctl restart "$UNIT"
  sleep 3
  if journalctl -u "$UNIT" --since "$since" --no-pager -o cat 2>/dev/null | grep -q 'refusing to start'; then
    journalctl -u "$UNIT" --since "$since" --no-pager -o cat | grep 'refusing to start' | tail -1 >&2
    die "$UNIT refused to start in FIPS mode (above); fix it, or run $0 --disable"
  fi
  if systemctl is-active --quiet "$UNIT"; then
    say "$UNIT restarted and running"
  else
    systemctl --no-pager status "$UNIT" | tail -20 >&2 || true
    die "$UNIT did not stay up after the restart; journalctl -u $UNIT shows why"
  fi
}

if [[ "$ACTION" == disable ]]; then
  need_root
  if [[ -f "$DROPIN" ]]; then
    rm -f "$DROPIN"
    rmdir "$DROPIN_DIR" 2>/dev/null || true
    systemctl daemon-reload
    say "removed $DROPIN: $UNIT no longer starts with the FIPS provider"
    restart_unit
  else
    say "no $DROPIN: FIPS mode was not enabled by this script"
  fi
  if [[ "$PURGE" == 1 && -d "$PREFIX" ]]; then
    rm -rf "$PREFIX"
    say "deleted $PREFIX"
  fi
  exit 0
fi

# The Node(s) that will run AppCrane: the one on PATH and the one AppCrane may
# have downloaded for itself (server/services/bundledNode.js), which safe-boot.sh
# puts first on PATH when it is needed.
if [[ ${#NODES[@]} -eq 0 ]]; then
  if command -v node >/dev/null 2>&1; then NODES+=("$(command -v node)"); fi
  if [[ -x "$REPO_DIR/.runtime/current/bin/node" ]]; then NODES+=("$REPO_DIR/.runtime/current/bin/node"); fi
  [[ ${#NODES[@]} -gt 0 ]] || die "no node found on PATH or in $REPO_DIR/.runtime/current; pass --node PATH"
fi

# A Node built --shared-openssl (RHEL and UBI nodejs, some distribution
# packages) uses the system OpenSSL and its configuration, and RHEL's build
# rejects --enable-fips/--force-fips outright. AppCrane's provider is for a Node
# that bundles its own OpenSSL; FIPS on a shared build follows the host.
check_node_kind() {
  local node="$1" out shared ossl major minor
  out="$(env -u OPENSSL_CONF -u OPENSSL_MODULES "$node" -p 'process.config.variables.node_shared_openssl + " " + process.versions.openssl' 2>&1)" \
    || die "$node did not run: $out"
  shared="${out%% *}"; ossl="${out#* }"
  if [[ "$shared" == true ]]; then
    die "$node is built --shared-openssl (it uses the system OpenSSL ${ossl}). AppCrane's bundled provider cannot be used with it.
  On RHEL or UBI nodejs, put the host in FIPS mode (fips-mode-setup --enable, reboot) and set APPCRANE_FIPS=require with no Node flags;
  or install the official Node build (nodejs.org or NodeSource), which bundles OpenSSL, and run this script again. docs/FIPS.md has both paths."
  fi
  major="${ossl%%.*}"; minor="${ossl#*.}"; minor="${minor%%.*}"
  local want_minor="${FIPS_PROVIDER_VERSION#*.}"; want_minor="${want_minor%%.*}"
  if [[ "$major" != 3 || "$minor" -lt "$want_minor" ]]; then
    die "$node bundles OpenSSL $ossl; the FIPS provider is $FIPS_PROVIDER_VERSION and is used here only with OpenSSL 3.${want_minor} or later (Node 22 and 24 bundle 3.5). Upgrade Node first."
  fi
  say "$node: $( "$node" -v ), bundled OpenSSL $ossl"
}

verify_with_node() {
  local node="$1" out
  out="$(env -u OPENSSL_MODULES OPENSSL_CONF="$DEST/openssl.cnf" "$node" -e '
    const c = require("crypto");
    let md5 = "available";
    try { c.createHash("md5"); } catch (e) { md5 = "refused"; }
    let loaded = "";
    try { loaded = require("fs").readFileSync("/proc/self/maps", "utf8").split("\n").map((l) => l.split(/\s+/)[5] || "").find((p) => p.endsWith("/fips.so")) || ""; } catch {}
    console.log(`getFips=${c.getFips()} md5=${md5} module=${loaded}`);
  ' 2>&1)" || die "$node failed to start with $DEST/openssl.cnf: $out"
  echo "  $node: $out"
  [[ "$out" == *"getFips=1 md5=refused module=$DEST/lib/ossl-modules/fips.so"* ]] \
    || die "$node is not in FIPS mode with $DEST/openssl.cnf (expected getFips=1, md5 refused, module $DEST/lib/ossl-modules/fips.so)"
}

buildinfo_matches() {
  local dir="$1" want got
  [[ -f "$dir/BUILDINFO" && -f "$dir/lib/ossl-modules/fips.so" ]] || return 1
  want="$(sed -n 's/^fips_so_sha256=//p' "$dir/BUILDINFO")"
  got="$(sha256sum "$dir/lib/ossl-modules/fips.so" | cut -d' ' -f1)"
  [[ -n "$want" && "$want" == "$got" ]]
}

for n in "${NODES[@]}"; do check_node_kind "$n"; done

if [[ "$ACTION" == verify ]]; then
  buildinfo_matches "$DEST" || die "$DEST has no provider whose fips.so matches its BUILDINFO; run $0"
  LD_LIBRARY_PATH="$DEST/lib" "$DEST/bin/openssl" fipsinstall -pedantic -section_name appcrane_fips_sect \
    -module "$DEST/lib/ossl-modules/fips.so" -in "$DEST/fipsmodule.cnf" -verify \
    || die "$DEST/fipsmodule.cnf does not verify against $DEST/lib/ossl-modules/fips.so; run $0 again"
  for n in "${NODES[@]}"; do verify_with_node "$n"; done
  [[ "$SYSTEMD" == 0 || -f "$DROPIN" ]] || die "provider verified, but $DROPIN is missing: $UNIT does not use it"
  say "verified: provider $FIPS_PROVIDER_VERSION at $DEST"
  exit 0
fi

need_root

pinned_sha() { [[ -f "$PINS" ]] && awk -v n="$NAME.tar.gz" '$2 == n { print $1 }' "$PINS" || true; }

fetch_provider() {
  local work="$1" want url base
  if [[ "$FROM_SOURCE" == 1 ]]; then
    for t in gcc make perl curl tar; do command -v "$t" >/dev/null 2>&1 || die "--from-source needs $t"; done
    say "building the provider from $FIPS_SOURCE_URL (a few minutes)"
    "$HERE/fips/build-provider.sh" "$work/out" >"$work/build.log" 2>&1 \
      || { tail -30 "$work/build.log" >&2; die "the provider build failed; $work/build.log has the full output"; }
    TARBALL="$work/out/$NAME.tar.gz"
    return 0
  fi
  want="$(pinned_sha)"
  [[ -n "$want" ]] || want="$EXTRA_SHA"
  [[ -n "$want" ]] || die "scripts/fips/provider.sha256 has no SHA-256 for $NAME.tar.gz. Use --from-source, or pass the hash published with the release as --sha256."
  if [[ -z "$TARBALL" ]]; then
    base="${FIPS_PROVIDER_BASE_URL:-}"
    if [[ -z "$base" ]]; then
      url="$(sed -n 's/.*"url": *"\(https:\/\/github\.com\/[^"]*\)".*/\1/p' "$REPO_DIR/package.json" | head -1)"
      url="${url#git+}"; url="${url%.git}"
      [[ -n "$url" ]] || die "package.json has no GitHub repository URL; set FIPS_PROVIDER_BASE_URL or use --tarball"
      base="$url/releases/download/fips-provider-${FIPS_PROVIDER_VERSION}"
    fi
    say "downloading $base/$NAME.tar.gz"
    curl -fsSL --retry 3 -o "$work/$NAME.tar.gz" "$base/$NAME.tar.gz" \
      || die "download failed; use --from-source, or --tarball with a copy of the release asset"
    TARBALL="$work/$NAME.tar.gz"
  fi
  echo "$want  $TARBALL" | sha256sum -c --quiet - || die "$TARBALL does not have the SHA-256 $want"
  say "SHA-256 of $NAME.tar.gz matches $want"
}

install_provider() {
  if buildinfo_matches "$DEST"; then
    say "provider $FIPS_PROVIDER_VERSION already at $DEST"
    return 0
  fi
  local work
  work="$(mktemp -d)"
  trap 'rm -rf "$work"; trap - RETURN' RETURN
  fetch_provider "$work"
  mkdir -p "$work/unpack"
  tar -xzf "$TARBALL" -C "$work/unpack" --no-same-owner
  [[ -d "$work/unpack/$NAME" ]] || die "$TARBALL does not contain $NAME/"
  buildinfo_matches "$work/unpack/$NAME" || die "$TARBALL: fips.so does not match the SHA-256 in its BUILDINFO"
  grep -qx "provider_version=$FIPS_PROVIDER_VERSION" "$work/unpack/$NAME/BUILDINFO" || die "$TARBALL is not provider $FIPS_PROVIDER_VERSION"
  install -d -m 0755 -o root -g root "$PREFIX"
  rm -rf "$DEST.new"
  mv "$work/unpack/$NAME" "$DEST.new"
  chown -R root:root "$DEST.new"
  chmod -R go-w "$DEST.new"
  rm -rf "$DEST"
  mv "$DEST.new" "$DEST"
  say "installed provider $FIPS_PROVIDER_VERSION at $DEST"
}

system_openssl_cnf() {
  local d
  if command -v openssl >/dev/null 2>&1; then
    d="$(env -u OPENSSL_CONF -u OPENSSL_MODULES openssl version -d 2>/dev/null | sed -n 's/^OPENSSLDIR: "\(.*\)"$/\1/p')"
    [[ -n "$d" && -f "$d/openssl.cnf" ]] && { echo "$d/openssl.cnf"; return; }
  fi
  for f in /etc/ssl/openssl.cnf /etc/pki/tls/openssl.cnf; do [[ -f "$f" ]] && { echo "$f"; return; }; done
}

configure_provider() {
  # Security policy 11.1: the configuration is generated by `openssl
  # fipsinstall` on each machine that uses the module, never edited by hand.
  LD_LIBRARY_PATH="$DEST/lib" "$DEST/bin/openssl" fipsinstall -pedantic -section_name appcrane_fips_sect \
    -module "$DEST/lib/ossl-modules/fips.so" -out "$DEST/fipsmodule.cnf.new" >/dev/null \
    || die "openssl fipsinstall failed on this machine: the provider's self-tests did not pass"
  mv "$DEST/fipsmodule.cnf.new" "$DEST/fipsmodule.cnf"
  chmod 0644 "$DEST/fipsmodule.cnf"
  say "ran openssl fipsinstall -pedantic: $DEST/fipsmodule.cnf"

  # Node reads the nodejs_conf section. The system configuration is included
  # first so that programs AppCrane starts (git, curl), which inherit
  # OPENSSL_CONF and read openssl_conf, still get the system's settings.
  # `module` names fips.so by path, so OPENSSL_MODULES is not needed and does
  # not leak into those programs; the section it sits in is completed by the
  # fipsinstall output included after it.
  local sys
  sys="$(system_openssl_cnf || true)"
  {
    echo "# Written by scripts/fips-enable.sh for OpenSSL FIPS provider ${FIPS_PROVIDER_VERSION} (CMVP #${FIPS_CMVP_CERT}). Run it again instead of editing."
    echo "nodejs_conf = appcrane_fips_init"
    [[ -n "$sys" ]] && echo ".include $sys"
    echo ""
    echo "[appcrane_fips_sect]"
    echo "module = $DEST/lib/ossl-modules/fips.so"
    echo ".include $DEST/fipsmodule.cnf"
    echo ""
    echo "[appcrane_fips_init]"
    echo "providers = appcrane_providers"
    echo "alg_section = appcrane_algorithms"
    echo ""
    echo "[appcrane_providers]"
    echo "fips = appcrane_fips_sect"
    echo "base = appcrane_base_sect"
    echo ""
    echo "[appcrane_base_sect]"
    echo "activate = 1"
    echo ""
    echo "[appcrane_algorithms]"
    echo "default_properties = fips=yes"
  } > "$DEST/openssl.cnf.new"
  mv "$DEST/openssl.cnf.new" "$DEST/openssl.cnf"
  chmod 0644 "$DEST/openssl.cnf"
}

install_provider
configure_provider
say "checking each Node with the new configuration"
for n in "${NODES[@]}"; do verify_with_node "$n"; done

ENV_LINES="OPENSSL_CONF=$DEST/openssl.cnf
APPCRANE_FIPS=$MODE"

if [[ "$SYSTEMD" == 0 ]]; then
  say "provider ready. Start AppCrane with:"
  echo "$ENV_LINES"
  exit 0
fi

command -v systemctl >/dev/null 2>&1 || die "systemctl not found; use --no-systemd and set the environment yourself"
want="[Service]
# Written by scripts/fips-enable.sh; remove with scripts/fips-enable.sh --disable.
Environment=OPENSSL_CONF=$DEST/openssl.cnf
Environment=APPCRANE_FIPS=$MODE"
if [[ -f "$DROPIN" && "$(cat "$DROPIN")" == "$want" ]]; then
  say "$DROPIN unchanged"
else
  install -d -m 0755 "$DROPIN_DIR"
  printf '%s\n' "$want" > "$DROPIN"
  chmod 0644 "$DROPIN"
  systemctl daemon-reload
  say "wrote $DROPIN"
fi
restart_unit
say "done: $UNIT runs with OpenSSL FIPS provider $FIPS_PROVIDER_VERSION (CMVP #$FIPS_CMVP_CERT), APPCRANE_FIPS=$MODE"
