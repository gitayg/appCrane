#!/usr/bin/env bash
#
# safe-boot.sh — out-of-process AppCrane boot wrapper with auto-rollback.
#
# Why this exists: v2.1.8 added an in-process auto-rollback in
# server/index.js, but a migration crash kills the node process before
# the recovery handler can run. Recovery has to happen OUTSIDE the node
# process. This script wraps `node server/index.js` and rolls the working
# tree back to the previous SHA if the child crashes during boot.
#
# Usage in systemd unit:
#   ExecStart=/root/appCrane/scripts/safe-boot.sh
# (Replaces the previous `ExecStart=/usr/bin/node /root/appCrane/server/index.js`)
#
# Behavior:
#   1. Spawn `node server/index.js`. Forward SIGTERM/SIGINT to the child.
#   2. If child exits cleanly (0): we exit 0 too.
#   3. If child exits non-zero AND uptime >= BOOT_GRACE_SECONDS: treat as
#      a runtime crash, not a boot crash. Exit with the child's code; let
#      systemd's Restart= policy handle it.
#   4. If child exits non-zero AND uptime < BOOT_GRACE_SECONDS: it's a
#      boot crash. Check the pending self-update file:
#        - exists, not completed, has previous_sha, attempts < MAX
#          → git reset --hard <previous_sha> + npm install + retry
#        - else: bail with the child's exit code
#   5. Hard cap of MAX_ROLLBACK_ATTEMPTS (persisted across loop iterations
#      to the pending file) prevents infinite loop if both versions
#      are broken.
#   6. Health gate: on the first spawn after a self-update that recorded a
#      health_url, the child must answer it with the target version within
#      APPCRANE_UPDATE_HEALTH_TIMEOUT seconds (default 120). If it exits or
#      times out, it is stopped and rolled back: previous SHA, the
#      node_modules and admin SPA kept in .self-update/previous, and the
#      pre-update database snapshot when the update had pending migrations.
#   7. A rollback a platform admin requested (POST /api/self-update/rollback)
#      runs the same way once the child exits.
#
# Dependencies:
#   - jq (for parsing the pending file). `apt install jq` if missing.
#
# Required environment:
#   - APPCRANE_DIR (default: directory this script lives in / ..)
#   - DATA_DIR (default: $APPCRANE_DIR/data)
#
# Exit codes:
#   0   clean shutdown (child exited 0 or got SIGTERM)
#   1+  child crashed and either no rollback was possible or
#       rollback budget was exhausted

set -uo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &> /dev/null && pwd)"
APPCRANE_DIR="${APPCRANE_DIR:-$(cd "$SCRIPT_DIR/.." && pwd)}"

# systemd does not load .env; the server does, and the first DATA_DIR line
# there wins. Resolve it the same way so the pending file is the one the server
# wrote (a relative path is relative to the WorkingDirectory, APPCRANE_DIR).
env_data_dir() {
  [ -f "$APPCRANE_DIR/.env" ] || return 0
  local v
  v="$(sed -n 's/^[[:space:]]*DATA_DIR[[:space:]]*=[[:space:]]*//p' "$APPCRANE_DIR/.env" | head -1 | sed 's/[[:space:]]*$//')"
  [ -n "$v" ] || return 0
  case "$v" in /*) echo "$v" ;; *) echo "$APPCRANE_DIR/${v#./}" ;; esac
}
DATA_DIR="${DATA_DIR:-$(env_data_dir)}"
DATA_DIR="${DATA_DIR:-${APPCRANE_DIR}/data}"
# server/index.js pendingUpdateFile(): DATA_DIR/self-update-pending.json. This
# used to read DATA_DIR/.self-update/..., a file nothing writes, so the
# out-of-process rollback never found an update to roll back.
PENDING_FILE="${DATA_DIR}/self-update-pending.json"
BOOT_GRACE_SECONDS="${BOOT_GRACE_SECONDS:-30}"
MAX_ROLLBACK_ATTEMPTS="${MAX_ROLLBACK_ATTEMPTS:-3}"
HEALTH_TIMEOUT_SECONDS="${APPCRANE_UPDATE_HEALTH_TIMEOUT:-120}"

log() {
  echo "[safe-boot] $*" >&2
}

cd "$APPCRANE_DIR"

# Forward SIGTERM/SIGINT from systemd to the child so a clean shutdown
# stays clean.
got_signal=0
child_pid=0
on_signal() {
  got_signal=1
  if [ "$child_pid" -ne 0 ]; then
    log "received signal, forwarding to node (pid=$child_pid)"
    kill -TERM "$child_pid" 2>/dev/null || true
  fi
}
trap on_signal TERM INT

read_pending_field() {
  local field="$1"
  if ! command -v jq >/dev/null 2>&1; then
    return 1
  fi
  if [ ! -f "$PENDING_FILE" ]; then
    return 1
  fi
  jq -r ".${field} // empty" "$PENDING_FILE"
}

# pending_set <jq-filter> [jq args...]: rewrite the pending file atomically.
pending_set() {
  local filter="$1" tmp
  shift
  tmp="$(mktemp "${PENDING_FILE}.XXXXXX")" || return 1
  if jq "$@" "$filter" "$PENDING_FILE" > "$tmp"; then mv "$tmp" "$PENDING_FILE"; else rm -f "$tmp"; return 1; fi
}

now_utc() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# The database file is swapped only while node is down. The failed release's
# copy (with its -wal/-shm, which would otherwise replay onto the restored file)
# is kept beside it as rolled-back-db/ for a post-mortem.
restore_db_snapshot() {
  local snap_dir db_file keep
  snap_dir="$(read_pending_field 'snapshot.dir')"
  db_file="$(read_pending_field 'db_path')"
  db_file="${db_file:-$DATA_DIR/deployhub.db}"
  if [ -z "$snap_dir" ] || [ ! -f "$snap_dir/deployhub.db" ]; then
    log "database snapshot missing (${snap_dir:-none}) — keeping the database as the failed release left it"
    return 1
  fi
  keep="$(dirname "$db_file")/rolled-back-db"
  rm -rf "$keep" && mkdir -p "$keep" || return 1
  for f in "$db_file" "$db_file-wal" "$db_file-shm"; do
    [ -e "$f" ] && mv "$f" "$keep/"
  done
  cp "$snap_dir/deployhub.db" "$db_file.restoring" && mv "$db_file.restoring" "$db_file" || return 1
  chmod 600 "$db_file" || true
  log "database restored from snapshot $(basename "$snap_dir"); the failed release's copy is in $keep"
  return 0
}

# attempt_rollback <mode> <reason>
#   crash      node died within BOOT_GRACE_SECONDS of a spawn
#   gate       an updated release failed the post-update health gate
#   requested  a platform admin asked for it (POST /api/self-update/rollback)
attempt_rollback() {
  local mode="${1:-crash}" reason="${2:-boot crash}"
  if ! command -v jq >/dev/null 2>&1; then
    log "jq not installed — cannot parse pending file. Install jq."
    return 1
  fi
  if [ ! -f "$PENDING_FILE" ]; then
    log "no pending self-update found at $PENDING_FILE — nothing to roll back to"
    return 1
  fi

  local prev_sha prev_version attempts completed health_url health_ok rolled prev_dir restore_db
  prev_sha="$(read_pending_field 'previous_sha')"
  prev_version="$(read_pending_field 'previous_version')"
  attempts="$(read_pending_field 'rollback_attempts')"
  completed="$(read_pending_field 'completed_at')"
  health_url="$(read_pending_field 'health_url')"
  health_ok="$(read_pending_field 'health_ok_at')"
  rolled="$(read_pending_field 'rolled_back_at')"
  prev_dir="$(read_pending_field 'previous_dir')"
  restore_db="$(read_pending_field 'restore_db')"
  attempts="${attempts:-0}"

  if [ -n "$rolled" ]; then
    log "the update to $(read_pending_field 'target_version') was already rolled back at $rolled"
    return 1
  fi
  if [ "$mode" = "crash" ]; then
    # A gated update is settled by the health gate; before that, completed_at
    # is only "the database opened".
    if [ -n "$health_url" ]; then completed="$health_ok"; fi
    if [ -n "$completed" ]; then
      log "pending update already completed — boot crash unrelated to last update"
      return 1
    fi
  fi
  if [ -z "$prev_sha" ]; then
    log "pending update has no previous_sha (legacy format pre-v2.1.8) — cannot auto-rollback. Manual recovery: git reset --hard <sha-before-${prev_version}> in $APPCRANE_DIR"
    return 1
  fi
  if [ "$attempts" -ge "$MAX_ROLLBACK_ATTEMPTS" ]; then
    log "auto-rollback budget exhausted ($attempts attempts). Both versions broken — manual intervention required."
    return 1
  fi

  log "rolling back to ${prev_version:-?} @ ${prev_sha:0:7} (attempt $((attempts + 1))/$MAX_ROLLBACK_ATTEMPTS): $reason"

  # Persist attempt counter BEFORE destructive ops so a crash mid-rollback
  # doesn't burn an attempt without recording it.
  pending_set '.rollback_attempts = ($n | tonumber) | .last_rollback_at = $t' \
    --arg n "$((attempts + 1))" --arg t "$(now_utc)"

  git config --global --add safe.directory "$APPCRANE_DIR" 2>/dev/null || true

  # The previous commit is local: it was HEAD before the update. Fetch only if
  # it somehow is not.
  if ! git cat-file -e "${prev_sha}^{commit}"; then
    if ! git fetch origin 2>&1 | sed 's/^/[safe-boot] git fetch: /' >&2; then
      log "git fetch failed — cannot roll back"
      return 1
    fi
  fi
  if ! git reset --hard "$prev_sha" 2>&1 | sed 's/^/[safe-boot] git reset: /' >&2; then
    log "git reset --hard $prev_sha failed"
    return 1
  fi
  if [ -n "$prev_dir" ] && [ -d "$prev_dir/node_modules" ]; then
    rm -rf "$APPCRANE_DIR/node_modules" && mv "$prev_dir/node_modules" "$APPCRANE_DIR/node_modules" || {
      log "could not restore the previous node_modules from $prev_dir"
      return 1
    }
    log "restored the previous node_modules"
  elif ! npm install --omit=dev --prefer-offline 2>&1 | sed 's/^/[safe-boot] npm: /' >&2; then
    log "npm install failed after rollback"
    return 1
  fi
  if [ -n "$prev_dir" ] && [ -d "$prev_dir/admin-app" ]; then
    rm -rf "$APPCRANE_DIR/docs/admin-app" && mv "$prev_dir/admin-app" "$APPCRANE_DIR/docs/admin-app" \
      && log "restored the previous admin SPA"
  fi

  local db_restored=false
  if [ "$restore_db" = "true" ] && restore_db_snapshot; then db_restored=true; fi

  pending_set '.rolled_back_at = $t | .rollback_reason = $r | .rollback_mode = $m | .db_restored = ($d == "true") | .outcome = "rolled_back"' \
    --arg t "$(now_utc)" --arg r "$reason" --arg m "$mode" --arg d "$db_restored"

  log "rollback to ${prev_version:-?} complete; re-spawning node"
  return 0
}

# True when the node just spawned is the first boot of a self-update that
# asked for a health gate (server/index.js writes health_url) and has no verdict.
update_gate_pending() {
  command -v jq >/dev/null 2>&1 || return 1
  [ -f "$PENDING_FILE" ] || return 1
  [ -n "$(read_pending_field 'health_url')" ] || return 1
  [ -z "$(read_pending_field 'health_ok_at')" ] || return 1
  [ -z "$(read_pending_field 'rolled_back_at')" ] || return 1
  [ -z "$(read_pending_field 'rollback_requested_at')" ] || return 1
  return 0
}

probe_version() {
  if command -v curl >/dev/null 2>&1; then
    curl -fs --max-time 3 "$1" | jq -r '.version // empty'
  else
    node -e 'fetch(process.argv[1],{signal:AbortSignal.timeout(3000)}).then(r=>r.ok?r.json():{}).then(j=>console.log(j.version||"")).catch(()=>{})' "$1"
  fi
}

# Sets GATE_RESULT to ok | exited | timeout | signal. The new process must
# answer health_url (GET /api/info, which queries the database) with the
# target version within HEALTH_TIMEOUT_SECONDS.
health_gate() {
  local url target deadline seen
  url="$(read_pending_field 'health_url')"
  target="$(read_pending_field 'target_version')"
  deadline=$(( $(date +%s) + HEALTH_TIMEOUT_SECONDS ))
  log "health gate: waiting up to ${HEALTH_TIMEOUT_SECONDS}s for $url to report v$target"
  while :; do
    if [ "$got_signal" -eq 1 ]; then GATE_RESULT=signal; return; fi
    if ! kill -0 "$child_pid" 2>/dev/null; then GATE_RESULT=exited; return; fi
    seen="$(probe_version "$url")"
    if [ "$seen" = "$target" ]; then GATE_RESULT=ok; return; fi
    GATE_SEEN="$seen"
    if [ "$(date +%s)" -ge "$deadline" ]; then GATE_RESULT=timeout; return; fi
    sleep 1
  done
}

stop_child() {
  kill -TERM "$child_pid" 2>/dev/null || true
  local i=0
  while kill -0 "$child_pid" 2>/dev/null && [ "$i" -lt 15 ]; do sleep 1; i=$((i + 1)); done
  kill -KILL "$child_pid" 2>/dev/null || true
  wait "$child_pid" 2>/dev/null || true
  child_pid=0
}

# ---------------------------------------------------------------------------
# Runtime reconciliation (v2.55.1)
# ---------------------------------------------------------------------------
#
# THIS IS THE ONLY NEW CODE A STUCK HOST WILL RUN.
#
# The self-update endpoint lives inside server/index.js, so the updater that
# executes is always the version being upgraded FROM. A host provisioned below
# the current Node floor runs an updater with no Node step: it does `git reset
# --hard origin/main` (which succeeds), then `npm install`, which .npmrc's
# engine-strict correctly refuses — leaving the working tree ahead of
# node_modules and the update dead. Measured: npm enforces engine-strict BEFORE
# any lifecycle script, so a preinstall hook cannot rescue it either.
#
# But the reset DID land, and systemd's ExecStart is this file, from that tree.
# So the next restart runs the NEW wrapper even though the node process was old.
# That makes this the one place a fix can reach a host that is already stuck.
#
# Everything here fails open. A boot wrapper that refuses to boot is worse than
# the problem it is solving, so every branch ends by spawning node anyway.

node_major() { node -p "process.versions.node.split('.')[0]" 2>/dev/null || echo ""; }

# A Node AppCrane downloaded for itself (v2.92.0, server/services/bundledNode.js)
# lives here. It is used only when the system Node is below the floor, so a
# host whose administrator later upgrades the system Node goes back to it.
BUNDLED_BIN="${APPCRANE_DIR}/.runtime/current/bin"

bundled_major() {
  [ -x "$BUNDLED_BIN/node" ] || { echo ""; return; }
  "$BUNDLED_BIN/node" -p "process.versions.node.split('.')[0]" 2>/dev/null || echo ""
}

# ok | vulnerable | unsupported for the given node binary (server/services/nodeSecurity.js),
# empty when it cannot tell. A known RCE in a supported major is fixed in place.
node_security() {
  "${1:-node}" "$APPCRANE_DIR/server/services/nodeSecurity.js" ${2:-} 2>/dev/null | head -1 || echo ""
}

bundled_is_newer() {
  local sys own
  sys="$(node -v 2>/dev/null)"; own="$("$BUNDLED_BIN/node" -v 2>/dev/null)"
  [ -n "$sys" ] && [ -n "$own" ] && [ "$sys" != "$own" ] \
    && [ "$(printf '%s\n%s\n' "$sys" "$own" | sort -V | tail -1)" = "$own" ]
}

# Put the bundled Node first on PATH when the system one is below the floor
# and the bundled one meets it. Returns 0 when it did.
use_bundled_node() {
  local want="$1" have bundled
  have="$(node_major)"; bundled="$(bundled_major)"
  [ -n "$bundled" ] && [ -n "$want" ] || return 1
  [ "$bundled" -ge "$want" ] || return 1
  if [ -n "$have" ] && [ "$have" -ge "$want" ] && [ "$BUNDLED_BIN/node" != "$(command -v node)" ]; then
    # The system Node meets the floor: the bundled one wins only when it has a
    # security fix the system one lacks, or is a newer release of the same major
    # (a security release newer than the built-in list in nodeSecurity.js).
    { [ "$(node_security node)" != "ok" ] && [ "$(node_security "$BUNDLED_BIN/node")" = "ok" ]; } \
      || { [ "$have" = "$bundled" ] && bundled_is_newer; } || return 1
  fi
  case ":$PATH:" in *":$BUNDLED_BIN:"*) ;; *) export PATH="$BUNDLED_BIN:$PATH" ;; esac
  return 0
}

# No root: download the official build into ${APPCRANE_DIR}/.runtime with the
# Node that is already here (any Node with fetch, 18+), then use it.
install_bundled_node() {
  local want="$1"
  log "downloading the official Node ${want} build into ${APPCRANE_DIR}/.runtime (no root needed)"
  APPCRANE_DIR="$APPCRANE_DIR" node "$APPCRANE_DIR/server/services/bundledNode.js" "$want" >/dev/null || return 1
  use_bundled_node "$want"
}

required_node_major() {
  node -p "((((require('${APPCRANE_DIR}/package.json').engines)||{}).node)||'').match(/(\\d+)/)?.[1]||''" 2>/dev/null || echo ""
}

# apt + nodesource, as root directly or via passwordless sudo. Anything else
# (no apt, no root, sudo wants a password) is not an error here — it is a host
# this script cannot fix, and it gets told exactly what to run.
upgrade_node() {
  local want="$1" sudo_cmd=""
  if [ "$(id -u)" -ne 0 ]; then
    if sudo -n true 2>/dev/null; then sudo_cmd="sudo -n"; else return 1; fi
  fi
  command -v apt-get >/dev/null 2>&1 || return 1
  log "upgrading Node to ${want}.x via nodesource"
  # shellcheck disable=SC2086
  curl -fsSL "https://deb.nodesource.com/setup_${want}.x" | $sudo_cmd bash - >&2 || return 1
  # shellcheck disable=SC2086
  $sudo_cmd apt-get install -y nodejs >&2 || return 1
  return 0
}

# A Node at or above the floor that is missing a security fix
# (server/services/nodeSecurity.js, e.g. CVE-2026-111497) is moved to the newest
# release of the SAME major, apt first, then the signed official build. Fails open.
reconcile_security() {
  local major="$1" verdict
  verdict="$(node_security node)"
  if [ "$verdict" = "unsupported" ]; then
    log "WARNING: $(node_security node --message)"
    return 0
  fi
  [ "$verdict" = "vulnerable" ] || return 0
  if [ "${APPCRANE_SKIP_NODE_UPGRADE:-}" = "1" ]; then
    log "WARNING: $(node_security node --message) APPCRANE_SKIP_NODE_UPGRADE=1 is set, so it was left alone."
    return 0
  fi
  log "$(node_security node --message) Upgrading within Node ${major}.x."
  if { upgrade_node "$major" && [ "$(node_security node)" = "ok" ]; } \
    || { install_bundled_node "$major" && [ "$(node_security node)" = "ok" ]; }; then
    log "Node is now $(node -v 2>/dev/null), with the security fix"
  else
    log "WARNING: could not install a patched Node ${major}.x automatically; AppCrane is booting on $(node -v 2>/dev/null). Run on this host:"
    log "    curl -fsSL https://deb.nodesource.com/setup_${major}.x | sudo -E bash -"
    log "    sudo apt-get install -y nodejs && sudo systemctl restart appcrane"
  fi
}

reconcile_runtime() {
  local have want
  want="$(required_node_major)"
  if [ -n "$want" ] && use_bundled_node "$want"; then
    log "using AppCrane's own Node $(node -v 2>/dev/null) from ${BUNDLED_BIN} (the system Node is below v${want})"
  fi
  have="$(node_major)"
  if [ -z "$have" ] || [ -z "$want" ]; then
    log "runtime check skipped (node=${have:-?}, required=${want:-?})"
    return 0
  fi
  if [ "$have" -ge "$want" ]; then
    # Still install if a previous update reset the tree but never got to npm.
    if [ ! -d "$APPCRANE_DIR/node_modules" ]; then
      log "node_modules missing — installing"
      npm install --omit=dev --prefer-offline 2>&1 | sed 's/^/[safe-boot] npm: /' >&2 || true
    fi
    reconcile_security "$have"
    return 0
  fi

  log "Node v${have} is below this release's floor of v${want} — a self-update cannot install dependencies until this is fixed"
  if upgrade_node "$want" || install_bundled_node "$want"; then
    log "Node is now $(node -v 2>/dev/null) — installing dependencies the blocked update could not"
    if npm install --omit=dev --prefer-offline 2>&1 | sed 's/^/[safe-boot] npm: /' >&2; then
      log "runtime reconciled; the stalled update is complete"
    else
      log "npm install still failed after the Node upgrade — booting anyway on the existing node_modules"
    fi
  else
    log "cannot upgrade Node automatically (no root or passwordless sudo with apt-get, and the official build could not be downloaded). Run on this host:"
    log "    curl -fsSL https://deb.nodesource.com/setup_${want}.x | sudo -E bash -"
    log "    sudo apt-get install -y nodejs && sudo systemctl restart appcrane"
  fi
  return 0
}

# ---------------------------------------------------------------------------
# Native addon ABI (v2.58.0)
# ---------------------------------------------------------------------------
#
# better-sqlite3 is a V8-ABI addon, not N-API: a binary built for Node 20
# declares MODULE_VERSION 115 and Node 22 demands 127. So ANY Node major change
# breaks it instantly — and the break is not at startup, it is at the first
# `new Database()`, which is why a bare `require()` succeeds and tells you
# nothing.
#
# This does not need an AppCrane update to happen. unattended-upgrades moving
# Node 20 -> 22 on its own is enough, and did it: the addon stopped loading, the
# process died on every boot, and with `Restart=always RestartSec=3` and no
# start limit systemd restarted it 10,394 times before anyone noticed.
#
# Measured on the real dependency tree (node:20 build, node:22 runtime):
#   npm install --omit=dev --prefer-offline  -> STILL BROKEN
#   npm rebuild better-sqlite3               -> FIXED
# The install is not enough because npm sees node_modules as satisfied and skips
# the addon entirely; only an explicit rebuild recompiles against the new ABI.
#
# Probed rather than inferred from a version stamp: the probe is the same
# operation the app performs on its first query, so it cannot disagree with
# reality the way a stamp can after a manual npm install or a restored backup.

NATIVE_PROBE='const D=require("better-sqlite3"); new D(":memory:").prepare("select 1").get();'

native_ok() { node -e "$NATIVE_PROBE" >/dev/null 2>&1; }

# Never rewrite the live addon in place. prebuild-install (tar-fs) writes
# better_sqlite3.node with createWriteStream: same inode, truncated and
# rewritten, and a running server that has it mapped executes the other build's
# code on its next query. That killed a production server twice (SIGSEGV) when
# this script was run by hand beside it under another Node. The file is renamed
# aside, so the rebuild writes a new inode; the aside copy is removed once the
# new one loads and put back otherwise.
ADDON="$APPCRANE_DIR/node_modules/better-sqlite3/build/Release/better_sqlite3.node"

reconcile_native() {
  if native_ok; then return 0; fi
  log "better-sqlite3 does not load under $(node -v 2>/dev/null) ($(command -v node)) — its ABI does not match this runtime. Rebuilding."
  local aside="$ADDON.$$.old" moved=0
  if [ -e "$ADDON" ] && mv -f "$ADDON" "$aside"; then moved=1; fi
  if rebuild_native 2>&1 | sed 's/^/[safe-boot] rebuild: /' >&2 && [ -e "$ADDON" ] && native_ok; then
    if [ "$moved" = 1 ]; then rm -f "$aside"; fi
    log "native addon rebuilt against $(node -v 2>/dev/null) and loading"
  else
    if [ "$moved" = 1 ] && [ -e "$aside" ]; then mv -f "$aside" "$ADDON"; fi
    log "rebuild did not fix better-sqlite3 — the app will crash on its first query."
    log "    build tools may be missing: apt-get install -y python3 make g++"
  fi
}

# npm and its install scripts run on the Node this script runs (first on PATH),
# with no npm_config_target/nodedir/runtime from the caller pointing elsewhere.
rebuild_native() {
  local bin_dir
  bin_dir="$(dirname "$(command -v node)")"
  env -u npm_config_target -u npm_config_nodedir -u npm_config_runtime -u npm_config_disturl \
    PATH="$bin_dir:$PATH" npm rebuild better-sqlite3
}

# ---------------------------------------------------------------------------
# Run only as appcrane.service, and on the service's Node
# ---------------------------------------------------------------------------
#
# Run by hand from a shell, this script used the first `node` on that shell's
# PATH (a Node 22 ahead of the service's Node 24), found the addon "broken",
# rebuilt it in place under the running server, and went on to start a second
# server. So: the Node is the one the unit would run, and the script refuses to
# run beside an active service.

SERVICE_UNIT="appcrane"

unit_prop() { systemctl show -p "$1" --value "$SERVICE_UNIT" 2>/dev/null; }

# Started by systemd, PATH already is the unit's. Started by hand on a host with
# the unit installed, take the PATH systemd gives it: the unit's Environment=PATH,
# else the manager's default; and the directory of a node the unit runs directly.
adopt_service_path() {
  [ -z "${INVOCATION_ID:-}" ] || return 0
  command -v systemctl >/dev/null 2>&1 || return 0
  [ "$(unit_prop LoadState)" = "loaded" ] || return 0
  local p exec_node
  p="$(unit_prop Environment | tr ' ' '\n' | sed -n 's/^PATH=//p' | tail -1)"
  [ -n "$p" ] || p="$(systemctl show-environment 2>/dev/null | sed -n 's/^PATH=//p' | tail -1)"
  exec_node="$(unit_prop ExecStart | sed -n 's/.*path=\([^ ;]*\).*/\1/p')"
  case "$exec_node" in */node) p="$(dirname "$exec_node")${p:+:$p}" ;; esac
  [ -n "$p" ] && export PATH="$p"
  return 0
}

# Allowed: started by systemd as this unit (INVOCATION_ID is the unit's), the
# unit not active, or no systemctl at all.
refuse_beside_service() {
  command -v systemctl >/dev/null 2>&1 || return 0
  systemctl is-active --quiet "$SERVICE_UNIT" 2>/dev/null || return 0
  if [ -n "${INVOCATION_ID:-}" ]; then
    local own
    own="$(unit_prop InvocationID)"
    if [ -z "$own" ] || [ "$own" = "$INVOCATION_ID" ]; then return 0; fi
  fi
  log "safe-boot.sh is run by ${SERVICE_UNIT}.service; it is already running (PID $(unit_prop MainPID))." \
    "Use \`crane update\` or \`systemctl restart ${SERVICE_UNIT}\`."
  exit 3
}

adopt_service_path

# --check-runtime prints the decision and exits, so the logic is testable
# without booting AppCrane or touching apt.
if [ "${1:-}" = "--check-runtime" ]; then
  want="$(required_node_major)"
  [ -n "$want" ] && use_bundled_node "$want" || true
  have="$(node_major)"
  echo "have=${have:-?} want=${want:-?}"
  if [ -n "$have" ] && [ -n "$want" ] && [ "$have" -lt "$want" ]; then
    echo "decision=upgrade"
  else
    echo "decision=ok"
  fi
  if native_ok; then echo "native=ok"; else echo "native=broken"; fi
  echo "security=$(node_security node)"
  echo "node_path=$(command -v node)"
  exit 0
fi

refuse_beside_service
reconcile_runtime
reconcile_native

# Tells the server's self-update that this wrapper started it, so it may
# install a bundled Node: this is what puts that Node on PATH at the restart.
export APPCRANE_SAFE_BOOT=1

while true; do
  start_time=$(date +%s)
  log "spawning node server/index.js"
  node server/index.js &
  child_pid=$!

  if update_gate_pending; then
    GATE_RESULT="" GATE_SEEN=""
    health_gate
    case "$GATE_RESULT" in
      ok)
        pending_set '.health_ok_at = $t | .outcome = "updated"' --arg t "$(now_utc)"
        log "health gate passed: v$(read_pending_field 'target_version') is up"
        ;;
      timeout)
        reason="v$(read_pending_field 'target_version') did not answer $(read_pending_field 'health_url') with its version within ${HEALTH_TIMEOUT_SECONDS}s (last seen: ${GATE_SEEN:-no answer})"
        log "health gate failed: $reason"
        stop_child
        if attempt_rollback gate "$reason"; then continue; fi
        log "no rollback possible — bailing"
        exit 1
        ;;
      exited)
        wait "$child_pid"
        exit_code=$?
        child_pid=0
        reason="v$(read_pending_field 'target_version') exited with code $exit_code before passing the health check"
        log "health gate failed: $reason"
        if attempt_rollback gate "$reason"; then continue; fi
        log "no rollback possible — bailing with exit=$exit_code"
        exit "$exit_code"
        ;;
    esac
  fi

  wait "$child_pid"
  exit_code=$?
  child_pid=0
  end_time=$(date +%s)
  uptime=$((end_time - start_time))

  if [ "$got_signal" -eq 1 ]; then
    log "exiting cleanly after signal forward (uptime=${uptime}s, child_exit=$exit_code)"
    exit 0
  fi

  if [ -n "$(read_pending_field 'rollback_requested_at')" ] && [ -z "$(read_pending_field 'rolled_back_at')" ]; then
    log "rollback requested by $(read_pending_field 'rollback_requested_by')"
    if attempt_rollback requested "$(read_pending_field 'rollback_reason')"; then continue; fi
    log "requested rollback failed — restarting on the code on disk"
    continue
  fi

  if [ "$exit_code" -eq 0 ]; then
    log "node exited 0 (uptime=${uptime}s) — clean shutdown"
    exit 0
  fi

  if [ "$uptime" -ge "$BOOT_GRACE_SECONDS" ]; then
    log "node ran ${uptime}s before crash (exit=$exit_code) — runtime failure, not boot. Letting systemd handle."
    exit "$exit_code"
  fi

  log "node crashed at boot (uptime=${uptime}s, exit=$exit_code) — checking for pending self-update"
  if attempt_rollback crash "exited with code $exit_code ${uptime}s after boot"; then
    # Loop continues: next iteration re-spawns node on the rolled-back code.
    continue
  fi

  log "no rollback possible — bailing with exit=$exit_code"
  exit "$exit_code"
done
