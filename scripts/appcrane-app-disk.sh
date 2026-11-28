#!/usr/bin/env bash
#
# Per-app disk images: each app environment's shared/ directory (data/ mounted
# at /data and volumes/) becomes a fixed-size ext4 image, so a write past the
# hard limit gets ENOSPC from the kernel and only that app is hit.
# scripts/install-host-hardening.sh installs a root-owned copy at
# /usr/local/lib/appcrane/appcrane-app-disk.sh, a sudoers rule for exactly that
# path, and /etc/appcrane/app-disk.conf (one line, DATA_DIR=<absolute path>),
# the only place this script reads the data root from:
#
#   sudo -n /usr/local/lib/appcrane/appcrane-app-disk.sh status demo production
#
# Commands (slug ^[a-z0-9][a-z0-9-]{0,62}$, env production|sandbox, size_mb an
# integer 64-10000000; anything else exits 2 and changes nothing):
#   status <slug> <env>              one JSON line: image, mounted, image_bytes
#                                    (the file), fs_bytes (used + avail of the
#                                    mounted filesystem, else its block count x
#                                    block size), used_bytes, avail_bytes, unit,
#                                    attached (to any loop device)
#   convert <slug> <env> <size_mb>   new image, shared/ copied in and verified,
#                                    shared/ kept as shared.pre-disk-<UTC stamp>,
#                                    mount unit enabled and started; prints
#                                    {"old_copy":"<path>"|null}
#   grow <slug> <env> <size_mb>      larger image, resized online: only while
#                                    its unit has it mounted, also while the
#                                    app's containers run
#   mount <slug> <env> / umount <slug> <env>   start / stop the mount unit
#   rename <old-slug> <new-slug> <env>         image and unit follow a renamed app
#   release <slug> <env>             the image's contents copied back into the
#                                    plain shared/ directory with its old owner
#                                    and mode, then the unit and image deleted;
#                                    when the image file is gone but its unit,
#                                    metadata or guarded directory remain, those
#                                    are cleared instead and it prints
#                                    {"lost":true} (the data went with the image)
#   drop-old-copy <slug> <env>       shared.pre-disk-* of that env deleted;
#                                    prints {"removed":[...]}
# grow, mount, umount, rename and release print the status line afterwards.
# Exit 3: refused (image exists or is missing, too small, shrinking, chattr
# unsupported, or the disk is in use: a running container bind-mounts shared/,
# or the image is mounted in another mount namespace; grow refuses only the
# latter, and not for a running container's namespace). Exit 4: another
# operation on the same app env holds its lock. Exit 1: failed (a convert that
# fails after creating the image removes it and leaves shared/ as it was; a
# release that fails leaves the image and its unit in place).
#
# Images, their metadata and the locks live under /var/lib/appcrane/disks
# (root 0700), out of reach of the run user, so the unit's What= cannot be
# redirected. DATA_DIR and everything under apps/ belong to the run user, so
# every path there is checked for symlinks before root acts on it, directory
# changes run from a working directory pinned and checked with pwd -P, and
# systemd refuses a Where= that contains a symlink. While an image is not
# mounted, the directory under its mount point is empty, root 0000 and
# immutable, so nothing (Docker included) can create shared/data in it: that
# app's container fails to start and every other app is unaffected.

set -uo pipefail
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
umask 022

CONF=/etc/appcrane/app-disk.conf
UNIT_DIR=/etc/systemd/system
VAR_DIR=/var/lib/appcrane
DISKS="$VAR_DIR/disks"

usage() { echo "appcrane-app-disk: $1" >&2; exit 2; }
fail() { echo "appcrane-app-disk: $1" >&2; exit 1; }
refuse() { echo "appcrane-app-disk: $1" >&2; exit 3; }

slug_ok() { [[ "$1" =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]]; }
env_ok() { [[ "$1" == production || "$1" == sandbox ]]; }
size_ok() { [[ "$1" =~ ^[1-9][0-9]{1,7}$ ]] && (( $1 >= 64 && $1 <= 10000000 )); }

cmd="${1:-}"
case "$cmd" in
  status|mount|umount|release|drop-old-copy)
    (( $# == 3 )) || usage "$cmd takes <slug> <env>"
    slug_ok "$2" || usage "slug is not ^[a-z0-9][a-z0-9-]{0,62}\$"
    env_ok "$3" || usage "env is not production or sandbox"
    SLUG="$2"; ENV="$3" ;;
  convert|grow)
    (( $# == 4 )) || usage "$cmd takes <slug> <env> <size_mb>"
    slug_ok "$2" || usage "slug is not ^[a-z0-9][a-z0-9-]{0,62}\$"
    env_ok "$3" || usage "env is not production or sandbox"
    size_ok "$4" || usage "size_mb is not an integer 64-10000000"
    SLUG="$2"; ENV="$3"; SIZE_MB="$4" ;;
  rename)
    (( $# == 4 )) || usage "rename takes <old-slug> <new-slug> <env>"
    slug_ok "$2" && slug_ok "$3" || usage "slug is not ^[a-z0-9][a-z0-9-]{0,62}\$"
    [[ "$2" != "$3" ]] || usage "old and new slug are the same"
    env_ok "$4" || usage "env is not production or sandbox"
    OLD_SLUG="$2"; SLUG="$3"; ENV="$4" ;;
  *) usage "command is not status, convert, grow, mount, umount, rename, release or drop-old-copy" ;;
esac

[[ -f "$CONF" && ! -L "$CONF" ]] || fail "$CONF missing: run scripts/install-host-hardening.sh as root"
_cs="$(stat -c '%u %a' "$CONF")"
[[ "${_cs%% *}" == 0 ]] && ! (( 8#${_cs##* } & 8#022 )) || fail "$CONF is not root-owned or is writable by others"
DATA_DIR="$(sed -n 's/^DATA_DIR=//p' "$CONF" | tail -n1)"
[[ "$DATA_DIR" =~ ^/[A-Za-z0-9._/-]*[A-Za-z0-9._-]$ && "/$DATA_DIR/" != */../* && "/$DATA_DIR/" != */./* && "$DATA_DIR" != *//* ]] \
  || fail "DATA_DIR in $CONF is not a plain absolute path"
[[ -d "$DATA_DIR" && "$(cd -P -- "$DATA_DIR" && pwd -P)" == "$DATA_DIR" ]] || fail "DATA_DIR $DATA_DIR is not a directory reached without symlinks"

img_of() { printf '%s/%s/%s.img' "$DISKS" "$1" "$ENV"; }
meta_of() { printf '%s/%s/%s.meta' "$DISKS" "$1" "$ENV"; }
mp_of() { printf '%s/apps/%s/%s/shared' "$DATA_DIR" "$1" "$ENV"; }
unit_of() { systemd-escape --path --suffix=mount "$1"; }
IMG="$(img_of "$SLUG")"
META="$(meta_of "$SLUG")"
ENV_DIR="$DATA_DIR/apps/$SLUG/$ENV"
MP="$ENV_DIR/shared"
UNIT="$(unit_of "$MP")"

# Every component from DATA_DIR down to $1 that exists is a real directory or
# file, never a symlink.
no_links() {
  local p="$DATA_DIR" rest="${1#"$DATA_DIR"/}" part
  local IFS=/
  for part in $rest; do
    p="$p/$part"
    [[ -L "$p" ]] && fail "$p is a symlink"
    [[ -e "$p" ]] || return 0
  done
}

# cd into $1, refusing unless it is exactly that path with no symlink in it.
pin_dir() {
  no_links "$1"
  cd -P -- "$1" 2>/dev/null || fail "cannot enter $1"
  [[ "$(pwd -P)" == "$1" ]] || fail "$1 moved while it was checked"
}

# /var/lib/appcrane/disks and its <slug> directory $1 (when given) exist,
# root-owned, never symlinks, and nobody else can write in them.
disks_dir() {
  [[ ! -L "$VAR_DIR" && ! -L "$DISKS" ]] || fail "$VAR_DIR or $DISKS is a symlink"
  [[ -d "$VAR_DIR" ]] || install -d -o root -g root -m 0755 "$VAR_DIR" || fail "cannot create $VAR_DIR"
  local vs; vs="$(stat -c '%u %a' "$VAR_DIR")"
  [[ "${vs%% *}" == 0 ]] && ! (( 8#${vs##* } & 8#022 )) || fail "$VAR_DIR is not root-owned or is writable by others"
  [[ -d "$DISKS" ]] || install -d -o root -g root -m 0700 "$DISKS" || fail "cannot create $DISKS"
  [[ "$(stat -c '%u %a' "$DISKS")" == "0 700" ]] || { chown root:root "$DISKS" && chmod 0700 "$DISKS"; } || fail "cannot secure $DISKS"
  [[ -n "${1:-}" ]] || return 0
  local d="$DISKS/$1"
  [[ ! -L "$d" ]] || fail "$d is a symlink"
  [[ -d "$d" ]] || install -d -o root -g root -m 0700 "$d" || fail "cannot create $d"
  [[ "$(stat -c '%u %a' "$d")" == "0 700" ]] || fail "$d is not root-owned 0700"
}

# One mutating operation at a time per app env: fd 9 locks $SLUG, fd 8 $OLD_SLUG.
lock_env() {
  local f="$DISKS/$1/.$ENV.lock"
  [[ ! -L "$f" ]] || fail "$f is a symlink"
  if [[ "$2" == 9 ]]; then exec 9>>"$f" || fail "cannot open $f"; flock -n 9
  else exec 8>>"$f" || fail "cannot open $f"; flock -n 8
  fi || { echo "appcrane-app-disk: busy: another disk operation on $1 $ENV is running" >&2; exit 4; }
}

# Image $1 is a root-owned regular file, not a symlink.
img_safe() {
  [[ -f "$1" && ! -L "$1" && "$(stat -c %u "$1")" == 0 ]] || fail "$1 is not a root-owned regular file"
}

# Loop device behind the mount at $1 when it is backed by image $2, else empty.
loop_of() {
  local src back
  src="$(findmnt -n -o SOURCE --mountpoint "$1" 2>/dev/null | tail -n1)"
  [[ "$src" == /dev/loop* ]] || return 0
  back="$(losetup -n -O BACK-FILE "$src" 2>/dev/null | sed 's/[[:space:]]*$//')"
  [[ "$back" == "$2" ]] && printf '%s' "$src"
}

loops_of() { [[ -e "$1" ]] && losetup -n -O NAME -j "$1" 2>/dev/null; }

# Block count x block size of the ext4 filesystem on $1 (image file or loop device).
fs_total() {
  dumpe2fs -h "$1" 2>/dev/null | awk -F: '/^Block count:/ {c = $2} /^Block size:/ {s = $2} END {if (c && s) printf "%d", c * s}'
}

# Exit 3 unless every loop device holding image $1 is mounted only at $2 in
# this mount namespace. A copy in another namespace counts too (a container's
# bind mount, a process that unshared it), unless it is a propagation peer or
# slave of the mount at $2, which an unmount of $2 takes with it. A loop device
# attached but mounted nowhere is still held (a lazy unmount) and counts.
# Namespaces listed in $3 (space-separated mnt:[N]) are not counted.
only_here() {
  local img="$1" mp="$2" skip=" ${3:-} " l mm self here peer p ns pt tags seen found
  self="$(readlink /proc/self/ns/mnt)"
  here="$(loop_of "$mp" "$img")"
  for l in $(loops_of "$img"); do
    mm="$(printf '%d:%d' "0x$(stat -c %t "$l")" "0x$(stat -c %T "$l")")"
    peer=""
    if [[ "$l" == "$here" ]]; then
      peer="$(awk -v mm="$mm" -v mp="$mp" '$3 == mm && $5 == mp { for (i = 7; i <= NF && $i != "-"; i++) if ($i ~ /^shared:/) { sub(/^shared:/, "", $i); print $i } }' /proc/self/mountinfo | tail -n1)"
    fi
    seen=" "; found=0
    while read -r p ns; do
      [[ "$seen" == *" $ns "* ]] && continue
      seen+="$ns "
      while read -r pt tags; do
        [[ -n "$pt" ]] || continue
        found=1
        [[ "$skip" == *" $ns "* ]] && continue
        [[ "$ns" == "$self" && "$l" == "$here" && "$pt" == "$mp" ]] && continue
        [[ "$ns" != "$self" && -n "$peer" && " $tags " =~ \ (shared|master):$peer\  ]] && continue
        if [[ "$ns" == "$self" ]]; then refuse "$img is in use: $l is also mounted at $pt"; fi
        refuse "$img is in use: $l is mounted at $pt in another mount namespace (a container or a process still holds it)"
      done < <(awk -v mm="$mm" '$3 == mm { t = ""; for (i = 7; i <= NF && $i != "-"; i++) t = t " " $i; print $5 t }' "/proc/$p/mountinfo" 2>/dev/null)
    done < <(stat -c '%N' /proc/[0-9]*/ns/mnt 2>/dev/null | sed -n "s|^'/proc/\([0-9]*\)/ns/mnt' -> '\(.*\)'\$|\1 \2|p")
    (( found )) || refuse "$img is in use: $l is attached but mounted nowhere (a lazy unmount still holds it)"
  done
}

# Wait for the loop devices of $1 to go (autoclear after the last unmount).
detached() {
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    [[ -z "$(loops_of "$1")" ]] && return 0
    sleep 0.3
  done
  return 1
}

status_json() {
  local img=false mounted=false ib=null fb=null used=null avail=null unit=false attached=false
  if [[ -f "$IMG" && ! -L "$IMG" ]]; then
    img=true; ib="$(stat -c %s "$IMG")"
    [[ -n "$(loops_of "$IMG")" ]] && attached=true
  fi
  if [[ -n "$(loop_of "$MP" "$IMG")" ]]; then
    mounted=true
    read -r used avail < <(df -B1 --output=used,avail "$MP" | awk 'NR==2 {print $1, $2}')
    [[ "$used" =~ ^[0-9]+$ && "$avail" =~ ^[0-9]+$ ]] && fb=$((used + avail))
  elif [[ "$img" == true ]]; then
    fb="$(fs_total "$IMG")"
  fi
  [[ -f "$UNIT_DIR/$UNIT" ]] && unit=true
  printf '{"image":%s,"mounted":%s,"image_bytes":%s,"fs_bytes":%s,"used_bytes":%s,"avail_bytes":%s,"unit":%s,"attached":%s}\n' \
    "$img" "$mounted" "$ib" "${fb:-null}" "${used:-null}" "${avail:-null}" "$unit" "$attached"
}

write_unit() {
  local tmp
  tmp="$(mktemp "$UNIT_DIR/.appcrane-app-disk.XXXXXX")" || fail "cannot write in $UNIT_DIR"
  cat > "$tmp" <<UNIT
# Written by AppCrane scripts/appcrane-app-disk.sh
[Unit]
Description=AppCrane disk image for $1 $ENV
Before=docker.service

[Mount]
What=$2
Where=$3
Type=ext4
Options=loop,nodev,nosuid

[Install]
WantedBy=docker.service local-fs.target
UNIT
  chmod 0644 "$tmp" && mv -f "$tmp" "$UNIT_DIR/$4" || { rm -f "$tmp"; fail "cannot install $UNIT_DIR/$4"; }
}

drop_unit() {
  systemctl disable --now "$1" >/dev/null 2>&1 || true
  rm -f "$UNIT_DIR/$1"
  systemctl daemon-reload
}

start_unit() {
  systemctl daemon-reload && systemctl enable "$1" >/dev/null 2>&1 && systemctl start "$1"
}

immutable() { [[ "$(lsattr -d "$1" 2>/dev/null | cut -d' ' -f1)" == *i* ]]; }

# The directory under the (unmounted) mount point $1: empty, root 0000, immutable.
guard_under() {
  pin_dir "$1"
  if ! immutable .; then
    [[ -z "$(find . -mindepth 1 -maxdepth 1 -print -quit)" ]] || { cd /; refuse "$1 is not mounted and holds files: something wrote under the mount point"; }
    chown root:root . && chmod 0000 . && chattr +i . || { cd /; fail "cannot make $1 immutable"; }
  fi
  cd /
}

# Exit 3 when a running container bind-mounts shared/ or anything in it.
no_container_uses() {
  command -v docker >/dev/null 2>&1 || return 0
  local ids srcs src
  ids="$(docker ps -q --no-trunc 2>/dev/null)" || refuse "cannot list containers (docker ps failed)"
  [[ -n "$ids" ]] || return 0
  srcs="$(docker inspect -f '{{range .Mounts}}{{.Source}}{{"\n"}}{{end}}' $ids 2>/dev/null)" || refuse "cannot inspect containers"
  while IFS= read -r src; do
    [[ "$src" == "$1" || "$src" == "$1"/* ]] && refuse "a running container mounts $src: stop it first"
  done <<<"$srcs"
}

# Mount namespaces (mnt:[N]) of the running containers that bind-mount $1 or
# anything in it.
container_ns() {
  command -v docker >/dev/null 2>&1 || return 0
  local ids info pid rest src out=""
  ids="$(docker ps -q --no-trunc 2>/dev/null)" || refuse "cannot list containers (docker ps failed)"
  [[ -n "$ids" ]] || return 0
  info="$(docker inspect -f '{{.State.Pid}}{{range .Mounts}}{{"\t"}}{{.Source}}{{end}}' $ids 2>/dev/null)" || refuse "cannot inspect containers"
  while IFS=$'\t' read -r pid rest; do
    [[ "$pid" =~ ^[1-9][0-9]*$ ]] || continue
    while IFS= read -r src; do
      if [[ "$src" == "$1" || "$src" == "$1"/* ]]; then out+=" $(readlink "/proc/$pid/ns/mnt" 2>/dev/null)"; break; fi
    done < <(tr '\t' '\n' <<<"$rest")
  done <<<"$info"
  printf '%s' "$out"
}

file_count() { find "$1" -mindepth 1 \( -path "$1/lost+found" -prune -o -printf '.' \) | wc -c; }
file_bytes() { find "$1" -mindepth 1 \( -path "$1/lost+found" -prune -o -type f -printf '%s\n' \) | awk '{s += $1} END {printf "%d", s}'; }

# Undo a convert or a release that stops part way. Runs on any exit while
# CONVERTING or RELEASING is set; TERM, INT and HUP exit through it too.
CONVERTING=0; RELEASING=0; TMP_MNT=""; OLD_NAME=""; NEW_ID=""; CLEARED=0; WAS_MOUNTED=0
undo_convert() {
  cd /
  if [[ -f "$UNIT_DIR/$UNIT" ]]; then drop_unit "$UNIT"; fi
  [[ -z "$(loop_of "$MP" "$IMG")" ]] || umount "$MP" 2>/dev/null
  [[ -n "$TMP_MNT" ]] && { umount "$TMP_MNT" 2>/dev/null; rmdir "$TMP_MNT" 2>/dev/null; }
  if [[ -n "$OLD_NAME$NEW_ID" ]] && cd -P -- "$ENV_DIR" 2>/dev/null && [[ "$(pwd -P)" == "$ENV_DIR" ]]; then
    if [[ -n "$NEW_ID" && -d shared && ! -L shared && "$(stat -c '%d:%i' shared)" == "$NEW_ID" ]]; then
      chattr -i shared 2>/dev/null; rmdir shared 2>/dev/null
    fi
    [[ -z "$OLD_NAME" || -e shared ]] || mv -T -- "$OLD_NAME" shared
    cd /
  fi
  rm -f -- "$IMG" "$META"
}
undo_release() {
  cd /
  if (( CLEARED )) && cd -P -- "$MP" 2>/dev/null && [[ "$(pwd -P)" == "$MP" && "$(stat -c '%d:%i' .)" == "$NEW_ID" ]]; then
    find . -mindepth 1 -delete 2>/dev/null
    chown root:root . && chmod 0000 . && chattr +i .
    cd /
  fi
  [[ -n "$TMP_MNT" ]] && { umount "$TMP_MNT" 2>/dev/null; rmdir "$TMP_MNT" 2>/dev/null; }
  (( WAS_MOUNTED )) && [[ -f "$UNIT_DIR/$UNIT" ]] && systemctl start "$UNIT" 2>/dev/null
}
on_exit() {
  if (( CONVERTING )); then undo_convert; fi
  if (( RELEASING )); then undo_release; fi
}
trap on_exit EXIT
trap 'exit 1' TERM INT HUP

do_convert() {
  [[ -d "$ENV_DIR" ]] || refuse "$ENV_DIR does not exist"
  no_links "$MP"
  disks_dir "$SLUG"
  lock_env "$SLUG" 9
  [[ ! -e "$IMG" ]] || refuse "$IMG already exists"
  [[ -z "$(findmnt -n --mountpoint "$MP" 2>/dev/null)" ]] || refuse "$MP is already a mount point"
  no_container_uses "$MP"
  local want=$((SIZE_MB * 1024 * 1024)) used=0 apparent owner mode have_old=0 free stamp probe
  if [[ -e "$MP" ]]; then
    [[ -d "$MP" ]] || refuse "$MP is not a directory"
    have_old=1
    used="$(du -s -B1 -x "$MP" | cut -f1)"
    apparent="$(du -s -b -x "$MP" | cut -f1)"
    (( apparent > used )) && used=$apparent
    owner="$(stat -c '%u:%g' "$MP")"; mode="$(stat -c '%a' "$MP")"
  else
    owner="$(stat -c '%u:%g' "$ENV_DIR")"; mode=755
  fi
  (( want >= used + used / 10 )) || refuse "size ${SIZE_MB} MB is smaller than the current usage ($used bytes) plus 10%"
  free="$(df -B1 --output=avail "$DATA_DIR" | awk 'NR==2 {print $1}')"
  [[ "$free" =~ ^[0-9]+$ ]] || fail "cannot read the free space under $DATA_DIR"
  (( free > used + 64 * 1024 * 1024 )) || refuse "only $free bytes free under $DATA_DIR, the copy needs $used"

  pin_dir "$ENV_DIR"
  probe=".appcrane-chattr-$$"
  mkdir -m 0700 "$probe" || fail "cannot create a probe directory in $ENV_DIR"
  if ! chattr +i "$probe" 2>/dev/null || ! immutable "$probe"; then
    rmdir "$probe" 2>/dev/null; cd /
    refuse "chattr +i is not supported on the filesystem of $DATA_DIR, so a missing image could not be kept from being written under the mount point"
  fi
  chattr -i "$probe" && rmdir "$probe" || fail "cannot remove the probe directory $ENV_DIR/$probe"
  cd /

  CONVERTING=1
  truncate -s "$want" "$IMG" || fail "cannot create $IMG"
  chmod 0600 "$IMG" || fail "cannot chmod $IMG"
  mkfs.ext4 -F -m 0 -q "$IMG" || fail "mkfs.ext4 failed"
  TMP_MNT="$(mktemp -d "$DISKS/$SLUG/.convert.XXXXXX")" || { TMP_MNT=""; fail "cannot create a temporary mount point"; }
  mount -o loop,nodev,nosuid "$IMG" "$TMP_MNT" || fail "cannot mount $IMG"
  chown "$owner" "$TMP_MNT" && chmod "$mode" "$TMP_MNT" || fail "cannot set the owner of the new disk"
  if (( have_old )); then
    pin_dir "$MP"
    cp -a . "$TMP_MNT/" || fail "copy into $IMG failed (is the size too small?)"
    local c1 c2 b1 b2
    c1="$(file_count "$MP")"; c2="$(file_count "$TMP_MNT")"
    b1="$(file_bytes "$MP")"; b2="$(file_bytes "$TMP_MNT")"
    cd /
    [[ "$c1" == "$c2" && "$b1" == "$b2" ]] || fail "copy check failed: $c1 entries / $b1 bytes in $MP, $c2 / $b2 in the image"
  fi
  sync
  umount "$TMP_MNT" || fail "cannot unmount the temporary mount point"
  rmdir "$TMP_MNT"; TMP_MNT=""

  pin_dir "$ENV_DIR"
  if (( have_old )); then
    stamp="$(date -u +%Y%m%dT%H%M%S)"
    [[ ! -e "shared.pre-disk-$stamp" ]] || fail "$ENV_DIR/shared.pre-disk-$stamp already exists"
    mv -T -- shared "shared.pre-disk-$stamp" || fail "cannot rename $MP"
    OLD_NAME="shared.pre-disk-$stamp"
  fi
  mkdir -m 0000 shared || fail "cannot recreate $MP"
  NEW_ID="$(stat -c '%d:%i' shared)"
  cd -P shared && [[ "$(pwd -P)" == "$MP" && "$(stat -c '%d:%i' .)" == "$NEW_ID" ]] || fail "$MP moved while it was created"
  chown root:root . && chmod 0000 . && chattr +i . || fail "cannot make $MP immutable"
  cd /

  local mtmp
  mtmp="$(mktemp "$DISKS/$SLUG/.meta.XXXXXX")" || fail "cannot write $META"
  printf 'owner=%s\nmode=%s\n' "$owner" "$mode" > "$mtmp" && chmod 0600 "$mtmp" && mv -f "$mtmp" "$META" || { rm -f "$mtmp"; fail "cannot write $META"; }
  write_unit "$SLUG" "$IMG" "$MP" "$UNIT"
  no_links "$MP"
  [[ "$(stat -c '%d:%i' "$MP")" == "$NEW_ID" ]] || fail "$MP was replaced before it was mounted"
  start_unit "$UNIT" && [[ -n "$(loop_of "$MP" "$IMG")" ]] || fail "mount unit $UNIT did not mount $IMG at $MP; shared/ restored"
  CONVERTING=0
  if [[ -n "$OLD_NAME" ]]; then printf '{"old_copy":"%s"}\n' "$ENV_DIR/$OLD_NAME"; else printf '{"old_copy":null}\n'; fi
}

do_grow() {
  disks_dir "$SLUG"
  lock_env "$SLUG" 9
  [[ -e "$IMG" ]] || refuse "$IMG does not exist"
  img_safe "$IMG"
  no_links "$MP"
  local want=$((SIZE_MB * 1024 * 1024)) file fs loop
  loop="$(loop_of "$MP" "$IMG")"
  [[ -n "$loop" && -f "$UNIT_DIR/$UNIT" ]] && systemctl is-active --quiet "$UNIT" \
    || refuse "$IMG is not mounted at $MP by $UNIT: grow is online only, mount it first"
  [[ "$(loops_of "$IMG" | wc -l)" == 1 ]] || refuse "$IMG is attached to more than one loop device"
  # The app's containers hold bind mounts of this same filesystem, which an
  # online resize grows with it; any other namespace's private copy refuses.
  local cns; cns="$(container_ns "$MP")" || exit 3
  only_here "$IMG" "$MP" "$cns"
  file="$(stat -c %s "$IMG")"
  fs="$(fs_total "$loop")"
  [[ "$fs" =~ ^[0-9]+$ ]] || fail "cannot read the filesystem size of $loop"
  (( want > fs )) || refuse "size ${SIZE_MB} MB is not larger than the filesystem ($fs bytes): shrinking is not supported"
  (( want >= file )) || refuse "size ${SIZE_MB} MB is smaller than the image file ($file bytes) left by an earlier grow: grow to at least that"
  if (( want > file )); then truncate -s "$want" "$IMG" || fail "cannot extend $IMG"; fi
  losetup -c "$loop" || fail "losetup -c $loop failed"
  resize2fs "$loop" >/dev/null 2>&1 || fail "online resize2fs of $loop failed"
  status_json
}

do_mount() {
  disks_dir "$SLUG"
  lock_env "$SLUG" 9
  [[ -f "$UNIT_DIR/$UNIT" ]] || refuse "no mount unit for $MP"
  img_safe "$IMG"
  no_links "$MP"
  [[ -d "$MP" ]] || fail "$MP does not exist"
  if [[ -z "$(loop_of "$MP" "$IMG")" ]]; then
    guard_under "$MP"
    systemctl start "$UNIT" || fail "cannot start $UNIT"
    [[ -n "$(loop_of "$MP" "$IMG")" ]] || fail "$UNIT started but $IMG is not mounted at $MP"
  fi
  status_json
}

do_umount() {
  disks_dir "$SLUG"
  lock_env "$SLUG" 9
  no_links "$MP"
  if [[ -e "$IMG" ]]; then
    img_safe "$IMG"
    no_container_uses "$MP"
    only_here "$IMG" "$MP"
  fi
  if [[ -f "$UNIT_DIR/$UNIT" ]]; then systemctl stop "$UNIT" || fail "cannot stop $UNIT (in use?)"; fi
  [[ -z "$(loop_of "$MP" "$IMG")" ]] || umount "$MP" || fail "cannot unmount $MP (in use?)"
  [[ ! -e "$IMG" ]] || detached "$IMG" || fail "$IMG is still attached to a loop device after the unmount"
  status_json
}

do_rename() {
  local old_img old_meta old_mp old_unit at
  old_img="$(img_of "$OLD_SLUG")"; old_meta="$(meta_of "$OLD_SLUG")"
  old_mp="$(mp_of "$OLD_SLUG")"; old_unit="$(unit_of "$old_mp")"
  disks_dir "$OLD_SLUG"
  disks_dir "$SLUG"
  lock_env "$OLD_SLUG" 8
  lock_env "$SLUG" 9
  [[ -e "$old_img" ]] || refuse "$old_img does not exist"
  [[ ! -e "$IMG" ]] || refuse "$IMG already exists"
  img_safe "$old_img"
  no_links "$MP"
  no_links "$old_mp"
  [[ -d "$MP" ]] || refuse "$MP does not exist: move the app directory first"
  no_container_uses "$MP"
  no_container_uses "$old_mp"
  # A directory moved with the image still mounted inside carries the mount
  # along, and the old unit then cannot stop (its path is gone).
  at="$old_mp"; [[ -z "$(loop_of "$MP" "$old_img")" ]] || at="$MP"
  only_here "$old_img" "$at"
  [[ -z "$(loop_of "$MP" "$old_img")" ]] || umount "$MP" || fail "cannot unmount $MP (in use?)"
  if [[ -f "$UNIT_DIR/$old_unit" ]]; then systemctl stop "$old_unit" >/dev/null 2>&1 || systemctl reset-failed "$old_unit" >/dev/null 2>&1; fi
  [[ -z "$(loop_of "$old_mp" "$old_img")" ]] || umount "$old_mp" || fail "cannot unmount $old_mp (in use?)"
  detached "$old_img" || fail "$old_img is still attached to a loop device after the unmount"
  guard_under "$MP"
  mv -T -- "$old_img" "$IMG" || fail "cannot move $old_img"
  if [[ -e "$old_meta" ]]; then mv -T -- "$old_meta" "$META" || fail "cannot move $old_meta"; fi
  drop_unit "$old_unit"
  rm -f -- "$DISKS/$OLD_SLUG/.$ENV.lock"
  rmdir "$DISKS/$OLD_SLUG" 2>/dev/null
  write_unit "$SLUG" "$IMG" "$MP" "$UNIT"
  start_unit "$UNIT" && [[ -n "$(loop_of "$MP" "$IMG")" ]] || fail "mount unit $UNIT did not mount $IMG at $MP"
  status_json
}

# The image file is gone (deleted, or lost with its disk) while its unit, its
# metadata or the guarded directory under the mount point remain: drop the
# unit, clear the guard, give shared/ back its recorded owner and mode (the env
# directory's owner and 755 without metadata) and delete the metadata, so the
# env can be deleted like any other. The data went with the image.
release_lost() {
  local owner="" mode="" left=0
  no_links "$MP"
  [[ -f "$UNIT_DIR/$UNIT" || -e "$META" ]] && left=1
  [[ -d "$MP" ]] && immutable "$MP" && left=1
  (( left )) || refuse "$IMG does not exist"
  [[ -z "$(findmnt -n --mountpoint "$MP" 2>/dev/null)" ]] \
    || refuse "$MP is still mounted although $IMG is gone (deleted while in use?): umount it first"
  if [[ -e "$META" ]]; then
    [[ -f "$META" && ! -L "$META" ]] || fail "$META is not a regular file"
    owner="$(sed -n 's/^owner=//p' "$META" | tail -n1)"; mode="$(sed -n 's/^mode=//p' "$META" | tail -n1)"
    [[ "$owner" =~ ^[0-9]+:[0-9]+$ && "$mode" =~ ^[0-7]{3,4}$ ]] || fail "$META does not hold an owner and a mode"
  elif [[ -d "$MP" ]]; then
    owner="$(stat -c '%u:%g' "$ENV_DIR")"; mode=755
  fi
  if [[ -f "$UNIT_DIR/$UNIT" ]]; then drop_unit "$UNIT"; fi
  systemctl reset-failed "$UNIT" >/dev/null 2>&1
  if [[ -d "$MP" ]]; then
    pin_dir "$MP"
    if immutable .; then chattr -i . || fail "cannot clear the immutable flag of $MP"; fi
    chown "$owner" . && chmod "$mode" . || fail "cannot restore the owner and mode of $MP"
    cd /
  fi
  rm -f -- "$META" || fail "cannot delete $META"
  rm -f -- "$DISKS/$SLUG/.$ENV.lock"
  rmdir "$DISKS/$SLUG" 2>/dev/null
  printf '{"lost":true}\n'
}

do_release() {
  disks_dir "$SLUG"
  lock_env "$SLUG" 9
  if [[ ! -e "$IMG" && ! -L "$IMG" ]]; then release_lost; return; fi
  img_safe "$IMG"
  [[ -f "$META" && ! -L "$META" ]] || fail "$META is missing: the owner and mode of shared/ before the convert are unknown"
  local owner mode
  owner="$(sed -n 's/^owner=//p' "$META" | tail -n1)"; mode="$(sed -n 's/^mode=//p' "$META" | tail -n1)"
  [[ "$owner" =~ ^[0-9]+:[0-9]+$ && "$mode" =~ ^[0-7]{3,4}$ ]] || fail "$META does not hold an owner and a mode"
  no_links "$MP"
  [[ -d "$MP" ]] || fail "$MP does not exist"
  no_container_uses "$MP"
  only_here "$IMG" "$MP"

  RELEASING=1
  if [[ -n "$(loop_of "$MP" "$IMG")" ]]; then
    WAS_MOUNTED=1
    if [[ -f "$UNIT_DIR/$UNIT" ]]; then systemctl stop "$UNIT" || fail "cannot stop $UNIT (in use?)"; fi
    [[ -z "$(loop_of "$MP" "$IMG")" ]] || umount "$MP" || fail "cannot unmount $MP (in use?)"
  fi
  detached "$IMG" || fail "$IMG is still attached to a loop device after the unmount"
  TMP_MNT="$(mktemp -d "$DISKS/$SLUG/.release.XXXXXX")" || { TMP_MNT=""; fail "cannot create a temporary mount point"; }
  mount -o loop,nodev,nosuid,ro "$IMG" "$TMP_MNT" || fail "cannot mount $IMG"

  pin_dir "$MP"
  NEW_ID="$(stat -c '%d:%i' .)"
  [[ -z "$(find . -mindepth 1 -maxdepth 1 -print -quit)" ]] || fail "$MP is not empty under the mount point: nothing was copied back"
  chattr -i . || fail "cannot clear the immutable flag of $MP"
  CLEARED=1
  # One cp for every entry, so hard links between them stay hard links.
  local e srcs=()
  shopt -s dotglob nullglob
  for e in "$TMP_MNT"/*; do [[ "$e" == "$TMP_MNT/lost+found" ]] || srcs+=("$e"); done
  shopt -u dotglob nullglob
  if (( ${#srcs[@]} )); then cp -a -- "${srcs[@]}" . || fail "copy back from $IMG failed (is the filesystem of $DATA_DIR full?)"; fi
  local c1 c2 b1 b2
  c1="$(file_count "$TMP_MNT")"; c2="$(file_count "$MP")"
  b1="$(file_bytes "$TMP_MNT")"; b2="$(file_bytes "$MP")"
  [[ "$c1" == "$c2" && "$b1" == "$b2" ]] || fail "copy check failed: $c1 entries / $b1 bytes in the image, $c2 / $b2 in $MP"
  chown "$owner" . && chmod "$mode" . || fail "cannot restore the owner and mode of $MP"
  cd /
  umount "$TMP_MNT" || fail "cannot unmount the temporary mount point"
  rmdir "$TMP_MNT"; TMP_MNT=""

  # The data is back in shared/ and checked: from here a failure keeps it.
  RELEASING=0
  drop_unit "$UNIT"
  rm -f -- "$IMG" "$META" || fail "the data is back in $MP and its unit is gone, but $IMG or $META could not be deleted: delete them by hand"
  rm -f -- "$DISKS/$SLUG/.$ENV.lock"
  rmdir "$DISKS/$SLUG" 2>/dev/null
  status_json
}

do_drop_old_copy() {
  local removed=() d out=""
  disks_dir "$SLUG"
  lock_env "$SLUG" 9
  [[ -d "$ENV_DIR" ]] || { printf '{"removed":[]}\n'; return 0; }
  pin_dir "$ENV_DIR"
  for d in shared.pre-disk-*; do
    [[ "$d" =~ ^shared\.pre-disk-[0-9]{8}T[0-9]{6}$ && -d "$d" && ! -L "$d" ]] || continue
    rm -rf --one-file-system -- "./$d" || fail "cannot delete $ENV_DIR/$d"
    removed+=("\"$ENV_DIR/$d\"")
  done
  cd /
  (( ${#removed[@]} )) && out="$(IFS=,; echo "${removed[*]}")"
  printf '{"removed":[%s]}\n' "$out"
}

case "$cmd" in
  status) no_links "$MP"; status_json ;;
  convert) do_convert ;;
  grow) do_grow ;;
  mount) do_mount ;;
  umount) do_umount ;;
  rename) do_rename ;;
  release) do_release ;;
  drop-old-copy) do_drop_old_copy ;;
esac
