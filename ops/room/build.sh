#!/bin/bash
# The room's image, built reproducibly (ops/room, step 5 «Запечатана кімната»). As root, on an Ubuntu 24.04 machine
# that builds (a build machine; never the room, never production), from a checkout of the repository:
#
#   sudo ops/room/build.sh --config ops/room/config/<name>.json [--variant prod|debug] [--work <dir>] <out-dir>
#   sudo ops/room/build.sh --config … [--variant …] --rootfs <dir> <out-dir>     (the image of a root made before)
#
# 1. A builder root: mmdebstrap of the snapshot named in pins.env with builder-packages.txt. Everything after runs
#    inside it (chroot), so the host's own tools and versions never reach the image.
# 2. Inside (inside.sh): the systemd stub with stub/bbroom-stub.patch; the kernel out of Canonical's azure-fde UKI and
#    its three modules; the room's root (packages.txt, rootfs/, Node, Microsoft's attestation client, lib/datakeys.js,
#    the config); its squashfs, dm-verity tree, initrd (one static /init), UKI; PCR 4; a fixed VHD with the UKI at
#    \EFI\BOOT\BOOTX64.EFI; manifest.json and SHA256SUMS.
#
# Every time is SOURCE_DATE_EPOCH of pins.env and every list is sorted: two builds of the same tree and pins give the
# same bytes (check: build twice, compare SHA256SUMS). The debug variant (a root shell on the serial console) has its
# own PCR 4 and never goes into a release policy (policy.py refuses it).
set -Eeuo pipefail
trap 'echo "build.sh: failed at line $LINENO: $BASH_COMMAND"' ERR
# (the builder root and everything inside.sh makes, whoever builds: `sudo` and `env -i` keep a caller's stricter umask)
umask 022
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
# shellcheck source=pins.env
. "$HERE/pins.env"

usage() { echo "usage: $0 --config <file> [--variant prod|debug] [--work <dir>] [--rootfs <dir>] <out-dir>" >&2; exit 2; }
CONFIG=''; VARIANT=prod; WORK=/var/tmp/bbroom-build; ROOTFS=''; OUT=''
while [ $# -gt 0 ]; do
  case "$1" in
    --config) CONFIG=$2; shift 2 ;;
    --variant) VARIANT=$2; shift 2 ;;
    --work) WORK=$2; shift 2 ;;
    --rootfs) ROOTFS=$2; shift 2 ;;
    -*) usage ;;
    *) [ -z "$OUT" ] || usage; OUT=$1; shift ;;
  esac
done
[ -n "$CONFIG" ] && [ -n "$OUT" ] || usage
case "$VARIANT" in prod|debug) ;; *) usage ;; esac
[ "$(id -u)" = 0 ] || { echo "build.sh: as root (it makes a chroot)" >&2; exit 2; }
grep -q '^VERSION_ID="24.04"' /etc/os-release || { echo "build.sh: on Ubuntu 24.04" >&2; exit 2; }
CONFIG=$(realpath -e "$CONFIG"); mkdir -p "$OUT" "$WORK"; OUT=$(realpath "$OUT"); WORK=$(realpath "$WORK")
[ -z "$ROOTFS" ] || ROOTFS=$(realpath -e "$ROOTFS")

B=$WORK/builder
# what a build stopped by force (SIGKILL: no EXIT trap) left mounted in the builder root, before anything there is
# removed: /dev, the output and the work folder must never be deleted through it
for m in rootfs-in dev/pts dev sys proc work out src; do if mountpoint -q "$B/$m"; then umount -l "$B/$m"; fi; done
SOURCES="deb [check-valid-until=no] $MIRROR/$SNAPSHOT $SUITE main universe
deb [check-valid-until=no] $MIRROR/$SNAPSHOT $SUITE-updates main universe
deb [check-valid-until=no] $MIRROR/$SNAPSHOT $SUITE-security main universe
deb-src [check-valid-until=no] $MIRROR/$SNAPSHOT $SUITE main universe
deb-src [check-valid-until=no] $MIRROR/$SNAPSHOT $SUITE-updates main universe
deb-src [check-valid-until=no] $MIRROR/$SNAPSHOT $SUITE-security main universe"

# 1. the builder root (made once per pins: its stamp names them)
STAMP="$SNAPSHOT $(sha256sum "$HERE/builder-packages.txt" | cut -c1-16)"
if [ "$(cat "$B/.bbroom-builder" 2> /dev/null || true)" != "$STAMP" ]; then
  # (the host's mmdebstrap only makes the builder root; the image's root is made by the builder's own, pinned one)
  command -v mmdebstrap > /dev/null || { apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq mmdebstrap > /dev/null; }
  rm -rf --one-file-system "$B"
  echo "build.sh: the builder root from the snapshot $SNAPSHOT"
  echo "$SOURCES" | mmdebstrap --variant=apt --aptopt='Acquire::Check-Valid-Until "false"' --aptopt='APT::Install-Recommends "false"' \
    --include="$(grep -v '^#' "$HERE/builder-packages.txt" | xargs | tr ' ' ,)" \
    "$SUITE" "$B" - > "$WORK/builder.log" 2>&1 || { tail -20 "$WORK/builder.log"; exit 1; }
  echo "$STAMP" > "$B/.bbroom-builder"
fi

# 2. inside it
mkdir -p "$B/src" "$B/out" "$B/work" "$B/rootfs-in" "$WORK/w"
cp -L /etc/resolv.conf "$B/etc/resolv.conf"
MOUNTS=()
# (each made private: what is mounted under one, as the builder's own devpts on dev/pts, never shows on the host's side)
bind() { mount --bind "$1" "$2"; MOUNTS=("$2" "${MOUNTS[@]}"); mount --make-private "$2"; [ "${3:-}" != ro ] || mount -o remount,bind,ro "$2"; }
cleanup() { for m in "${MOUNTS[@]}"; do umount -l "$m" 2> /dev/null || true; done; }
trap cleanup EXIT
trap 'exit 143' TERM; trap 'exit 130' INT
bind "$REPO" "$B/src" ro
bind "$OUT" "$B/out"
bind "$WORK/w" "$B/work"
mount -t proc proc "$B/proc"; MOUNTS=("$B/proc" "${MOUNTS[@]}")
bind /dev "$B/dev"
bind /sys "$B/sys" ro
mount -t devpts devpts "$B/dev/pts" -o newinstance 2> /dev/null && MOUNTS=("$B/dev/pts" "${MOUNTS[@]}") || true
install -m 0644 "$CONFIG" "$B/work/config.json"
if [ -n "$ROOTFS" ]; then bind "$ROOTFS" "$B/rootfs-in" ro; fi
# (the commit, for the manifest only: the image's bytes depend on the tree, never on this)
COMMIT=${BBROOM_COMMIT:-$(git -C "$REPO" rev-parse HEAD 2> /dev/null || echo unknown)}
[ -n "${BBROOM_COMMIT:-}" ] || git -C "$REPO" diff --quiet HEAD -- 2> /dev/null || COMMIT="$COMMIT+changes"
chroot "$B" /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LC_ALL=C.UTF-8 TZ=UTC BBROOM_COMMIT="$COMMIT" \
  /bin/bash /src/ops/room/inside.sh "$VARIANT" "$([ -n "$ROOTFS" ] && echo /rootfs-in || echo '')"
echo "build.sh: done: $OUT"
