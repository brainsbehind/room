#!/bin/bash
# The stages of the room's build (ops/room, step 5 «Запечатана кімната»), inside the builder root that build.sh made
# from the snapshot; never on a host. build.sh binds the checkout at /src (read only), the output at /out, a work
# folder at /work (kept between builds: the stub, the kernel and the downloads are made once per pin).
#
#   inside.sh <prod|debug> [<root made before>]
set -Eeuo pipefail
trap 'echo "inside.sh: failed at line $LINENO: $BASH_COMMAND"' ERR
# (every file this makes has the same modes whoever builds: the image's bytes, its verity root and PCR 4 depend on them,
# and a stricter umask would leave /opt/node closed to the user `bb` the launcher hands over to. GitHub review of #843)
umask 022
. /src/ops/room/pins.env
export SOURCE_DATE_EPOCH LC_ALL=C.UTF-8 TZ=UTC DEBIAN_FRONTEND=noninteractive
VARIANT=$1; ROOTFS_IN=${2:-}
SRC=/src; ROOM=/src/ops/room; W=/work; OUT=/out
SDE=$SOURCE_DATE_EPOCH
say() { echo "inside.sh: $*"; }
aptq() { apt-get -o Acquire::Check-Valid-Until=false -qq "$@"; }
log() { local f=$1; shift; "$@" > "$f" 2>&1 || { echo "inside.sh: failed: $* (the last lines of $f:)"; tail -25 "$f"; exit 1; }; }
same_times() { find "$1" -xdev -print0 | xargs -0r touch -h -d "@$SDE"; }

# ── the stub: Ubuntu's systemd source at SYSTEMD_SRC with our patch ───────────────────────────────────────
stub() {
  local d=$W/stub key
  key="$SYSTEMD_SRC $(sha256sum "$ROOM/stub/bbroom-stub.patch" | cut -c1-16)"
  if [ -f "$d/linuxx64.efi.stub" ] && [ "$(cat "$d/.key" 2> /dev/null || true)" = "$key" ]; then return; fi
  say "the stub: systemd $SYSTEMD_SRC with stub/bbroom-stub.patch"
  rm -rf "$d"; mkdir -p "$d"; cd "$d"
  log apt.log aptq update
  log source.log aptq source --only-source "systemd=$SYSTEMD_SRC"
  local s; s=$(find . -maxdepth 1 -type d -name 'systemd-*' | head -1)
  log deps.log aptq build-dep -y "$s"
  (cd "$s" && patch -p1 --quiet < "$ROOM/stub/bbroom-stub.patch")
  (cd "$s" && log ../meson.log meson setup build -Dmode=release -Dbootloader=enabled && log ../ninja.log ninja -C build src/boot/efi/linuxx64.efi.stub)
  cp "$s/build/src/boot/efi/linuxx64.efi.stub" "$d/linuxx64.efi.stub"
  echo "$key" > "$d/.key"
}

# ── the kernel: .linux out of Canonical's UKI, and the three modules /init loads ──────────────────────────
kernel() {
  local d=$W/kernel
  if [ -f "$d/vmlinuz" ] && [ -f "$d/overlay.ko" ] && [ "$(cat "$d/.key" 2> /dev/null || true)" = "$KERNEL" ]; then return; fi
  say "the kernel $KERNEL"
  rm -rf "$d"; mkdir -p "$d"; cd "$d"
  log apt.log aptq update
  log download.log aptq download "linux-image-$KERNEL" "linux-modules-$KERNEL"
  dpkg-deb -x "linux-image-${KERNEL}_"*.deb img
  dpkg-deb -x "linux-modules-${KERNEL}_"*.deb mods
  python3 -I "$ROOM/pcr4.py" --section .linux "img/usr/lib/linux/efi/kernel.efi-$KERNEL" vmlinuz
  local m f dep
  for m in dm-bufio dm-verity overlay; do
    f=$(find "mods/lib/modules/$KERNEL" -name "$m.ko.zst")
    [ -n "$f" ] || { echo "inside.sh: no $m in the modules of $KERNEL"; exit 1; }
    zstd -qdc "$f" > "$m.ko"
    for dep in $(modinfo -F depends "$m.ko" | tr , ' '); do
      case " dm-bufio dm-verity overlay " in *" $dep "*) ;; *) echo "inside.sh: $m needs $dep, which the initrd does not have"; exit 1 ;; esac
    done
  done
  echo "$KERNEL" > .key
}

# what the room needs after /init has shut the door on modules: built into the kernel, not modules (every build)
kernel_config() {
  local cfg m
  cfg=$(find "$W/kernel" -path "*/boot/config-$KERNEL" 2> /dev/null | head -1 || true)
  [ -n "$cfg" ] || { echo "inside.sh: no config-$KERNEL in the kernel's packages"; exit 1; }
  for m in SQUASHFS SQUASHFS_ZSTD EXT4_FS EFIVAR_FS TMPFS HYPERV HYPERV_STORAGE HYPERV_NET TCG_TPM TCG_CRB BLK_DEV_DM \
           SECURITY_LOCKDOWN_LSM MODULE_SIG; do
    grep -qx "CONFIG_$m=y" "$cfg" || { echo "inside.sh: $KERNEL does not have $m built in (the room loads no module but its three)"; exit 1; }
  done
}

# ── the room's root ───────────────────────────────────────────────────────────────────────────────────
enable() { mkdir -p "$1/etc/systemd/system/$3.wants"; ln -sf "$2" "$1/etc/systemd/system/$3.wants/$(basename "$2")"; }
rootfs() {
  local R=$W/rootfs-$VARIANT
  say "the root ($VARIANT) from the snapshot $SNAPSHOT"
  rm -rf "$R"
  grep '^deb ' /etc/apt/sources.list > "$W/image-sources.list"
  log "$W/rootfs-$VARIANT.log" mmdebstrap --variant=essential \
    --aptopt='Acquire::Check-Valid-Until "false"' --aptopt='APT::Install-Recommends "false"' \
    --dpkgopt='path-exclude=/usr/share/doc/*' --dpkgopt='path-include=/usr/share/doc/*/copyright' \
    --dpkgopt='path-exclude=/usr/share/man/*' --dpkgopt='path-exclude=/usr/share/info/*' \
    --dpkgopt='path-exclude=/usr/share/locale/*' --dpkgopt='path-exclude=/usr/share/lintian/*' \
    --include="$(grep -v '^#' "$ROOM/packages.txt" | xargs | tr ' ' ,)" \
    "$SUITE" "$R" "$W/image-sources.list"
  # our files (rootfs/, and rootfs-debug/ for the debug variant), root's, never writable by others: 0755 and 0644 (0755
  # for what git keeps executable), whatever modes the checkout has; a folder the root has already (/, /etc, /usr) keeps
  # the modes the packages gave it
  tar -C "$ROOM/rootfs" --owner=0 --group=0 --mode='u=rwX,go=rX' -cf - . | tar -C "$R" --no-overwrite-dir -xf -
  if [ "$VARIANT" = debug ]; then tar -C "$ROOM/rootfs-debug" --owner=0 --group=0 --mode='u=rwX,go=rX' -cf - . | tar -C "$R" --no-overwrite-dir -xf -; fi
  python3 -I -c 'import json,sys; c=json.load(open(sys.argv[1])); c["variant"]=sys.argv[2]; json.dump(c, sys.stdout, indent=1, sort_keys=True); print()' \
    "$W/config.json" "$VARIANT" > "$R/usr/lib/bbroom/room.json"
  # Node, checked against its pinned SHA-256
  local nt=$W/node-v$NODE_VERSION-linux-x64.tar.xz
  [ -f "$nt" ] || curl -fsS -o "$nt" "https://nodejs.org/dist/v$NODE_VERSION/node-v$NODE_VERSION-linux-x64.tar.xz"
  echo "$NODE_SHA256  $nt" | sha256sum -c --quiet
  rm -rf "$W/nodex"; mkdir -p "$W/nodex" "$R/opt/node/bin"; tar -xJf "$nt" -C "$W/nodex"
  install -m 0755 "$W/nodex/node-v$NODE_VERSION-linux-x64/bin/node" "$R/opt/node/bin/node"
  install -m 0644 "$W/nodex/node-v$NODE_VERSION-linux-x64/LICENSE" "$R/opt/node/LICENSE"
  # Microsoft's attestation client at its pinned commit: its src/ and external/ only
  if [ ! -d "$W/cvm-attestation/.git" ]; then git clone -q --no-checkout "$CVM_ATTEST_REPO" "$W/cvm-attestation"; fi
  git -C "$W/cvm-attestation" checkout -q --force "$CVM_ATTEST_COMMIT"
  [ "$(git -C "$W/cvm-attestation" rev-parse HEAD)" = "$CVM_ATTEST_COMMIT" ] || { echo "inside.sh: the attestation client is not at its commit"; exit 1; }
  mkdir -p "$R/usr/lib/bbroom/cvm-attestation"
  cp -r "$W/cvm-attestation/cvm-attestation/src" "$W/cvm-attestation/cvm-attestation/external" "$R/usr/lib/bbroom/cvm-attestation/"
  # (its clone is kept in the work folder between builds, made under whatever umask the first build had)
  chmod -R u=rwX,go=rX "$R/usr/lib/bbroom/cvm-attestation"
  install -m 0644 "$W/cvm-attestation/LICENSE" "$R/usr/lib/bbroom/cvm-attestation/LICENSE"
  # the product's data keys, and the first program the launcher hands the key to
  install -D -m 0644 "$SRC/lib/datakeys.js" "$R/usr/lib/bbroom/app/lib/datakeys.js"
  install -D -m 0644 "$ROOM/check/room-open.js" "$R/usr/lib/bbroom/check/room-open.js"
  # the runner and the supervisor that runs the product's releases (runner/; room.json «next» names serve.js when the
  # room runs the product), and what they trust when the config names it (config «trust»: a file of ops/room made by
  # release.js trust, the release key's public half and the log's): in the root, so the image's PCR 4 names them
  install -D -m 0644 "$ROOM/runner/runner.js" "$R/usr/lib/bbroom/runner/runner.js"
  install -D -m 0644 "$ROOM/runner/serve.js" "$R/usr/lib/bbroom/runner/serve.js"
  local trust
  trust=$(python3 -I -c 'import json,sys; t=json.load(open(sys.argv[1])).get("trust") or ""; print(t if isinstance(t, str) else "!")' "$W/config.json")
  case "$trust" in
    '') ;;
    /*|*..*|'!') echo "inside.sh: the config's trust is a file of ops/room (config/<name>.json), not $trust"; exit 1 ;;
    *) install -m 0644 "$ROOM/$trust" "$R/usr/lib/bbroom/trust.json" ;;
  esac
  chroot "$R" useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin bb
  mkdir -p "$R/srv/bb/state"
  # no login, no shell, no rescue, no first-boot questions; and no generator: they read options from the cmdline and,
  # with Secure Boot off, from an EFI variable, and gpt-auto would mount partitions the host could add to the disk
  local u g
  for u in getty@.service serial-getty@.service console-getty.service container-getty@.service autovt@.service \
           debug-shell.service emergency.service rescue.service systemd-firstboot.service; do
    ln -sf /dev/null "$R/etc/systemd/system/$u"
  done
  # and nothing it does not need: the vTPM is the launcher's alone (systemd's SRK setup would make a key in it), no
  # timer that fetches (motd-news) or writes, no logind (nobody logs in; the debug variant keeps it for its console)
  for u in systemd-tpm2-setup-early.service systemd-tpm2-setup.service motd-news.service motd-news.timer \
           dpkg-db-backup.service dpkg-db-backup.timer fstrim.service fstrim.timer systemd-logind.service; do
    ln -sf /dev/null "$R/etc/systemd/system/$u"
  done
  mkdir -p "$R/etc/systemd/system-generators"
  for g in "$R"/usr/lib/systemd/system-generators/*; do ln -sf /dev/null "$R/etc/systemd/system-generators/$(basename "$g")"; done
  ln -sf /usr/lib/systemd/system/multi-user.target "$R/etc/systemd/system/default.target"
  enable "$R" /etc/systemd/system/bbroom-launch.service multi-user.target
  enable "$R" /usr/lib/systemd/system/systemd-networkd.service multi-user.target
  enable "$R" /usr/lib/systemd/system/systemd-networkd.socket sockets.target
  enable "$R" /usr/lib/systemd/system/systemd-networkd-wait-online.service network-online.target
  enable "$R" /usr/lib/systemd/system/systemd-resolved.service multi-user.target
  if [ "$VARIANT" = debug ]; then
    rm -f "$R/etc/systemd/system/serial-getty@.service" "$R/etc/systemd/system/systemd-logind.service"
    mkdir -p "$R/etc/systemd/system/getty.target.wants"
    ln -sf /usr/lib/systemd/system/serial-getty@.service "$R/etc/systemd/system/getty.target.wants/serial-getty@ttyS0.service"
  fi
  # no set-user-ID program anywhere
  find "$R" -xdev -type f -perm /6000 -exec chmod ug-s {} +
  # what each boot makes for itself (the machine id: in memory), and what an install leaves behind. Nothing of the
  # machine that builds stays: mmdebstrap copies its resolv.conf and hostname in, and systemd-resolved's postinst keeps
  # that resolv.conf as a backup, its search domain the build machine's own (15.12.2026: the one byte that made two
  # machines build the same tree into two roots, and so two PCR 4)
  : > "$R/etc/machine-id"
  echo bbroom > "$R/etc/hostname"
  ln -sfn ../run/systemd/resolve/stub-resolv.conf "$R/etc/resolv.conf"
  rm -rf "$R"/var/lib/apt/lists/* "$R"/var/cache/apt/* "$R"/var/cache/debconf/*-old "$R"/var/lib/dpkg/*-old \
         "$R/var/cache/ldconfig/aux-cache" "$R/var/lib/systemd/catalog/database" "$R"/etc/*- "$R/etc/.pwd.lock" \
         "$R/etc/.resolv.conf.systemd-resolved.bak"
  find "$R/var/log" -type f -delete
  find "$R" -xdev -name __pycache__ -type d -prune -exec rm -rf {} +
  # the day of the last password change: SOURCE_DATE_EPOCH's, not the build's (nobody has a password here)
  python3 -I -c 'import sys; p=sys.argv[1]+"/etc/shadow"; d=str(int(sys.argv[2])//86400); L=[l.split(":") for l in open(p).read().splitlines()]; open(p,"w").write("".join(":".join(x[:2]+[d if x[2] else ""]+x[3:])+"\n" for x in L))' "$R" "$SDE"
  same_times "$R"
  dpkg-query --admindir="$R/var/lib/dpkg" -W -f '${Package} ${Version}\n' | LC_ALL=C sort > "$OUT/packages-$VARIANT.txt"
  ROOTFS=$R
}

# ── the image: squashfs, dm-verity, initrd, UKI, PCR 4, the disk ──────────────────────────────────────
image() {
  local R=$1 V=$VARIANT
  say "the image ($V)"
  # the root as what it was made as (a root made before, --rootfs, too): this variant, this config, and in prod none of
  # the debug variant's files; the manifest's variant and config, which policy.py goes by, are then the root's own
  python3 -I "$ROOM/image.py" root-check --root "$R" --config "$W/config.json" --variant "$V" --debug-files "$ROOM/rootfs-debug"
  rm -f "$W/root.sqfs" "$W/root.verity" "$W/roothash"
  # (the times from the options alone: mksquashfs refuses SOURCE_DATE_EPOCH beside them)
  log "$W/mksquashfs.log" env -u SOURCE_DATE_EPOCH mksquashfs "$R" "$W/root.sqfs" -noappend -comp zstd -Xcompression-level 19 -b 131072 \
    -no-progress -mkfs-time "$SDE" -all-time "$SDE"
  local size blocks salt rh cmdline
  size=$(stat -c %s "$W/root.sqfs")
  truncate -s $(( (size + 4095) / 4096 * 4096 )) "$W/root.sqfs"
  blocks=$(( $(stat -c %s "$W/root.sqfs") / 4096 ))
  # (the salt: the squashfs's own SHA-256, so each image has its own and none is random)
  salt=$(sha256sum "$W/root.sqfs" | cut -c1-64)
  log "$W/verity.log" veritysetup format --no-superblock --hash=sha256 --data-block-size=4096 --hash-block-size=4096 \
    --salt="$salt" --root-hash-file="$W/roothash" "$W/root.sqfs" "$W/root.verity"
  rh=$(tr -dc '0-9a-f' < "$W/roothash")
  cmdline=$(python3 -I "$ROOM/image.py" cmdline --variant "$V" --roothash "$rh" --salt "$salt" --blocks "$blocks")
  # the initrd: /init and three modules, nothing else
  rm -rf "$W/initrd"; mkdir -p "$W/initrd/lib/modules" "$W/initrd/dev" "$W/initrd/proc" "$W/initrd/sys" "$W/initrd/newroot"
  gcc -static -Os -s -Wall -Wextra -Werror -ffile-prefix-map="$ROOM"=. -o "$W/initrd/init" "$ROOM/init/init.c"
  cp "$W/kernel/dm-bufio.ko" "$W/kernel/dm-verity.ko" "$W/kernel/overlay.ko" "$W/initrd/lib/modules/"
  # (the modules are kept in the work folder between builds too: cpio records modes, and the initrd is in PCR 4)
  chmod -R u=rwX,go=rX "$W/initrd"
  same_times "$W/initrd"
  (cd "$W/initrd" && find . -mindepth 1 | LC_ALL=C sort | cpio --quiet --reproducible -o -H newc -R 0:0) | gzip -n -9 > "$W/initrd.cpio.gz"
  { grep -v '^VARIANT' "$R/usr/lib/os-release"; echo "VARIANT_ID=bbroom-$V"; } > "$W/os-release"
  log "$W/ukify.log" ukify build --linux="$W/kernel/vmlinuz" --initrd="$W/initrd.cpio.gz" --cmdline="$cmdline" \
    --os-release="@$W/os-release" --uname="$KERNEL" --stub="$W/stub/linuxx64.efi.stub" --output="$OUT/bbroom-$V.efi"
  python3 -I "$ROOM/pcr4.py" --json --uki "$OUT/bbroom-$V.efi" > "$W/pcr4.json"
  # the ESP: \EFI\BOOT\BOOTX64.EFI, the path the firmware boots when no entry names another
  rm -f "$W/esp.img" "$W/BOOTX64.EFI"; truncate -s 64M "$W/esp.img"
  log "$W/mkfs.log" mkfs.vfat -F 32 -n BBROOM --invariant "$W/esp.img"
  cp "$OUT/bbroom-$V.efi" "$W/BOOTX64.EFI"; touch -d "@$SDE" "$W/BOOTX64.EFI"
  mmd -i "$W/esp.img" ::/EFI ::/EFI/BOOT
  mcopy -i "$W/esp.img" -m "$W/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
  python3 -I "$ROOM/image.py" disk --esp "$W/esp.img" --root "$W/root.sqfs" --hash "$W/root.verity" \
    --out "$OUT/bbroom-$V.vhd" --seed "$rh" > "$W/disk.json"
  local sums; sums=$(cd "$OUT" && sha256sum "bbroom-$V.efi" "bbroom-$V.vhd")
  echo "$sums" > "$OUT/SHA256SUMS-$V"
  python3 -I "$ROOM/image.py" manifest image="bbroom-$V" variant="$V" kernel="$KERNEL" snapshot="$SNAPSHOT" \
    systemd_src="$SYSTEMD_SRC" node="$NODE_VERSION" cvm_attest_commit="$CVM_ATTEST_COMMIT" source_date_epoch="$SDE" \
    roothash="$rh" salt="$salt" data_blocks="$blocks" cmdline="$cmdline" source_commit="${BBROOM_COMMIT:-}" \
    initrd_sha256="$(sha256sum "$W/initrd.cpio.gz" | cut -c1-64)" stub_sha256="$(sha256sum "$W/stub/linuxx64.efi.stub" | cut -c1-64)" \
    kernel_sha256="$(sha256sum "$W/kernel/vmlinuz" | cut -c1-64)" sqfs_sha256="$salt" \
    uki_sha256="$(sha256sum "$OUT/bbroom-$V.efi" | cut -c1-64)" vhd_sha256="$(sha256sum "$OUT/bbroom-$V.vhd" | cut -c1-64)" \
    "@$W/pcr4.json" disk="@$W/disk.json" config="@$W/config.json" > "$OUT/manifest-$V.json"
  say "PCR 4 of bbroom-$V: $(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["pcr4_b64"])' "$W/pcr4.json")"
}

stub
kernel
kernel_config
if [ -n "$ROOTFS_IN" ]; then ROOTFS=$ROOTFS_IN; else rootfs; fi
image "$ROOTFS"
