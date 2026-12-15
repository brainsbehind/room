#!/usr/bin/env python3
"""The parts of the room's image that are computed, not built (ops/room, step 5 «Запечатана кімната»): its kernel
cmdline, its disk (GPT, then a fixed VHD as Azure takes it), and its manifest. Nothing here reads the clock or makes a
random number: the same parts give the same bytes. inside.sh calls it; test/room-image.test.js checks it.

usage: image.py cmdline --variant prod|debug --roothash <hex> --salt <hex> --blocks <n>
       image.py disk --esp <img> --root <sqfs> --hash <verity> --out <vhd> --seed <hex> [--size-mib <n>]
       image.py data-disk <name>=<file> ... --out <vhd> --seed <hex>     (a data disk: GPT partitions so named)
       image.py manifest <key=value | key=@file.json | @file.json> ...   (a JSON object; @file.json alone is merged)
       image.py root-check --root <dir> --config <json> --variant prod|debug --debug-files <dir>
"""
import hashlib
import json
import os
import re
import struct
import sys
import uuid
import zlib

SECTOR = 512
MIB = 1024 * 1024
ESP_TYPE = 'C12A7328-F81F-11D2-BA4B-00A0C93EC93B'
# (generic Linux data: nothing on the host side mounts these by their type; the room's /init finds them by name)
LINUX_DATA = '0FC63DAF-8483-4772-8E79-3D69D8477DE4'
VHD_EPOCH = 946684800  # 2000-01-01T00:00:00Z, the VHD format's epoch

# What every room boots with, the debug variant too. The cmdline is the UKI's .cmdline, measured with it into PCR 4,
# and the patched stub never takes another one:
#   console=ttyS0          the kernel's and the launcher's lines go to the serial log (boot diagnostics); output
#                          only: no getty listens on it (in the debug variant one does)
#   panic=30               a panic reboots
#   lockdown=integrity     what Secure Boot's lockdown would give: no unsigned kexec, no /dev/mem, no raw MSR
#   module.sig_enforce=1   signed modules only (and /init allows none at all after its three)
#   systemd.import_credentials=no   no credentials from SMBIOS, fw_cfg or the cmdline: the host writes SMBIOS
#   systemd.firstboot=no   no questions on the console at the first boot
BASE = ['console=ttyS0,115200n8', 'earlyprintk=ttyS0', 'panic=30', 'lockdown=integrity', 'module.sig_enforce=1',
        'systemd.import_credentials=no', 'systemd.firstboot=no']
VARIANTS = ('prod', 'debug')
HEX64 = re.compile(r'^[0-9a-f]{64}$')


def cmdline(variant, roothash, salt, blocks):
    if variant not in VARIANTS:
        raise ValueError('variant: prod or debug')
    if not HEX64.match(roothash) or not HEX64.match(salt):
        raise ValueError('root hash and salt: 64 small hex each')
    if not isinstance(blocks, int) or blocks < 1 or blocks > 1 << 32:
        raise ValueError('blocks: a whole number of 4096-byte blocks')
    return ' '.join(BASE + ['bbroom.variant=' + variant, 'bbroom.verity=%s,%s,%d' % (roothash, salt, blocks)])


def guid(seed, name):
    """A partition's (or the disk's) GUID, from the image's seed and its name: the same image, the same GUIDs."""
    return uuid.UUID(bytes=hashlib.sha256(bytes.fromhex(seed) + name.encode()).digest()[:16], version=4)


def mib_up(n):
    return (n + MIB - 1) // MIB * MIB


def gpt(total_sectors, parts, seed):
    """A GPT for a disk of `total_sectors`: (protective MBR + primary header + entries, backup entries + header).
    parts: [(name, type, first_lba, sectors)]."""
    entries = bytearray(128 * 128)
    for i, (name, ptype, first, count) in enumerate(parts):
        e = (uuid.UUID(ptype).bytes_le + guid(seed, 'part:' + name).bytes_le +
             struct.pack('<QQQ', first, first + count - 1, 0) + name.encode('utf-16-le').ljust(72, b'\0'))
        entries[i * 128:(i + 1) * 128] = e
    entries = bytes(entries)
    ecrc = zlib.crc32(entries) & 0xffffffff
    last = total_sectors - 1
    first_usable = 2 + 32
    last_usable = last - 1 - 32

    def header(current, backup, entries_lba):
        h = struct.pack('<8sIIIIQQQQ16sQIII', b'EFI PART', 0x00010000, 92, 0, 0, current, backup, first_usable,
                        last_usable, guid(seed, 'disk').bytes_le, entries_lba, 128, 128, ecrc)
        h = h[:16] + struct.pack('<I', zlib.crc32(h) & 0xffffffff) + h[20:]
        return h.ljust(SECTOR, b'\0')

    mbr = bytearray(SECTOR)
    mbr[446:462] = struct.pack('<BBBBBBBBII', 0, 0, 2, 0, 0xEE, 0xFF, 0xFF, 0xFF, 1, min(last, 0xFFFFFFFF))
    mbr[510:512] = b'\x55\xaa'
    head = bytes(mbr) + header(1, last, 2) + entries
    tail = entries + header(last, 1, last - 32)
    return head, tail


def vhd_footer(size, seed, epoch):
    """The 512-byte footer of a fixed VHD of `size` bytes (Microsoft's VHD specification, «Hard Disk Footer Format»)."""
    if size % MIB:
        raise ValueError('a VHD for Azure is a whole number of MiB')
    sectors = min(size // SECTOR, 65535 * 16 * 255)
    if sectors >= 65535 * 16 * 63:
        spt, heads = 255, 16
        cth = sectors // spt
    else:
        spt = 17
        cth = sectors // spt
        heads = max(4, (cth + 1023) // 1024)
        if cth >= heads * 1024 or heads > 16:
            spt, heads, cth = 31, 16, sectors // 31
        if cth >= heads * 1024:
            spt, heads, cth = 63, 16, sectors // 63
    cyl = cth // heads
    f = struct.pack('>8sIIQI4sI4sQQHBBII16sB', b'conectix', 2, 0x00010000, 0xFFFFFFFFFFFFFFFF, max(0, epoch - VHD_EPOCH),
                    b'bbrm', 0x00010000, b'Wi2k', size, size, cyl, heads, spt, 2, 0,
                    guid(seed, 'vhd').bytes, 0)
    f = f.ljust(SECTOR, b'\0')
    ck = (~sum(f)) & 0xFFFFFFFF
    return f[:64] + struct.pack('>I', ck) + f[68:]


def copy_into(out, at, path):
    with open(path, 'rb') as src:
        out.seek(at)
        while True:
            b = src.read(4 * MIB)
            if not b:
                break
            out.write(b)


def write_disk(parts, out, seed, size_mib=None):
    """parts [(name, type GUID, file)] one after the other from 1 MiB, each on whole MiB, in a GPT disk written as a
    fixed VHD (the footer's time: SOURCE_DATE_EPOCH). -> its layout."""
    lba = MIB // SECTOR
    layout = []
    for name, ptype, path in parts:
        n = max(MIB, mib_up(os.path.getsize(path))) // SECTOR
        layout.append((name, ptype, lba, n, path))
        lba += n
    need = lba * SECTOR + MIB  # the backup GPT, and a MiB to spare
    size = mib_up(need) if size_mib is None else size_mib * MIB
    if size < need:
        raise ValueError('the disk is too small for its parts')
    head, tail = gpt(size // SECTOR, [x[:4] for x in layout], seed)
    epoch = int(os.environ.get('SOURCE_DATE_EPOCH', '0'))
    with open(out, 'wb') as f:
        f.truncate(size)
        f.seek(0)
        f.write(head)
        for _, _, first, _, path in layout:
            copy_into(f, first * SECTOR, path)
        f.seek(size - len(tail))
        f.write(tail)
        f.seek(size)
        f.write(vhd_footer(size, seed, epoch))
    return {'size_bytes': size, 'partitions': [{'name': n, 'first_lba': a, 'sectors': c, 'guid': str(guid(seed, 'part:' + n))} for n, _, a, c, _ in layout],
            'disk_guid': str(guid(seed, 'disk'))}


def disk(esp, root, hashf, out, seed, size_mib=None):
    """The room's OS disk: its ESP, its root and the root's hash tree."""
    if os.path.getsize(root) % 4096 or os.path.getsize(hashf) % 4096:
        raise ValueError('the root and its hash tree are whole 4096-byte blocks')
    return write_disk([('bbroom-esp', ESP_TYPE, esp), ('bbroom-root', LINUX_DATA, root), ('bbroom-hash', LINUX_DATA, hashf)], out, seed, size_mib)


def root_check(root, config, variant, debug_dir):
    """A root goes into an image only as what it was made as. Its usr/lib/bbroom/room.json, written when it was made,
    names this variant and holds this config; and a prod root has none of the debug variant's files. (build.sh --rootfs
    takes a root made before, and policy.py goes by the manifest's variant: a debug root, with its root shell on the
    serial console, must never come out labelled prod, nor a root of another config under this one's manifest.)"""
    if variant not in VARIANTS:
        raise ValueError('the variant is one of %s' % ', '.join(VARIANTS))
    try:
        with open(os.path.join(root, 'usr', 'lib', 'bbroom', 'room.json')) as f:
            made = json.load(f)
    except (OSError, ValueError):
        raise ValueError('the root has no readable usr/lib/bbroom/room.json: it was not made by inside.sh')
    if not isinstance(made, dict):
        raise ValueError('the root\'s room.json is not an object')
    was = made.pop('variant', None)
    if was != variant:
        raise ValueError('the root was made as %r, not as %r' % (was, variant))
    with open(config) as f:
        if made != json.load(f):
            raise ValueError('the root was made with another config than this build\'s')
    if variant == 'prod':
        if not os.path.isdir(debug_dir):
            raise ValueError('the debug variant\'s files are not at %s' % debug_dir)
        for top, dirs, files in os.walk(debug_dir):
            for name in sorted(dirs + files):
                rel = os.path.relpath(os.path.join(top, name), debug_dir)
                if os.path.isdir(os.path.join(top, name)) and not os.path.islink(os.path.join(top, name)):
                    continue
                if os.path.lexists(os.path.join(root, rel)):
                    raise ValueError('a prod root with the debug variant\'s %s' % rel)


def opt(args, name, default=None):
    if name in args:
        i = args.index(name)
        if i + 1 < len(args):
            return args[i + 1]
    if default is None:
        raise SystemExit('image.py: %s is needed' % name)
    return default


def main(argv):
    if not argv:
        sys.stderr.write(__doc__)
        return 2
    cmd, args = argv[0], argv[1:]
    if cmd == 'cmdline':
        print(cmdline(opt(args, '--variant'), opt(args, '--roothash'), opt(args, '--salt'), int(opt(args, '--blocks'))))
    elif cmd == 'disk':
        size = opt(args, '--size-mib', '')
        print(json.dumps(disk(opt(args, '--esp'), opt(args, '--root'), opt(args, '--hash'), opt(args, '--out'),
                              opt(args, '--seed'), int(size) if size else None), indent=1))
    elif cmd == 'data-disk':
        parts = [(a.split('=', 1)[0], LINUX_DATA, a.split('=', 1)[1]) for a in args if '=' in a and not a.startswith('--')]
        print(json.dumps(write_disk(parts, opt(args, '--out'), opt(args, '--seed')), indent=1))
    elif cmd == 'manifest':
        m = {}
        for a in args:
            if a.startswith('@'):
                m.update(json.load(open(a[1:])))
                continue
            k, _, v = a.partition('=')
            m[k] = json.load(open(v[1:])) if v.startswith('@') else v
        print(json.dumps(m, indent=1, sort_keys=True))
    elif cmd == 'root-check':
        root_check(opt(args, '--root'), opt(args, '--config'), opt(args, '--variant'), opt(args, '--debug-files'))
    else:
        sys.stderr.write(__doc__)
        return 2
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except ValueError as e:
        sys.stderr.write('image.py: %s\n' % e)
        sys.exit(2)
