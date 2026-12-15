#!/usr/bin/env python3
"""PCR 4 of the room, computed from its files (ops/room, step 5 «Запечатана кімната»).

On an Azure confidential VM PCR 4 is extended with, in order:
  1. EV_EFI_ACTION "Calling EFI Application from Boot Option" (the SHA-256 of that text);
  2. EV_SEPARATOR (the SHA-256 of four zero bytes);
  3. one EV_EFI_BOOT_SERVICES_APPLICATION per PE image the firmware loads: its Authenticode SHA-256.
With Secure Boot off the room's UKI is loaded straight from the ESP, and its stub loads the kernel in its .linux section
with LoadImage, so the images are the UKI and then its kernel. Checked on the spike: the value computed this way was
the vTPM's and the token's in all seven states booted (on Azure, December 2026).

usage: pcr4.py [--json] <pe> [<pe> ...]       the images in the order they are loaded
       pcr4.py [--json] --uki <uki.efi>         the UKI, then the kernel in its .linux section
       pcr4.py --section <name> <pe> <out>      write a section's bytes (VirtualSize of them) to <out>
"""
import base64
import hashlib
import json
import struct
import sys

ACTION = b'Calling EFI Application from Boot Option'


class PEError(Exception):
    pass


def _pe(d):
    if len(d) < 0x40 or d[:2] != b'MZ':
        raise PEError('not a PE file (no MZ)')
    pe = struct.unpack_from('<I', d, 0x3c)[0]
    if pe + 24 > len(d) or d[pe:pe + 4] != b'PE\0\0':
        raise PEError('not a PE file (no PE signature)')
    coff = pe + 4
    nsec = struct.unpack_from('<H', d, coff + 2)[0]
    optsz = struct.unpack_from('<H', d, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from('<H', d, opt)[0]
    if magic not in (0x10b, 0x20b):
        raise PEError('unknown optional header')
    return pe, nsec, optsz, opt, magic == 0x20b


def sections(d):
    """[(name, virtual_size, raw_size, raw_pointer)] of a PE image."""
    _, nsec, optsz, opt, _ = _pe(d)
    out = []
    st = opt + optsz
    for i in range(nsec):
        s = st + 40 * i
        if s + 40 > len(d):
            raise PEError('section table cut short')
        name = d[s:s + 8].rstrip(b'\0').decode('latin1')
        vsize, _, rsize, rptr = struct.unpack_from('<IIII', d, s + 8)
        out.append((name, vsize, rsize, rptr))
    return out


def section_bytes(d, name):
    """The bytes of a section as a loader takes them: VirtualSize of them (never the file alignment's padding)."""
    found = [x for x in sections(d) if x[0] == name]
    if len(found) != 1:
        raise PEError('%d sections named %s' % (len(found), name))
    _, vsize, rsize, rptr = found[0]
    n = min(vsize, rsize) if vsize else rsize
    if rptr + n > len(d):
        raise PEError('section %s runs past the file' % name)
    return d[rptr:rptr + n]


def authenticode(d):
    """The Authenticode SHA-256 of a PE image (the PE/COFF specification's «Calculating the PE Image Hash»)."""
    _, nsec, optsz, opt, pe32p = _pe(d)
    cksum = opt + 64
    ddir = opt + (112 if pe32p else 96)
    ndirs = struct.unpack_from('<I', d, ddir - 4)[0]
    certdir = ddir + 4 * 8
    cert_off, cert_size = struct.unpack_from('<II', d, certdir) if ndirs > 4 else (0, 0)
    hdr_size = struct.unpack_from('<I', d, opt + 60)[0]
    h = hashlib.sha256()
    h.update(d[:cksum])
    h.update(d[cksum + 4:certdir])
    h.update(d[certdir + 8:hdr_size])
    summed = hdr_size
    secs = sorted((rptr, rsize) for _, _, rsize, rptr in sections(d) if rsize)
    for rptr, rsize in secs:
        h.update(d[rptr:rptr + rsize])
        summed += rsize
    if len(d) > summed:
        extra = len(d) - summed - (cert_size if cert_off else 0)
        if extra > 0:
            h.update(d[summed:summed + extra])
    return h.digest()


def extend(pcr, digest):
    return hashlib.sha256(pcr + digest).digest()


def pcr4(apps):
    """PCR 4 from the Authenticode hashes of the images, in load order."""
    p = b'\0' * 32
    p = extend(p, hashlib.sha256(ACTION).digest())
    p = extend(p, hashlib.sha256(b'\0\0\0\0').digest())
    for a in apps:
        p = extend(p, a)
    return p


def describe(images):
    """[(label, bytes)] -> {'apps': [...], 'pcr4_hex', 'pcr4_b64'}"""
    apps = [(label, authenticode(d)) for label, d in images]
    p = pcr4([a for _, a in apps])
    return {'apps': [{'image': label, 'authenticode_sha256': a.hex()} for label, a in apps],
            'pcr4_hex': p.hex().upper(), 'pcr4_b64': base64.b64encode(p).decode()}


def main(argv):
    as_json = '--json' in argv
    args = [a for a in argv if a != '--json']
    if len(args) == 4 and args[0] == '--section':
        d = open(args[2], 'rb').read()
        open(args[3], 'wb').write(section_bytes(d, args[1]))
        return 0
    if len(args) == 2 and args[0] == '--uki':
        d = open(args[1], 'rb').read()
        images = [(args[1], d), (args[1] + ':.linux', section_bytes(d, '.linux'))]
    elif args and not args[0].startswith('--'):
        images = [(f, open(f, 'rb').read()) for f in args]
    else:
        sys.stderr.write(__doc__)
        return 2
    r = describe(images)
    if as_json:
        print(json.dumps(r, indent=1))
    else:
        for a in r['apps']:
            print('app %s  %s' % (a['authenticode_sha256'], a['image']))
        print('PCR4 hex', r['pcr4_hex'])
        print('PCR4 b64', r['pcr4_b64'])
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except PEError as e:
        sys.stderr.write('pcr4.py: %s\n' % e)
        sys.exit(2)
