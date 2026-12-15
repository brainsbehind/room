'use strict';
// 11.12.2026, step 5 «Запечатана кімната» (ops/room/README.md): the parts of the room's image that
// are computed, and its launcher, held here without an Azure machine:
//   · PCR 4 as the firmware extends it: the Authenticode SHA-256 of the UKI and of the kernel in its .linux section
//     (ops/room/pcr4.py), against a second implementation here on made-up PE files; what Authenticode leaves out
//     (the checksum, the signature) changes nothing, every other byte does;
//   · the release policy names prod images only, never a debug one, with our attestation provider (policy.py);
//   · the cmdline, the GPT disk and its fixed-VHD footer (image.py): the same parts, the same bytes; each CRC and
//     checksum right; each partition's bytes where the table says; a root goes into an image only as what it was
//     made as (root-check: a debug root never labelled prod);
//   · the launcher: the vault's answer to a release opened with a made-up vTPM, refused when it is another key, not
//     wrapped to the vTPM, or not the key the vault named; a policy refusal stops it, and so does a next program that
//     does not start once it has the key; anything else is tried again;
//     the key goes to the next program through descriptor 3 and lib/datakeys.js reads it there, and with it the
//     room's check opens a made-up state made outside the room with the public half alone;
//   · /init's parsers (built with -DBBROOM_TEST when a C compiler is here).
// The real boot (the PCR 4 the vTPM reports, the release, a changed image refused) is checked on a test machine on
// Azure (ops/room/README.md «Check on Azure»).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { tmpdir } = require('./tmp');
const { roomReport } = require('../lib/roomreport');

const ROOT = path.join(__dirname, '..');
const RD = path.join(ROOT, 'ops', 'room');
const LAUNCH = path.join(RD, 'rootfs', 'usr', 'lib', 'bbroom', 'launch');
const py = (args, input = '') => spawnSync('python3', ['-I', '-B', ...args], { input, encoding: 'utf8', timeout: 120000 });
const pyBuf = (args) => spawnSync('python3', ['-I', '-B', ...args], { timeout: 120000 });
const sha = (b) => crypto.createHash('sha256').update(b).digest();
const b64u = (b) => Buffer.from(b).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const HAS_CRYPTOGRAPHY = py(['-c', 'import cryptography.hazmat.primitives.keywrap']).status === 0;
const NO_CRYPTOGRAPHY = HAS_CRYPTOGRAPHY ? false : 'python3 has no cryptography here (the room has it; the build machine has it)';

// ── made-up PE images ─────────────────────────────────────────────────────────────────────────────────
const align = (n, a) => Math.ceil(n / a) * a;
/** A PE32+ image: sections [{name, data, vsize?}], optionally a signature (certificate table) after them. */
function pe(sections, { cert = null, checksum = 0, stamp = 0 } = {}) {
  const optSize = 240; const peOff = 0x80;
  const secTable = peOff + 4 + 20 + optSize;
  const hdrSize = align(secTable + 40 * sections.length, 0x200);
  let raw = hdrSize; let va = 0x1000;
  const placed = sections.map((s) => { const r = { ...s, rptr: raw, rsize: align(s.data.length, 0x200), va }; raw += r.rsize; va += align(Math.max(s.vsize || s.data.length, 1), 0x1000); return r; });
  const certOff = cert ? align(raw, 8) : 0;
  const total = cert ? certOff + cert.length : raw;
  const d = Buffer.alloc(total);
  d.write('MZ', 0, 'latin1'); d.writeUInt32LE(peOff, 0x3c);
  d.write('PE\0\0', peOff, 'latin1');
  const coff = peOff + 4;
  d.writeUInt16LE(0x8664, coff); d.writeUInt16LE(sections.length, coff + 2); d.writeUInt32LE(stamp, coff + 4);
  d.writeUInt16LE(optSize, coff + 16); d.writeUInt16LE(0x22, coff + 18);
  const opt = coff + 20;
  d.writeUInt16LE(0x20b, opt);
  d.writeUInt32LE(0x1000, opt + 16);           // AddressOfEntryPoint
  d.writeUInt32LE(0x1000, opt + 32);           // SectionAlignment
  d.writeUInt32LE(0x200, opt + 36);            // FileAlignment
  d.writeUInt32LE(va, opt + 56);               // SizeOfImage
  d.writeUInt32LE(hdrSize, opt + 60);          // SizeOfHeaders
  d.writeUInt32LE(checksum, opt + 64);         // CheckSum
  d.writeUInt16LE(10, opt + 68);               // Subsystem: EFI application
  d.writeUInt32LE(16, opt + 108);              // NumberOfRvaAndSizes
  if (cert) { d.writeUInt32LE(certOff, opt + 112 + 32); d.writeUInt32LE(cert.length, opt + 112 + 36); }
  placed.forEach((s, i) => {
    const e = secTable + 40 * i;
    d.write(s.name.padEnd(8, '\0'), e, 'latin1');
    d.writeUInt32LE(s.vsize || s.data.length, e + 8); d.writeUInt32LE(s.va, e + 12);
    d.writeUInt32LE(s.rsize, e + 16); d.writeUInt32LE(s.rptr, e + 20);
    d.writeUInt32LE(0x60000020, e + 36);
    s.data.copy(d, s.rptr);
  });
  if (cert) cert.copy(d, certOff);
  return { d, opt, hdrSize, placed, certOff };
}

/** The Authenticode SHA-256, written again from the PE/COFF specification, for this test only. */
function authenticode(d) {
  const peOff = d.readUInt32LE(0x3c); const coff = peOff + 4;
  const n = d.readUInt16LE(coff + 2); const optSize = d.readUInt16LE(coff + 16); const opt = coff + 20;
  const plus = d.readUInt16LE(opt) === 0x20b;
  const dirs = opt + (plus ? 112 : 96);
  const certEntry = dirs + 32;
  const hdr = d.readUInt32LE(opt + 60);
  const [certOff, certLen] = d.readUInt32LE(dirs - 4) > 4 ? [d.readUInt32LE(certEntry), d.readUInt32LE(certEntry + 4)] : [0, 0];
  const h = crypto.createHash('sha256');
  h.update(d.subarray(0, opt + 64)); h.update(d.subarray(opt + 68, certEntry)); h.update(d.subarray(certEntry + 8, hdr));
  const secs = [];
  for (let i = 0; i < n; i++) { const e = opt + optSize + 40 * i; secs.push([d.readUInt32LE(e + 20), d.readUInt32LE(e + 16)]); }
  let done = hdr;
  for (const [p, s] of secs.filter(([, s]) => s).sort((a, b) => a[0] - b[0])) { h.update(d.subarray(p, p + s)); done += s; }
  const rest = d.length - done - (certOff ? certLen : 0);
  if (rest > 0) h.update(d.subarray(done, done + rest));
  return h.digest();
}
const extend = (p, x) => sha(Buffer.concat([p, x]));
const pcr4Of = (apps) => [sha(Buffer.from('Calling EFI Application from Boot Option')), sha(Buffer.alloc(4)), ...apps].reduce(extend, Buffer.alloc(32));
const rnd = (n, seed) => { const out = Buffer.alloc(n); let x = sha(Buffer.from(String(seed))); for (let i = 0; i < n; i += 32) { x.copy(out, i, 0, Math.min(32, n - i)); x = sha(x); } return out; };

test('pcr4.py: the Authenticode of a PE as the specification has it, and PCR 4 of the images in the order they are loaded', () => {
  const dir = tmpdir('room-pcr4-');
  const a = pe([{ name: '.text', data: rnd(3000, 'a1') }, { name: '.data', data: rnd(700, 'a2') }]);
  const b = pe([{ name: '.text', data: rnd(5000, 'b1') }], { cert: rnd(300, 'sig') });
  fs.writeFileSync(path.join(dir, 'a.efi'), a.d); fs.writeFileSync(path.join(dir, 'b.efi'), b.d);
  const r = py([path.join(RD, 'pcr4.py'), '--json', path.join(dir, 'a.efi'), path.join(dir, 'b.efi')]);
  assert.equal(r.status, 0, r.stderr);
  const j = JSON.parse(r.stdout);
  assert.deepEqual(j.apps.map((x) => x.authenticode_sha256), [authenticode(a.d).toString('hex'), authenticode(b.d).toString('hex')]);
  const want = pcr4Of([authenticode(a.d), authenticode(b.d)]);
  assert.equal(j.pcr4_hex, want.toString('hex').toUpperCase());
  assert.equal(j.pcr4_b64, want.toString('base64'));
  // (the order is the firmware's: the other order is another PCR 4)
  const back = JSON.parse(py([path.join(RD, 'pcr4.py'), '--json', path.join(dir, 'b.efi'), path.join(dir, 'a.efi')]).stdout);
  assert.notEqual(back.pcr4_hex, j.pcr4_hex);
  // a known answer: the event's digests and the empty PCR as the firmware starts (the spike's log, day 2)
  assert.equal(sha(Buffer.from('Calling EFI Application from Boot Option')).toString('hex'), '3d6772b4f84ed47595d72a2c4c5ffd15f5bb72c7507fe26f2aaee2c69d5633ba');
  assert.equal(sha(Buffer.alloc(4)).toString('hex'), 'df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119');
});

test('pcr4.py: what Authenticode leaves out (the checksum, the signature) changes nothing; any other byte changes the hash', () => {
  const dir = tmpdir('room-pcr4-');
  const sections = [{ name: '.text', data: rnd(4096, 't') }, { name: '.cmdline', data: Buffer.from('console=ttyS0 bbroom.variant=prod') }];
  const base = pe(sections, { cert: rnd(200, 's1') });
  const hashOf = (buf) => { fs.writeFileSync(path.join(dir, 'x.efi'), buf); const r = py([path.join(RD, 'pcr4.py'), '--json', path.join(dir, 'x.efi')]); assert.equal(r.status, 0, r.stderr); return JSON.parse(r.stdout).apps[0].authenticode_sha256; };
  const h0 = hashOf(base.d);
  assert.equal(h0, authenticode(base.d).toString('hex'));
  assert.equal(hashOf(pe(sections, { cert: rnd(200, 's2') }).d), h0, 'another signature of the same image');
  assert.equal(hashOf(pe(sections, { cert: rnd(200, 's1'), checksum: 0xdeadbeef }).d), h0, 'another checksum');
  const flip = (at) => { const c = Buffer.from(base.d); c[at] ^= 1; return hashOf(c); };
  assert.notEqual(flip(base.placed[0].rptr + 100), h0, 'a byte of .text');
  assert.notEqual(flip(base.placed[1].rptr + 3), h0, 'a byte of the cmdline');
  assert.notEqual(flip(base.opt + 4), h0, 'a byte of the header');
  assert.notEqual(hashOf(pe(sections, { cert: rnd(200, 's1'), stamp: 1 }).d), h0, 'the time stamp');
  // (bytes after the sections that are not the signature are hashed too)
  const tail = Buffer.concat([pe(sections).d, Buffer.from('appended')]);
  assert.equal(hashOf(tail), authenticode(tail).toString('hex'));
  assert.notEqual(hashOf(tail), hashOf(pe(sections).d));
});

test('pcr4.py --uki: the UKI, then the kernel in its .linux section, cut at its VirtualSize; not a PE is refused', () => {
  const dir = tmpdir('room-pcr4-');
  // (a kernel whose length is not the file alignment's, as a real one: bytes after its last section)
  const kernel = Buffer.concat([pe([{ name: '.text', data: rnd(9000, 'k') }]).d, rnd(77, 'k-tail')]);
  const uki = pe([{ name: '.text', data: rnd(2000, 'stub') }, { name: '.cmdline', data: Buffer.from('panic=30') }, { name: '.linux', data: kernel }]);
  assert.ok(uki.placed[2].rsize > kernel.length, 'the file alignment pads the section');
  fs.writeFileSync(path.join(dir, 'uki.efi'), uki.d);
  const r = py([path.join(RD, 'pcr4.py'), '--json', '--uki', path.join(dir, 'uki.efi')]);
  assert.equal(r.status, 0, r.stderr);
  const j = JSON.parse(r.stdout);
  assert.deepEqual(j.apps.map((x) => x.authenticode_sha256), [authenticode(uki.d).toString('hex'), authenticode(kernel).toString('hex')]);
  assert.equal(j.pcr4_hex, pcr4Of([authenticode(uki.d), authenticode(kernel)]).toString('hex').toUpperCase());
  const s = py([path.join(RD, 'pcr4.py'), '--section', '.linux', path.join(dir, 'uki.efi'), path.join(dir, 'linux')]);
  assert.equal(s.status, 0, s.stderr);
  assert.ok(fs.readFileSync(path.join(dir, 'linux')).equals(kernel));
  fs.writeFileSync(path.join(dir, 'no.efi'), Buffer.from('#!/bin/sh\necho not a PE\n'));
  const bad = py([path.join(RD, 'pcr4.py'), path.join(dir, 'no.efi')]);
  assert.equal(bad.status, 2); assert.match(bad.stderr, /not a PE file/);
  const two = pe([{ name: '.linux', data: kernel }, { name: '.linux', data: kernel }]);
  fs.writeFileSync(path.join(dir, 'two.efi'), two.d);
  assert.match(py([path.join(RD, 'pcr4.py'), '--uki', path.join(dir, 'two.efi')]).stderr, /2 sections named \.linux/);
});

// ── the release policy ────────────────────────────────────────────────────────────────────────────────
const AUTH = 'https://bbroomtest1.sec.attest.azure.net';
const manifest = (variant, p = rnd(32, variant)) => ({ image: `room-${variant}`, variant, pcr4_hex: p.toString('hex').toUpperCase(), pcr4_b64: p.toString('base64') });
function policyOf(...ms) { return policyBy(AUTH, ...ms); }
function policyBy(authority, ...ms) {
  const dir = tmpdir('room-policy-');
  const files = ms.map((m, i) => { const f = path.join(dir, `m${i}.json`); fs.writeFileSync(f, JSON.stringify(m)); return f; });
  return py([path.join(RD, 'policy.py'), '--authority', authority, ...files]);
}

test('policy.py: one entry per prod image, our attestation provider, a compliant confidential VM and its PCR 4', () => {
  const p1 = manifest('prod'); const p2 = manifest('prod', rnd(32, 'next'));
  const r = policyOf(p1, p2, p1);
  assert.equal(r.status, 0, r.stderr);
  const j = JSON.parse(r.stdout);
  assert.equal(j.version, '1.0.0');
  assert.equal(j.anyOf.length, 2, 'the same image twice is one entry');
  for (const [i, m] of [p1, p2].entries()) {
    assert.deepEqual(j.anyOf[i], { authority: AUTH, allOf: [
      { claim: 'x-ms-attestation-type', equals: 'azurevm' },
      { claim: 'x-ms-isolation-tee.x-ms-compliance-status', equals: 'azure-compliant-cvm' },
      { claim: 'x-ms-azurevm-attested-pcr-values.pcr4', equals: m.pcr4_b64 },
    ] });
  }
});

test('policy.py: a debug image never goes in, nor a PCR 4 that is not one, nor another authority', () => {
  const dbg = policyOf(manifest('prod'), manifest('debug'));
  assert.equal(dbg.status, 2); assert.match(dbg.stderr, /room-debug is a debug image/); assert.equal(dbg.stdout, '');
  assert.match(policyOf({ ...manifest('prod'), variant: undefined }).stderr, /only a prod image/);
  const m = manifest('prod');
  assert.match(policyOf({ ...m, pcr4_hex: rnd(32, 'other').toString('hex') }).stderr, /in hex and in base64 differ/);
  assert.match(policyOf({ ...m, pcr4_b64: rnd(31, 'x').toString('base64') }).stderr, /no PCR 4/);
  assert.match(policyOf({ ...m, pcr4_b64: `${m.pcr4_b64} ` }).stderr, /no PCR 4/);
  // (the same 32 bytes in another spelling: the vault compares the claim as text, so only the one spelling may go in)
  const ch = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const last = m.pcr4_b64[42]; const other = ch[ch.indexOf(last) ^ 1];
  const loose = `${m.pcr4_b64.slice(0, 42)}${other}=`;
  assert.ok(Buffer.from(loose, 'base64').equals(Buffer.from(m.pcr4_b64, 'base64')));
  assert.match(policyOf({ ...m, pcr4_b64: loose }).stderr, /no PCR 4/);
  for (const a of ['http://bbroomtest1.sec.attest.azure.net', 'https://sharedweu.weu.attest.azure.net.evil.example', 'https://x.attest.azure.net']) {
    const x = policyBy(a, m);
    assert.equal(x.status, 2, a); assert.match(x.stderr, /our attestation provider/, a);
  }
  assert.equal(py([path.join(RD, 'policy.py'), '--authority', AUTH]).status, 2);
});

// ── the cmdline and the disk ──────────────────────────────────────────────────────────────────────────
const IMAGE = path.join(RD, 'image.py');
const H1 = 'a'.repeat(64); const H2 = '0123456789abcdef'.repeat(4);

test('image.py cmdline: what every room boots with, its variant and its verity root; nothing else is taken', () => {
  const r = py([IMAGE, 'cmdline', '--variant', 'prod', '--roothash', H1, '--salt', H2, '--blocks', '4242']);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout.trim(), `console=ttyS0,115200n8 earlyprintk=ttyS0 panic=30 lockdown=integrity module.sig_enforce=1 systemd.import_credentials=no systemd.firstboot=no bbroom.variant=prod bbroom.verity=${H1},${H2},4242`);
  for (const bad of [['--variant', 'test'], ['--roothash', H1.toUpperCase()], ['--salt', H2.slice(1)], ['--blocks', '0']]) {
    const args = { '--variant': 'debug', '--roothash': H1, '--salt': H2, '--blocks': '1' }; args[bad[0]] = bad[1];
    const x = py([IMAGE, 'cmdline', ...Object.entries(args).flat()]);
    assert.equal(x.status, 2, bad.join(' ')); assert.match(x.stderr, /image\.py: /);
  }
});

function gptCheck(d, size) {
  const sect = (lba) => d.subarray(lba * 512, lba * 512 + 512);
  assert.equal(d[450], 0xee); assert.equal(d.readUInt16LE(510), 0xaa55);
  const hdr = (lba) => {
    const h = Buffer.from(sect(lba).subarray(0, 92));
    assert.equal(h.subarray(0, 8).toString('latin1'), 'EFI PART');
    const crc = h.readUInt32LE(16); h.writeUInt32LE(0, 16);
    assert.equal(zlib.crc32(h), crc, `the header CRC at LBA ${lba}`);
    const entriesLba = Number(h.readBigUInt64LE(72));
    const entries = d.subarray(entriesLba * 512, entriesLba * 512 + 128 * 128);
    assert.equal(zlib.crc32(entries), h.readUInt32LE(88), `the entries' CRC at LBA ${entriesLba}`);
    return { current: Number(h.readBigUInt64LE(24)), backup: Number(h.readBigUInt64LE(32)), entriesLba, entries, guid: h.subarray(56, 72).toString('hex') };
  };
  const last = size / 512 - 1;
  const p = hdr(1); const b = hdr(last);
  assert.deepEqual([p.current, p.backup, p.entriesLba], [1, last, 2]);
  assert.deepEqual([b.current, b.backup, b.entriesLba], [last, 1, last - 32]);
  assert.ok(p.entries.equals(b.entries)); assert.equal(p.guid, b.guid);
  const parts = [];
  for (let i = 0; i < 128; i++) {
    const e = p.entries.subarray(i * 128, i * 128 + 128);
    if (e.subarray(0, 16).equals(Buffer.alloc(16))) continue;
    parts.push({ first: Number(e.readBigUInt64LE(32)), last: Number(e.readBigUInt64LE(40)), name: e.subarray(56, 128).toString('utf16le').replace(/\0+$/, ''), guid: e.subarray(16, 32).toString('hex') });
  }
  return { parts, guid: p.guid };
}

function footerCheck(f, size) {
  assert.equal(f.length, 512);
  assert.equal(f.subarray(0, 8).toString('latin1'), 'conectix');
  const c = Buffer.from(f); const ck = c.readUInt32BE(64); c.writeUInt32BE(0, 64);
  let s = 0; for (const x of c) s += x;
  assert.equal(ck, (~s) >>> 0, 'the footer checksum');
  assert.equal(Number(f.readBigUInt64BE(40)), size); assert.equal(Number(f.readBigUInt64BE(48)), size);
  assert.equal(f.readUInt32BE(60), 2, 'a fixed disk');
  const [cyl, heads, spt] = [f.readUInt16BE(56), f[58], f[59]];
  assert.ok(cyl * heads * spt <= size / 512 && cyl > 0 && heads > 0 && spt > 0);
}

test('image.py disk: a GPT disk as a fixed VHD, each part on its own MiB; the same parts and seed, the same bytes', () => {
  const dir = tmpdir('room-disk-');
  const esp = rnd(1536 * 1024, 'esp'); const root = rnd(3 * 4096, 'root'); const hash = rnd(4096, 'hash');
  for (const [n, b] of [['esp', esp], ['root', root], ['hash', hash]]) fs.writeFileSync(path.join(dir, n), b);
  const seed = sha(Buffer.from('roothash')).toString('hex');
  const make = (out, s = seed) => { const r = spawnSync('python3', ['-I', '-B', IMAGE, 'disk', '--esp', path.join(dir, 'esp'), '--root', path.join(dir, 'root'), '--hash', path.join(dir, 'hash'), '--out', path.join(dir, out), '--seed', s], { encoding: 'utf8', env: { ...process.env, SOURCE_DATE_EPOCH: '1796860800' } }); assert.equal(r.status, 0, r.stderr); return JSON.parse(r.stdout); };
  const lay = make('a.vhd'); make('b.vhd'); const other = make('c.vhd', sha(Buffer.from('another')).toString('hex'));
  const d = fs.readFileSync(path.join(dir, 'a.vhd'));
  assert.ok(d.equals(fs.readFileSync(path.join(dir, 'b.vhd'))), 'the same bytes twice');
  const size = lay.size_bytes;
  assert.equal(d.length, size + 512); assert.equal(size % (1024 * 1024), 0);
  footerCheck(d.subarray(size), size);
  assert.equal(d.readUInt32BE(size + 24), 1796860800 - 946684800, 'the footer\'s time is SOURCE_DATE_EPOCH');
  const g = gptCheck(d.subarray(0, size), size);
  assert.deepEqual(g.parts.map((x) => x.name), ['bbroom-esp', 'bbroom-root', 'bbroom-hash']);
  assert.deepEqual(g.parts.map((x) => x.first), [2048, 2048 + 4096, 2048 + 4096 + 2048]);
  for (const [x, b] of g.parts.map((x, i) => [x, [esp, root, hash][i]])) {
    assert.equal(x.first % 2048, 0);
    assert.ok(d.subarray(x.first * 512, x.first * 512 + b.length).equals(b), x.name);
    assert.ok(d.subarray(x.first * 512 + b.length, (x.last + 1) * 512).equals(Buffer.alloc((x.last + 1) * 512 - x.first * 512 - b.length)));
  }
  assert.deepEqual(lay.partitions.map((x) => [x.name, x.first_lba]), g.parts.map((x) => [x.name, x.first]));
  // another seed: other GUIDs, the same parts in the same places
  const c = fs.readFileSync(path.join(dir, 'c.vhd'));
  const gc = gptCheck(c.subarray(0, size), size);
  assert.notEqual(gc.guid, g.guid); assert.notEqual(gc.parts[1].guid, g.parts[1].guid);
  assert.deepEqual(other.partitions.map((x) => x.first_lba), lay.partitions.map((x) => x.first_lba));
  // a root that is not whole verity blocks is refused
  fs.writeFileSync(path.join(dir, 'root'), rnd(4097, 'r'));
  const bad = py([IMAGE, 'disk', '--esp', path.join(dir, 'esp'), '--root', path.join(dir, 'root'), '--hash', path.join(dir, 'hash'), '--out', path.join(dir, 'd.vhd'), '--seed', seed]);
  assert.equal(bad.status, 2); assert.match(bad.stderr, /whole 4096-byte blocks/);
});

test('image.py: the VHD footer of a big disk, data-disk names, and a manifest from parts', () => {
  const dir = tmpdir('room-disk-');
  const r = py(['-c', `import importlib.util,sys,json
s=importlib.util.spec_from_file_location('image',sys.argv[1]);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
out={}
for mib in (16, 30*1024, 128*1024):
    out[str(mib)]=m.vhd_footer(mib*1024*1024,'00'*32,946684800).hex()
print(json.dumps(out))`, IMAGE]);
  assert.equal(r.status, 0, r.stderr);
  for (const [mib, hex] of Object.entries(JSON.parse(r.stdout))) footerCheck(Buffer.from(hex, 'hex'), Number(mib) * 1024 * 1024);
  fs.writeFileSync(path.join(dir, 'state.img'), rnd(8192, 'state'));
  const dd = py([IMAGE, 'data-disk', `bbroom-state=${path.join(dir, 'state.img')}`, '--out', path.join(dir, 's.vhd'), '--seed', '11'.repeat(32)]);
  assert.equal(dd.status, 0, dd.stderr);
  const d = fs.readFileSync(path.join(dir, 's.vhd'));
  const size = d.length - 512;
  assert.deepEqual(gptCheck(d.subarray(0, size), size).parts.map((x) => x.name), ['bbroom-state']);
  fs.writeFileSync(path.join(dir, 'pcr.json'), JSON.stringify({ pcr4_hex: 'AB', apps: [] }));
  const m = py([IMAGE, 'manifest', 'variant=prod', `@${path.join(dir, 'pcr.json')}`, `config=@${path.join(dir, 'pcr.json')}`]);
  assert.equal(m.status, 0, m.stderr);
  assert.deepEqual(JSON.parse(m.stdout), { apps: [], config: { apps: [], pcr4_hex: 'AB' }, pcr4_hex: 'AB', variant: 'prod' });
});

test('image.py root-check: a root goes into an image only as what it was made as; a debug root never as prod', () => {
  const dir = tmpdir('room-rootcheck-');
  const conf = { maa: 'https://x.sec.attest.azure.net', vault: 'kv-room-test', key: 'room-key', version: '0123456789abcdef0123456789abcdef', user: 'bb', next: ['/opt/node/bin/node', '/x.js'] };
  fs.writeFileSync(path.join(dir, 'config.json'), JSON.stringify(conf));
  const made = (name, variant, c = conf, debugFiles = false) => {
    const r = path.join(dir, name);
    fs.mkdirSync(path.join(r, 'usr', 'lib', 'bbroom'), { recursive: true });
    if (variant !== undefined) fs.writeFileSync(path.join(r, 'usr', 'lib', 'bbroom', 'room.json'), JSON.stringify({ ...c, variant }));
    if (debugFiles) fs.cpSync(path.join(RD, 'rootfs-debug'), r, { recursive: true });
    return r;
  };
  const check = (root, variant) => py([IMAGE, 'root-check', '--root', root, '--config', path.join(dir, 'config.json'), '--variant', variant, '--debug-files', path.join(RD, 'rootfs-debug')]);
  const ok = check(made('prod', 'prod'), 'prod'); assert.equal(ok.status, 0, ok.stderr);
  const okDebug = check(made('debug', 'debug', conf, true), 'debug'); assert.equal(okDebug.status, 0, okDebug.stderr);
  const refused = (r, re) => { assert.equal(r.status, 2, r.stdout + r.stderr); assert.match(r.stderr, re); };
  // the review's case: a debug root, reused with --rootfs, under --variant prod
  refused(check(path.join(dir, 'debug'), 'prod'), /made as 'debug', not as 'prod'/);
  refused(check(made('other', 'prod', { ...conf, key: 'another-key' }), 'prod'), /another config/);
  refused(check(made('none', undefined), 'prod'), /no readable usr\/lib\/bbroom\/room\.json/);
  // a root labelled prod in its room.json but carrying the debug variant's files (each of them, one at a time)
  const debugFiles = [];
  const walk = (d, rel = '') => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { if (e.isDirectory()) walk(path.join(d, e.name), path.join(rel, e.name)); else debugFiles.push(path.join(rel, e.name)); } };
  walk(path.join(RD, 'rootfs-debug'));
  assert.ok(debugFiles.length >= 2);
  for (const f of debugFiles) {
    const r = made(`labelled-${debugFiles.indexOf(f)}`, 'prod');
    fs.mkdirSync(path.join(r, path.dirname(f)), { recursive: true });
    fs.copyFileSync(path.join(RD, 'rootfs-debug', f), path.join(r, f));
    const r2 = check(r, 'prod'); assert.equal(r2.status, 2, r2.stderr); assert.ok(r2.stderr.includes(`a prod root with the debug variant's ${f}`), r2.stderr);
  }
  refused(check(made('v', 'prod'), 'test'), /prod, debug/);
  const noDebugDir = py([IMAGE, 'root-check', '--root', made('p2', 'prod'), '--config', path.join(dir, 'config.json'), '--variant', 'prod', '--debug-files', path.join(dir, 'nowhere')]);
  refused(noDebugDir, /debug variant's files are not at/);
});

// ── the launcher ──────────────────────────────────────────────────────────────────────────────────────
const VER = '0123456789abcdef0123456789abcdef';
const KID = `https://kv-room-test.vault.azure.net/keys/room-key/${VER}`;
const LOAD = `import importlib.machinery,importlib.util,sys,json,base64,hashlib
_l=importlib.machinery.SourceFileLoader('bbroom_launch',sys.argv[1]);_s=importlib.util.spec_from_loader('bbroom_launch',_l)
L=importlib.util.module_from_spec(_s);_l.exec_module(L)
`;

/** The vault's answer to a release, as Key Vault gives it (a JWS; the key under AES-KWP, the AES key under RSA-OAEP SHA-1 to the vTPM's key). */
function releaseBody({ room, eph, kid = KID, header = { kid: 'TpmEphemeralEncryptionKey', alg: 'dir', enc: 'CKM_RSA_AES_KEY_WRAP' }, named = room, tamper = false }) {
  const aes = crypto.randomBytes(32);
  const der = room.privateKey.export({ type: 'pkcs8', format: 'der' });
  const c = crypto.createCipheriv('id-aes256-wrap-pad', aes, Buffer.from('A65959A6', 'hex'));
  const wrapped = Buffer.concat([c.update(der), c.final()]);
  if (tamper) wrapped[5] ^= 1;
  const ct = Buffer.concat([crypto.publicEncrypt({ key: eph.publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha1' }, aes), wrapped]);
  const jwk = named.publicKey.export({ format: 'jwk' });
  const keyHsm = b64u(JSON.stringify({ schema_version: '1.0', header, ciphertext: b64u(ct), generator: 'made up' }));
  const payload = { response: { key: { key: { kid, kty: 'RSA-HSM', key_ops: ['encrypt', 'wrapKey'], n: jwk.n, e: jwk.e, key_hsm: keyHsm }, attributes: { exportable: true }, release_policy: {} } } };
  return { body: { value: `${b64u('{"alg":"RS256"}')}.${b64u(JSON.stringify(payload))}.${b64u('sig')}` }, derSha: sha(der).toString('hex') };
}

test('launcher: the released key opened with the vTPM; another key, another wrapping, a key the vault did not name, a broken one: refused', { skip: NO_CRYPTOGRAPHY }, () => {
  const room = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const other = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const eph = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const eph3k = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
  const pem = (k) => k.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const good = releaseBody({ room, eph });
  const cases = [
    { name: 'good', ...good, eph: pem(eph), kid: KID },
    { name: 'a 3072-bit vTPM key', ...releaseBody({ room, eph: eph3k }), eph: pem(eph3k), kid: KID, rsa_len: 384 },
    { name: 'another version', ...good, eph: pem(eph), kid: KID.replace(VER, 'f'.repeat(32)) },
    { name: 'not to the vTPM', ...releaseBody({ room, eph, header: { kid: 'SomeoneElse', alg: 'dir', enc: 'CKM_RSA_AES_KEY_WRAP' } }), eph: pem(eph), kid: KID },
    { name: 'another wrapping', ...releaseBody({ room, eph, header: { kid: 'TpmEphemeralEncryptionKey', alg: 'dir', enc: 'RSA-OAEP' } }), eph: pem(eph), kid: KID },
    { name: 'the vault named another key', ...releaseBody({ room, eph, named: other }), eph: pem(eph), kid: KID },
    { name: 'the vTPM does not open it', ...good, eph: pem(other), kid: KID },
    { name: 'the vTPM gives 20 bytes', ...good, eph: pem(eph), kid: KID, tpm: 'short' },
    { name: 'broken', ...releaseBody({ room, eph, tamper: true }), eph: pem(eph), kid: KID },
    { name: 'not a JWS', body: { value: 'nothing' }, eph: pem(eph), kid: KID },
    { name: 'no value', body: {}, eph: pem(eph), kid: KID },
  ];
  const r = py(['-c', `${LOAD}
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
out = {}
for c in json.load(sys.stdin):
    eph = serialization.load_pem_private_key(c['eph'].encode(), None)
    def tpm(ct, eph=eph, how=c.get('tpm')):
        if how == 'short':
            return bytes(20)
        try:
            return eph.decrypt(ct, padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None))
        except ValueError:
            return None
    try:
        kid, der = L.private_from_release(c['body'], tpm, c['kid'], c.get('rsa_len', 256))
        out[c['name']] = ['ok', kid, hashlib.sha256(bytes(der)).hexdigest(), type(der).__name__]
    except L.Fail as e:
        out[c['name']] = ['fail', str(e)]
print(json.dumps(out))`, LAUNCH], JSON.stringify(cases));
  assert.equal(r.status, 0, r.stderr);
  const o = JSON.parse(r.stdout);
  assert.deepEqual(o.good, ['ok', KID, good.derSha, 'bytearray'], 'a bytearray, so the launcher can wipe it');
  assert.equal(o['a 3072-bit vTPM key'][0], 'ok');
  assert.deepEqual(o['another version'], ['fail', 'the vault released another key than the one this image names']);
  assert.match(o['not to the vTPM'][1], /not wrapped to the vTPM's ephemeral key/);
  assert.match(o['another wrapping'][1], /not wrapped to the vTPM's ephemeral key/);
  assert.match(o['the vault named another key'][1], /not the one the vault named/);
  assert.match(o['the vTPM does not open it'][1], /vTPM did not open/);
  assert.match(o['the vTPM gives 20 bytes'][1], /vTPM did not open/);
  assert.match(o.broken[1], /does not unwrap/);
  assert.match(o['not a JWS'][1], /not a released key/);
  assert.match(o['no value'][1], /not a released key/);
});

test('launcher: a policy refusal is final, a role not there yet or the network is tried again; the vault is asked with the machine\'s token only', { skip: NO_CRYPTOGRAPHY }, () => {
  const r = py(['-c', `${LOAD}
c = {'vault': 'kv-room-test', 'key': 'room-key', 'version': '${VER}'}
seen = []
def answers(*a):
    it = iter(a)
    def http(method, url, headers, body=None, timeout=30):
        seen.append([method, url.split('?')[0], sorted(headers), json.loads(body) if body else None])
        return next(it)
    return http
res = {}
for name, a in [
    ('policy', [(200, {'access_token': 'imds-token'}), (403, {'error': {'code': 'Forbidden', 'message': 'Target environment attestation statement cannot be verified. The attestation claims does not meet key release requirements.'}})]),
    ('role', [(200, {'access_token': 'imds-token'}), (403, {'error': {'code': 'Forbidden', 'message': 'Caller is not authorized to perform action on resource.'}})]),
    ('imds', [(400, {})]),
    ('server', [(200, {'access_token': 'imds-token'}), (500, {})]),
    ('ok', [(200, {'access_token': 'imds-token'}), (200, {'value': 'x.y.z'})]),
]:
    L.http = answers(*a)
    try:
        res[name] = ['ok', L.release(c, 'attestation-token')]
    except L.Refused as e:
        res[name] = ['refused', str(e)]
    except L.Fail as e:
        res[name] = ['fail', str(e)]
print(json.dumps({'res': res, 'seen': seen}))`, LAUNCH]);
  assert.equal(r.status, 0, r.stderr);
  const { res, seen } = JSON.parse(r.stdout);
  assert.equal(res.policy[0], 'refused');
  assert.equal(res.role[0], 'fail');
  assert.match(res.imds[1], /identity gave no token/);
  assert.equal(res.server[0], 'fail');
  assert.deepEqual(res.ok, ['ok', { value: 'x.y.z' }]);
  assert.deepEqual(seen[0], ['GET', 'http://169.254.169.254/metadata/identity/oauth2/token', ['Metadata'], null]);
  assert.deepEqual(seen[1], ['POST', `https://kv-room-test.vault.azure.net/keys/room-key/${VER}/release`, ['Authorization', 'Content-Type'], { target: 'attestation-token', enc: 'CKM_RSA_AES_KEY_WRAP' }]);
});

test('launcher main: attest, release, unwrap, hand over with the master and descriptor 3; a refusal stops it at once; nothing of the key is said', { skip: NO_CRYPTOGRAPHY }, () => {
  const room = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const reports = tmpdir('room-report-');
  const der = room.privateKey.export({ type: 'pkcs8', format: 'der' });
  const r = py(['-c', `${LOAD}
der = bytes.fromhex(sys.stdin.read().strip())
claims = {'x-ms-isolation-tee': {'x-ms-compliance-status': 'azure-compliant-cvm', 'x-ms-attestation-type': 'sevsnpvm'},
          'x-ms-azurevm-attested-pcr-values': {'pcr4': 'made-up-pcr4'}, 'secureboot': False, 'x-ms-runtime': {'keys': []}}
tok = 'h.' + base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip('=') + '.s'
conf = {'variant': 'prod', 'maa': 'https://x.sec.attest.azure.net', 'vault': 'kv-room-test', 'key': 'room-key', 'version': '${VER}',
        'user': 'bb', 'next': ['/opt/node/bin/node', '/usr/lib/bbroom/check/room-open.js'], 'env': {'DESK_HOME': '/srv/bb/state'}}
out = {'report_at': L.REPORT}
REPORT_AT = L.REPORT
for name, plan in [('ok', ['fail', 'oops', 'ok']), ('refused', ['refused', 'ok']), ('nonext', ['ok', 'ok']), ('noreport', ['ok']), ('slowreport', ['ok'])]:
    said, calls, handed = [], [], []
    steps = iter(plan)
    L.config = lambda: conf
    L.os.makedirs(sys.argv[2] + '/' + name + '/run/bbroom', mode=0o700)
    L.os.chmod(sys.argv[2] + '/' + name + '/run/bbroom', 0o700)
    L.REPORT = sys.argv[2] + '/' + name + REPORT_AT
    L.REPORT_SECONDS = 0.3 if name == 'slowreport' else 60
    L.say = lambda msg, **kv: said.append(msg + ' ' + json.dumps(kv, default=str))
    L.time.sleep = lambda s: calls.append(['sleep', s])
    def attest(maa, nonce):
        kind = 'report' if nonce.startswith('bbroom-report-') and len(nonce) == 38 else 'key' if nonce.startswith('bbroom-') else 'other'
        calls.append(['attest', maa, kind])
        if kind == 'report' and name == 'noreport':
            raise RuntimeError('the client fell over')
        if kind == 'report' and name == 'slowreport':
            import threading
            threading.Event().wait(5)
        return tok if kind == 'key' else tok.replace('.s', '.report')
    L.attest = attest
    def release(c, t):
        s = next(steps); calls.append(['release', s])
        if s == 'refused': raise L.Refused('403 Forbidden: does not meet key release requirements')
        if s == 'fail': raise L.Fail('the network')
        if s == 'oops': raise RuntimeError('the client fell over')
        return {'value': 'x'}
    L.release = release
    L.private_from_release = lambda body, tpm, kid, rsa_len: (kid, bytearray(der))
    def hand_over(fr, argv, env, user):
        handed.append([bytes(fr).hex(), argv, env, user])
        if name == 'nonext':
            raise FileNotFoundError(2, 'No such file or directory', argv[0])
        raise SystemExit(0)
    L.hand_over = hand_over
    try:
        rc = L.main()
    except SystemExit as e:
        rc = 'exec'
    out[name] = {'rc': rc, 'calls': calls, 'handed': handed, 'said': said}
print(json.dumps(out))`, LAUNCH, reports], der.toString('hex'));
  assert.equal(r.status, 0, r.stderr);
  const o = JSON.parse(r.stdout);
  assert.equal(o.ok.rc, 'exec');
  assert.deepEqual(o.ok.calls.filter((c) => c[0] !== 'attest'), [['release', 'fail'], ['sleep', 2], ['release', 'oops'], ['sleep', 4], ['release', 'ok']]);
  // an attestation for the key each try; the report's, with a nonce of its own, once the key is there
  assert.deepEqual(o.ok.calls.filter((c) => c[0] === 'attest').map((c) => c.slice(1)), [['https://x.sec.attest.azure.net', 'key'], ['https://x.sec.attest.azure.net', 'key'], ['https://x.sec.attest.azure.net', 'key'], ['https://x.sec.attest.azure.net', 'report']]);
  assert.deepEqual(o.ok.calls.at(-1), ['attest', 'https://x.sec.attest.azure.net', 'report'], 'the report after the key\'s release');
  const [[frHex, argv, env, user]] = o.ok.handed;
  assert.deepEqual(argv, ['/opt/node/bin/node', '/usr/lib/bbroom/check/room-open.js']);
  assert.equal(user, 'bb');
  // (the report's folder is its own, never init's /run/bbroom (0700, the overlay behind /var), which stays as it was)
  assert.equal(o.report_at, '/run/bbroom-report/report.jwt');
  assert.equal(fs.statSync(path.join(reports, 'ok', 'run', 'bbroom')).mode & 0o777, 0o700);
  const rep = path.join(reports, 'ok', 'run', 'bbroom-report', 'report.jwt');
  assert.deepEqual(env, { PATH: '/usr/bin:/bin', LANG: 'C.UTF-8', DESK_DATA_MASTER: `skr:kv-room-test/room-key/${VER}`, DESK_ROOM_KEY_FD: '3', DESK_HOME: '/srv/bb/state', BBROOM_ATTESTATION: rep });
  // the report: the provider's token as it came, never the one the vault was asked with; read only, for anybody
  const reportTok = fs.readFileSync(rep, 'utf8');
  assert.match(reportTok, /^h\.[A-Za-z0-9_-]+\.report$/);
  assert.equal(fs.statSync(rep).mode & 0o777, 0o444);
  assert.equal(fs.statSync(path.dirname(rep)).mode & 0o777, 0o755);
  assert.deepEqual(fs.readdirSync(path.dirname(rep)), ['report.jwt'], 'written whole: nothing half-made left');
  // and the product shows it as it is (lib/roomreport.js)
  const shown = roomReport({ env: { DESK_ROOM_KEY_FD: '3', BBROOM_ATTESTATION: rep } });
  assert.equal(shown.attestation.token, reportTok);
  assert.deepEqual([shown.attestation.type, shown.attestation.compliance, shown.attestation.pcr4, shown.attestation.secureboot], ['sevsnpvm', 'azure-compliant-cvm', 'made-up-pcr4', false]);
  // a report that does not come: the room goes on without one, and names none
  assert.equal(o.noreport.rc, 'exec');
  assert.equal(o.noreport.handed[0][2].BBROOM_ATTESTATION, undefined);
  assert.match(o.noreport.said.join('\n'), /no report \{"why": "RuntimeError"\}/);
  assert.equal(fs.existsSync(path.join(reports, 'noreport', 'run', 'bbroom-report', 'report.jwt')), false);
  // one that never answers: given its time, then the room goes on without it (the key does not wait for it)
  assert.equal(o.slowreport.rc, 'exec');
  assert.equal(o.slowreport.handed[0][2].BBROOM_ATTESTATION, undefined);
  assert.match(o.slowreport.said.join('\n'), /no report \{"why": "Fail"\}/);
  assert.equal(fs.existsSync(path.join(reports, 'slowreport', 'run', 'bbroom', 'report.jwt')), false);
  const fr = Buffer.from(frHex, 'hex');
  assert.equal(fr.subarray(0, 8).toString(), 'BBROOMK1');
  const kl = fr.readUInt16BE(8); assert.equal(fr.subarray(10, 10 + kl).toString(), KID);
  assert.ok(fr.subarray(14 + kl).equals(der));
  const said = o.ok.said.join('\n');
  assert.match(said, /attested .*"pcr4": "made-up-pcr4"/); assert.match(said, /unwrapped in the vTPM/);
  const spki = crypto.createPublicKey(room.privateKey).export({ type: 'spki', format: 'der' });
  assert.ok(said.includes(sha(spki).toString('hex').slice(0, 16)), 'the public half\'s fingerprint is said');
  for (const secret of [der.toString('hex').slice(40, 104), der.toString('base64').slice(40, 104)]) assert.ok(!said.includes(secret));
  assert.equal(o.refused.rc, 3);
  assert.deepEqual(o.refused.calls.filter((c) => c[0] === 'release'), [['release', 'refused']]);
  assert.equal(o.refused.handed.length, 0);
  assert.match(o.refused.said.join('\n'), /REFUSED/);
  // the key handed over and the next program not there: final (4, which the unit does not restart), never released again
  assert.equal(o.nonext.rc, 4);
  assert.deepEqual(o.nonext.calls.filter((c) => c[0] === 'release'), [['release', 'ok']]);
  assert.equal(o.nonext.handed.length, 1);
  assert.match(o.nonext.said.join('\n'), /the next program did not start .*FileNotFoundError/);
});

test('launcher hand-over: the key through descriptor 3 into the next program; the room\'s check opens a state made outside the room with the public half alone', { skip: NO_CRYPTOGRAPHY }, () => {
  const dir = tmpdir('room-open-');
  const room = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pub = path.join(dir, 'room.pem'); fs.writeFileSync(pub, room.publicKey.export({ type: 'spki', format: 'pem' }));
  const state = path.join(dir, 'state');
  const spec = `skr:kv-room-test/room-key/${VER}`;
  const made = spawnSync(process.execPath, [path.join(RD, 'check', 'test-state.js'), state, spec, pub, '3'], { encoding: 'utf8', timeout: 120000 });
  assert.equal(made.status, 0, made.stderr);
  const wids = made.stdout.trim().split('\n').map((l) => l.split('\t'));
  assert.equal(wids.length, 3);
  // (the service key of the local copies is thrown away: only the room's copy opens these now)
  const roomFp = sha(room.publicKey.export({ type: 'spki', format: 'der' })).toString('hex').slice(0, 16);
  for (const w of wids) assert.equal(w[2], `room half ${roomFp}`);
  const handOver = (key, kid = KID) => spawnSync('python3', ['-I', '-B', '-c', `${LOAD}
from cryptography.hazmat.primitives import serialization
k = serialization.load_pem_private_key(sys.stdin.read().encode(), None)
der = bytearray(k.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
fr = L.frame(sys.argv[2], der)
env = {'PATH': '/usr/bin:/bin', 'DESK_DATA_MASTER': '${spec}', 'DESK_ROOM_KEY_FD': '3', 'DESK_HOME': sys.argv[3], 'BBROOM_DATAKEYS': sys.argv[4]}
L.hand_over(fr, [sys.argv[5], sys.argv[6]], env, None)`, LAUNCH, kid, state, path.join(ROOT, 'lib', 'datakeys.js'), process.execPath, path.join(RD, 'check', 'room-open.js')],
  { input: key.export({ type: 'pkcs8', format: 'pem' }), encoding: 'utf8', timeout: 120000 });
  const ok = handOver(room.privateKey);
  assert.equal(ok.status, 0, ok.stdout + ok.stderr);
  assert.match(ok.stdout, new RegExp(`bbroom-open: master ${KID.replace(/[.]/g, '\\.')}, public half ${roomFp}`));
  // (the copies were added outside: no mark of the room on them yet; the check opens them read only and says so)
  for (const w of wids) assert.match(ok.stdout, new RegExp(`${w[0]}: key opened \\(${w[1]}\\), no mark of the room \\(added outside: taken once confirmed\\), sealed files 1 opened\\n`));
  assert.match(ok.stdout, /keys: 3 opened \(0 with the room's mark\), 0 without a key, 0 did not open; sealed files: 3 opened, 0 did not/);
  for (const w of wids) assert.equal(JSON.parse(fs.readFileSync(path.join(state, 'ws', w[0], 'datakey.json'), 'utf8')).wrap.some((x) => x.mark), false, 'the check writes no mark');
  // another key under the same name opens nothing; a key released for another version is no master here at all
  const wrong = handOver(crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey);
  assert.equal(wrong.status, 2, wrong.stdout + wrong.stderr);
  assert.match(wrong.stdout, /keys: 0 opened \(0 with the room's mark\), 0 without a key, 3 did not open/);
  const otherVer = handOver(room.privateKey, KID.replace(VER, 'e'.repeat(32)));
  assert.equal(otherVer.status, 3, otherVer.stdout + otherVer.stderr);
  assert.match(otherVer.stdout, /no room key here \(skr, opens false\)/);
  // nothing but the console and descriptor 3 goes on into the next program: a descriptor the attestation client left
  // open (one made inheritable on purpose here) is closed at the hand-over
  const fds = spawnSync('python3', ['-I', '-B', '-c', `${LOAD}
fd = L.os.open('/dev/null', L.os.O_RDONLY)
L.os.dup2(fd, 9, inheritable=True)
L.hand_over(bytearray(b'frame'), ['/bin/sh', '-c', 'for f in 3 9; do if [ -e /proc/self/fd/$f ]; then echo open $f; else echo closed $f; fi; done'], {'PATH': '/usr/bin:/bin'}, None)`, LAUNCH], { encoding: 'utf8', timeout: 30000 });
  assert.equal(fds.status, 0, fds.stderr);
  assert.equal(fds.stdout, 'open 3\nclosed 9\n');
});

test('launcher: room.json must name everything, and the frame refuses what is not a key', { skip: NO_CRYPTOGRAPHY }, () => {
  const dir = tmpdir('room-conf-');
  const full = { variant: 'prod', maa: 'https://x.sec.attest.azure.net', vault: 'kv', key: 'k', version: VER, user: 'bb', next: ['/bin/true'] };
  const cases = { full, noUser: { ...full, user: undefined }, nextString: { ...full, next: '/bin/true' }, nextEmpty: { ...full, next: [] } };
  for (const [n, c] of Object.entries(cases)) fs.writeFileSync(path.join(dir, `${n}.json`), JSON.stringify(c));
  const r = py(['-c', `${LOAD}
out = {}
for n in ['full', 'noUser', 'nextString', 'nextEmpty']:
    try:
        c = L.config(sys.argv[2] + '/' + n + '.json'); out[n] = ['ok', L.kid_of(c), L.master_of(c)]
    except ValueError as e:
        out[n] = ['bad', str(e)]
n0 = 'bbroom-00ff'
out['nonce'] = [L.nonce_in({'x-ms-runtime': {'client-payload': {'nonce': n0}}}, n0),
                L.nonce_in({'x-ms-runtime': {'client-payload': {'nonce': base64.b64encode(n0.encode()).decode()}}}, n0),
                L.nonce_in({'x-ms-runtime': {'client-payload': {'nonce': 'bbroom-11ee'}}}, n0),
                L.nonce_in({'x-ms-runtime': {}}, n0), L.nonce_in({}, n0)]
for n, kid, size in [('short', 'k', 10), ('big', 'k', 20000), ('nokid', '', 100), ('fine', 'k', 100)]:
    try:
        out[n] = ['ok', len(L.frame(kid, bytes(size)))]
    except ValueError as e:
        out[n] = ['bad', str(e)]
print(json.dumps(out))`, LAUNCH, dir]);
  assert.equal(r.status, 0, r.stderr);
  const o = JSON.parse(r.stdout);
  assert.deepEqual(o.full, ['ok', `https://kv.vault.azure.net/keys/k/${VER}`, `skr:kv/k/${VER}`]);
  assert.deepEqual(o.noUser, ['bad', 'room.json has no user']);
  assert.equal(o.nextString[0], 'bad'); assert.equal(o.nextEmpty[0], 'bad');
  assert.equal(o.short[0], 'bad'); assert.equal(o.big[0], 'bad'); assert.equal(o.nokid[0], 'bad');
  assert.deepEqual(o.fine, ['ok', 8 + 2 + 1 + 4 + 100]);
  assert.deepEqual(o.nonce, [true, true, false, false, false], 'the token carries this attestation\'s own nonce');
});

// ── /init ─────────────────────────────────────────────────────────────────────────────────────────────
const CC = ['cc', 'gcc'].find((c) => spawnSync(c, ['--version'], { encoding: 'utf8' }).status === 0);

test('/init: exactly one bbroom.verity= of <64 hex>,<64 hex>,<blocks>; a partition known by its name and its numbers', { skip: CC ? false : 'no C compiler here (the build has one)' }, () => {
  const dir = tmpdir('room-init-');
  const bin = path.join(dir, 'init-test');
  const c = spawnSync(CC, ['-DBBROOM_TEST', '-std=gnu11', '-Wall', '-Wextra', '-Werror', '-O1', '-o', bin, path.join(RD, 'init', 'init.c')], { encoding: 'utf8' });
  assert.equal(c.status, 0, c.stderr);
  const run = (...a) => spawnSync(bin, a, { encoding: 'utf8' });
  const v = `bbroom.verity=${H1},${H2},77`;
  const ok = run('verity', `console=ttyS0 panic=30 ${v} bbroom.variant=prod`);
  assert.equal(ok.status, 0); assert.equal(ok.stdout, `${H1} ${H2} 77\n`);
  assert.equal(run('verity', `${v}\n`).stdout, `${H1} ${H2} 77\n`);
  assert.equal(run('verity', `bbroom.verity=${H1},${H2},4294967296`).status, 0, 'up to 2^32 blocks');
  for (const bad of [
    'console=ttyS0', `${v} ${v}`, `${v} bbroom.verity=${H2},${H1},77`,
    `bbroom.verity=${H1.toUpperCase()},${H2},77`, `bbroom.verity=${H1.slice(1)},${H2},77`, `bbroom.verity=${H1},${H2}0,77`,
    `bbroom.verity=${H1},${H2},0`, `bbroom.verity=${H1},${H2},4294967297`, `bbroom.verity=${H1},${H2},`, `bbroom.verity=${H1},${H2},7x`,
    `bbroom.verity=${H1},${H2},-1`, `bbroom.verity=${H1},${H2}`, `bbroom.verity=${H1}`, 'bbroom.verity=', `bbroom.verity=${H1},${H2},1234567890123`,
  ]) {
    const r = run('verity', bad);
    assert.equal(r.status, 1, bad); assert.equal(r.stdout, 'refused\n');
  }
  // (a longer parameter that only starts the same is not it)
  assert.equal(run('verity', `xbbroom.verity=${H1},${H2},77 ${v}`).stdout, `${H1} ${H2} 77\n`);
  const ue = 'MAJOR=8\nMINOR=2\nDEVNAME=sda2\nDEVTYPE=partition\nPARTN=2\nPARTNAME=bbroom-root\n';
  assert.equal(run('uevent', 'bbroom-root', ue).stdout, '8:2\n');
  assert.equal(run('uevent', 'bbroom-hash', ue).status, 1);
  assert.equal(run('uevent', 'bbroom-roo', ue).status, 1, 'a name that is a part of another');
  assert.equal(run('uevent', 'bbroom-root', ue.replace('PARTNAME=bbroom-root', 'PARTNAME=bbroom-rootx')).status, 1);
  assert.equal(run('uevent', 'bbroom-root', ue.replace('MINOR=2\n', '')).status, 1, 'no minor number');
  assert.equal(run('uevent', 'bbroom-root', 'PARTNAME=bbroom-root\nMAJOR=259\nMINOR=1').stdout, '259:1\n');
});

// ── what is not in the image ──────────────────────────────────────────────────────────────────────────
test('the image: no way in after boot (no ssh, no agent, no cloud-init, no getty); the debug variant\'s console stays out of prod', () => {
  const pkgs = fs.readFileSync(path.join(RD, 'packages.txt'), 'utf8').split('\n').map((l) => l.replace(/#.*/, '').trim()).filter(Boolean);
  for (const p of pkgs) assert.doesNotMatch(p, /ssh|walinux|waagent|cloud-init|getty|login|sudo|azure-vm-utils|qemu-guest/, p);
  const inside = fs.readFileSync(path.join(RD, 'inside.sh'), 'utf8');
  for (const u of ['getty@.service', 'serial-getty@.service', 'debug-shell.service', 'emergency.service', 'rescue.service',
    'systemd-tpm2-setup.service', 'motd-news.timer', 'systemd-logind.service']) assert.ok(inside.includes(u), `${u} is masked`);
  assert.match(pkgs.join(' '), /libstdc\+\+6/, 'Node\'s C++ runtime (the first boot showed it missing)');
  assert.match(inside, /rootfs-debug/);
  // the prod tree has no autologin; only the debug overlay does
  const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
  const code = (f) => fs.readFileSync(f, 'utf8').split('\n').filter((l) => !/^\s*#/.test(l)).join('\n');
  for (const f of walk(path.join(RD, 'rootfs'))) assert.doesNotMatch(code(f), /autologin|PermitRootLogin|sshd|getty/, f);
  assert.ok(walk(path.join(RD, 'rootfs-debug')).some((f) => /autologin/.test(fs.readFileSync(f, 'utf8'))));
  const unit = fs.readFileSync(path.join(RD, 'rootfs', 'etc', 'systemd', 'system', 'bbroom-launch.service'), 'utf8');
  assert.match(unit, /^KillMode=control-group$/m, 'the product the supervisor runs never outlives it');
  assert.match(unit, /^RestartPreventExitStatus=2 3 4$/m, 'a refusal, keys that do not open, or a next program that does not start, is not tried again (the key is not released again for nothing)');
  // a root reused with --rootfs goes in only as what it was made as, checked before anything of the image is made
  const image = inside.slice(inside.indexOf('\nimage() {'));
  const rc = image.search(/^  python3 -I "\$ROOM\/image\.py" root-check --root "\$R" --config "\$W\/config\.json" --variant "\$V" --debug-files "\$ROOM\/rootfs-debug"$/m);
  assert.ok(rc > 0 && rc < image.indexOf('mksquashfs'), 'root-check runs on the root, before the squashfs');
  // the builder's mounts never show on the build host (its own devpts on dev/pts)
  assert.match(fs.readFileSync(path.join(RD, 'build.sh'), 'utf8'), /^bind\(\) \{ mount --bind "\$1" "\$2"; MOUNTS=\("\$2" "\$\{MOUNTS\[@\]\}"\); mount --make-private "\$2";/m);
  // the attestation provider's own policy: it only denies and adds claims of ours; what the release policy names is Azure's
  const maa = fs.readFileSync(path.join(RD, 'attestation-policy.txt'), 'utf8');
  assert.doesNotMatch(maa, /issue\(type="x-ms-/);
  assert.match(maa, /^authorizationrules$/m);
  // what the room needs after /init allows no module is checked to be built into the kernel, every build
  assert.match(fs.readFileSync(path.join(RD, 'inside.sh'), 'utf8'), /^kernel_config$/m);
  assert.match(unit, /^ExecStart=\/usr\/lib\/bbroom\/launch$/m);
  // the stub: the image's cmdline alone (not the boot entry's, not SMBIOS's), and no add-on from the ESP
  const patch = fs.readFileSync(path.join(RD, 'stub', 'bbroom-stub.patch'), 'utf8');
  assert.match(patch, /^\+        if \(have_cmdline \|\| \(secure_boot_enabled\(\) && is_confidential_vm\(\)\)\)$/m);
  assert.match(patch, /^-        if \(!is_confidential_vm\(\)\) \{\n(\+.*\n)*\+        if \(false\) \{$/m);
  assert.match(patch, /^\+        if \(true \|\| !loaded_image->DeviceHandle\)$/m);
  // the cmdline's lockdown and module signatures stay in every variant (image.py BASE)
  assert.match(fs.readFileSync(IMAGE, 'utf8'), /'lockdown=integrity', 'module\.sig_enforce=1'/);
});

test('the image: its modes are the tree\'s, never the builder\'s umask or the checkout\'s (GitHub review of #843)', () => {
  const inside = fs.readFileSync(path.join(RD, 'inside.sh'), 'utf8');
  const build = fs.readFileSync(path.join(RD, 'build.sh'), 'utf8');
  // both scripts set it before they make anything
  for (const [name, src] of [['inside.sh', inside], ['build.sh', build]]) {
    const at = src.search(/^umask 022$/m);
    assert.ok(at > 0 && at < src.search(/^\s*(mkdir|install|cp|tar|mmdebstrap)\b/m), `${name}: umask 022 first`);
  }
  // what is kept in the work folder between builds goes in with modes of its own
  assert.match(inside, /^ {2}chmod -R u=rwX,go=rX "\$R\/usr\/lib\/bbroom\/cvm-attestation"$/m);
  const initrd = inside.slice(inside.indexOf('# the initrd:'));
  const ch = initrd.search(/^ {2}chmod -R u=rwX,go=rX "\$W\/initrd"$/m);
  assert.ok(ch > 0 && ch < initrd.indexOf('| cpio '), 'the initrd\'s modes, before cpio');
  // our files, run as inside.sh runs them: a checkout made under umask 077 onto a root whose folders the packages made
  const lines = inside.split('\n').filter((l) => /tar -C "\$ROOM\/rootfs(-debug)?" .*\| tar -C "\$R" /.test(l));
  assert.equal(lines.length, 2, 'rootfs/ and rootfs-debug/');
  const d = tmpdir('room-modes-');
  const ROOM = path.join(d, 'room'); const R = path.join(d, 'root');
  fs.cpSync(path.join(RD, 'rootfs'), path.join(ROOM, 'rootfs'), { recursive: true });
  fs.cpSync(path.join(RD, 'rootfs-debug'), path.join(ROOM, 'rootfs-debug'), { recursive: true });
  const walk = (x) => [x, ...(fs.statSync(x).isDirectory() ? fs.readdirSync(x).flatMap((e) => walk(path.join(x, e))) : [])];
  for (const f of walk(ROOM)) fs.chmodSync(f, fs.statSync(f).isDirectory() ? 0o700 : (fs.statSync(f).mode & 0o111 ? 0o700 : 0o600));
  for (const x of ['etc/systemd/system', 'usr/lib']) fs.mkdirSync(path.join(R, x), { recursive: true });
  for (const x of ['etc/systemd/system', 'etc/systemd', 'usr/lib', 'usr']) fs.chmodSync(path.join(R, x), 0o755);
  fs.chmodSync(R, 0o711); fs.chmodSync(path.join(R, 'etc'), 0o751);
  // (as root, tar keeps the archive's modes: -p is its default there, not for anybody else)
  const script = ['umask 077', 'VARIANT=debug', ...lines.map((l) => l.trim().replace(/ -xf -/g, ' -p -xf -'))].join('\n');
  const r = spawnSync('bash', ['-c', script], { env: { ...process.env, ROOM, R }, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  const mode = (x) => (fs.statSync(path.join(R, x)).mode & 0o7777).toString(8);
  assert.deepEqual([mode('.'), mode('etc'), mode('usr')], ['711', '751', '755'], 'the folders the root had keep their modes');
  assert.deepEqual([mode('usr/lib/bbroom'), mode('usr/lib/bbroom/launch'), mode('etc/systemd/system/bbroom-launch.service')], ['755', '755', '644']);
  for (const f of walk(R).filter((x) => x !== R)) assert.equal(fs.statSync(f).mode & 0o022, 0, `${f} is not writable by others`);
  for (const f of walk(R).filter((x) => x !== R && x !== path.join(R, 'etc') && fs.statSync(x).isDirectory())) assert.equal(mode(path.relative(R, f)), '755', f);
});

test('the image: the runner and the supervisor are in the root, and what they trust when the config names it, a file of ops/room and nothing else', () => {
  const inside = fs.readFileSync(path.join(RD, 'inside.sh'), 'utf8');
  for (const f of ['runner.js', 'serve.js']) assert.match(inside, new RegExp(`^ {2}install -D -m 0644 "\\$ROOM/runner/${f.replace('.', '\\.')}" "\\$R/usr/lib/bbroom/runner/${f.replace('.', '\\.')}"$`, 'm'));
  const from = inside.indexOf('  local trust\n'); const to = inside.indexOf('  esac\n', from);
  assert.ok(from > 0 && to > from);
  const block = inside.slice(from, to + '  esac\n'.length);
  const d = tmpdir('room-trust-');
  const ROOM = path.join(d, 'room'); const R = path.join(d, 'root'); const W = path.join(d, 'w');
  for (const x of [path.join(ROOM, 'config'), path.join(R, 'usr/lib/bbroom'), W]) fs.mkdirSync(x, { recursive: true });
  fs.writeFileSync(path.join(ROOM, 'config', 'trust-prod.json'), '{"made":"up"}\n');
  fs.writeFileSync(path.join(d, 'outside.json'), '{}');
  const run = (config) => {
    fs.rmSync(path.join(R, 'usr/lib/bbroom/trust.json'), { force: true });
    fs.writeFileSync(path.join(W, 'config.json'), JSON.stringify(config));
    return spawnSync('bash', ['-c', `set -Eeuo pipefail\nf() {\n${block}}\nf`], { env: { ...process.env, ROOM, R, W }, encoding: 'utf8' });
  };
  const none = run({ user: 'bb' });
  assert.equal(none.status, 0, none.stderr); assert.ok(!fs.existsSync(path.join(R, 'usr/lib/bbroom/trust.json')), 'no trust named: none in the root');
  const named = run({ trust: 'config/trust-prod.json' });
  assert.equal(named.status, 0, named.stderr);
  assert.equal(fs.readFileSync(path.join(R, 'usr/lib/bbroom/trust.json'), 'utf8'), '{"made":"up"}\n');
  assert.equal(fs.statSync(path.join(R, 'usr/lib/bbroom/trust.json')).mode & 0o777, 0o644);
  for (const bad of ['../outside.json', path.join(d, 'outside.json'), ['config/trust-prod.json'], 7]) {
    const r = run({ trust: bad });
    assert.equal(r.status, 1, JSON.stringify(bad)); assert.match(r.stdout, /the config's trust is a file of ops\/room/);
    assert.ok(!fs.existsSync(path.join(R, 'usr/lib/bbroom/trust.json')));
  }
});

test('the image: nothing of the machine that builds stays in the root (its resolver, its name, its caches, its logs)', () => {
  // (15.12.2026: two machines built the same tree into two roots: systemd-resolved's postinst kept the build machine's
  // resolv.conf, with its own search domain, as /etc/.resolv.conf.systemd-resolved.bak, and PCR 4 differed by it)
  const inside = fs.readFileSync(path.join(RD, 'inside.sh'), 'utf8');
  const from = inside.indexOf('  : > "$R/etc/machine-id"\n'); const to = inside.indexOf('-exec rm -rf {} +\n', from);
  assert.ok(from > 0 && to > from);
  const block = inside.slice(from, to + '-exec rm -rf {} +\n'.length);
  const R = tmpdir('room-clean-');
  const put = (rel, text) => { fs.mkdirSync(path.dirname(path.join(R, rel)), { recursive: true }); fs.writeFileSync(path.join(R, rel), text); };
  const host = 'search build-machine-1.internal.cloudapp.net\nnameserver 127.0.0.53\n';
  put('etc/resolv.conf', host); put('etc/.resolv.conf.systemd-resolved.bak', host); put('etc/hostname', 'build-machine-1\n');
  put('etc/machine-id', '0123456789abcdef0123456789abcdef\n'); put('etc/passwd-', 'old'); put('etc/.pwd.lock', '');
  put('var/log/apt/history.log', 'Start-Date: today'); put('var/cache/ldconfig/aux-cache', 'x'); put('var/lib/apt/lists/a_Packages', 'x');
  put('usr/lib/python3/dist-packages/m/__pycache__/m.cpython-312.pyc', 'x'); put('etc/keep.conf', 'kept\n');
  const r = spawnSync('bash', ['-c', `set -Eeuo pipefail\nf() {\n${block}}\nf`], { env: { ...process.env, R }, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(fs.readFileSync(path.join(R, 'etc/machine-id'), 'utf8'), '');
  assert.equal(fs.readFileSync(path.join(R, 'etc/hostname'), 'utf8'), 'bbroom\n');
  assert.equal(fs.readlinkSync(path.join(R, 'etc/resolv.conf')), '../run/systemd/resolve/stub-resolv.conf');
  for (const gone of ['etc/.resolv.conf.systemd-resolved.bak', 'etc/passwd-', 'etc/.pwd.lock', 'var/log/apt/history.log', 'var/cache/ldconfig/aux-cache',
    'var/lib/apt/lists/a_Packages', 'usr/lib/python3/dist-packages/m/__pycache__']) assert.ok(!fs.existsSync(path.join(R, gone)), `${gone} is gone`);
  assert.equal(fs.readFileSync(path.join(R, 'etc/keep.conf'), 'utf8'), 'kept\n');
  const left = [];
  const walk = (d) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else if (e.isFile()) left.push(p); } };
  walk(R);
  for (const f of left) assert.doesNotMatch(fs.readFileSync(f, 'utf8'), /build-machine-1/, `${path.relative(R, f)} keeps the build machine's name`);
});
