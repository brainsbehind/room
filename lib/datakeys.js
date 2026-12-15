'use strict';
/**
 * A project's own data key (09.12.2026), part A2 of step 3 «Сейф проєкту і чесний журнал» of our access plan: every
 * project has a data key of its own; the master key is in Key Vault (HSM) and never leaves it.
 *
 * Every project gets a random key of its own (32 bytes), its data key. It never lies on a disk as it is: only copies of
 * it wrapped by a master key are kept, in ws/<id>/datakey.json. The master key is one of two:
 *
 *   local  derived (HKDF-SHA256) from the service's key at rest (lib/store.js, BB-99: a systemd credential, which the
 *          TPM of this machine seals). What there is today: a copy of the disk or of a backup without that key opens
 *          no data key.
 *   kv     an RSA key of Azure Key Vault (RSA-HSM, made not to be exported). It never leaves the vault: the server
 *          asks the vault to wrap and to unwrap through the machine's own identity, and the vault writes each of those
 *          in a journal of its own, outside this server (Key Vault's AuditEvent diagnostic setting, on since
 *          10.12.2026; checked: a KeyWrap and a KeyUnwrap of the production server's identity came in about 4
 *          minutes).
 *
 *   skr    the room's key (step 5 «Запечатана кімната», 11.12.2026): an RSA key of Key Vault (RSA-HSM,
 *          exportable only through Secure Key Release) that the vault releases only to the room, a
 *          confidential VM whose attested PCR 4 is our image's. In the room the launcher (ops/room) attests, has the key
 *          released and unwrapped in the vTPM, and hands it to the product through a pipe (DESK_ROOM_KEY_FD): it lives in
 *          this process's memory only, never on a disk, in an env or in an argument. A copy under it is RSA-OAEP
 *          (SHA-256) under the key's public half with the project in the OAEP label: wrapping needs the public half alone
 *          (a copy is added outside the room too, `rewrap`), opening needs the released key (only the room opens). The
 *          vault's own unwrapkey has no label, so it cannot open a copy either, whoever may ask it. A copy the room makes
 *          bears the room's mark (an HMAC under a key derived from the released key); the room opens only a marked one.
 *          A copy added outside bears none (anybody with the public half and the key file could add one): the room
 *          takes it once, when the vault's copy of the same project opens into the same key (DESK_DATA_CONFIRM, for
 *          the move), and marks it then.
 *
 * DESK_DATA_MASTER names it: `local` (the default when the service has a key), `kv:<vault>/<key>` (the vault's short
 * name and the key's name) or `skr:<vault>/<key>/<version>` (the room's key, its version named: the released key is
 * that one version). A project's file may hold copies under several: a move to another master wraps the same data key
 * under the new master too (`rewrap`), and the data wrapped by it is never touched. The copy under the old master goes
 * only when somebody says so (`drop`), and only where what stays opens.
 *
 * What the data key seals: files, through seal/open below (a header «\0BBDATA1», AES-256-GCM, the project and the file's
 * name sealed in, so a sealed file put into another project or under another name does not open). Part A3 puts the
 * page files (lib/pagefiles.js) and the meetings (lib/meetseal.js, lib/meetmedia.js) under it.
 *
 * A record of a meeting (its sound: hundreds of megabytes, and a player asks for it by Range) is sealed in segments
 * instead of whole (09.12.2026, A3, its second part), so a part of it opens without the rest:
 *
 *   header    «\0BBDATA2» (8) · version 1 (1) · the segment's size, u32 big-endian (4) · a random base nonce (12)
 *   segments  each: the segment's bytes sealed by AES-256-GCM (as long as they are) · its tag (16)
 *
 * A segment holds `seg` bytes of the file (64 KiB), the last one 1 to `seg` (0 only when the whole file is empty). The
 * nonce of segment i is the base nonce with its last eight bytes, read as a big-endian number, plus i. Sealed in with
 * each segment (its AAD): the header, i (u64), whether it is the last (1 byte), the project and the file's name. So a
 * segment moved to another place, another file's segment, another project or name, a changed byte, and a file cut
 * short (its last segment then is not the one sealed as the last) all fail to open. The plain size is told from the
 * size on the disk and the header alone (`recordInfo`); a reader of a range opens only the segments it needs, and the
 * last one each time it opens a file, so a cut file is refused at any range.
 *
 *   recordInfo(file)    -> { sealed, size, disk, seg } from the header and the size on the disk; null when not a file
 *   (in createDataKeys) sealer(wid, name), sealInto(wid, name, from, to), openRecord(wid, name, file)
 *
 * What is never done: a data key is never made anew for a project whose file exists and does not open (no master,
 * another master, a damaged copy). That is an error the caller sees: a new key there would lock every sealed file of
 * that project for good.
 *
 *   createDataKeys({ home, serviceKey, master, fetchImpl, clock, log, confirm, unmarked })
 *     -> { master: { kind, kid, opens }, ensure(wid), key(wid), has(wid), rewrap(wid, { dry }), drop(wid, kind, { dry }),
 *          take(wid, { dry }), marked(wid)   (in the room: the room's mark on its copies, below), seal(wid, name, buf),
 *          open(wid, name, buf), forget(wid), loaded(wid), warm(wid), sealNow(wid, name, buf), openNow(wid, name, buf),
 *          sealer(wid, name, o), sealInto(wid, name, from, to, o), openRecord(wid, name, file),
 *          subkeyNow(wid, info), subkey(wid, info) }   (a key derived from the data key for one purpose: HKDF, below)
 *   isSealedData(buf), isSealedAny(buf), hasRecordMark(head), recordInfo(file), plainRecord(file)
 *   roomStart({ env }), inRoom(env)   (in the room the product starts only with the room's key open: below)
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { Transform, Readable } = require('node:stream');
const { pipeline } = require('node:stream/promises');

const FILE = 'datakey.json';
// (eight bytes that begin with NUL: a text never starts so, nor a picture, a video, a PDF or an archive; «BBD1», four
// letters a plain file may well begin with, was the pre-PR review's note)
const MAGIC = Buffer.from('\u0000BBDATA1', 'latin1');
const IV = 12; const TAG = 16;
const HEAD = MAGIC.length + IV + TAG;
const HKDF_SALT = Buffer.from('brains-behind data keys');
const HKDF_INFO = Buffer.from('bb data keys v1');

class DataKeyError extends Error { constructor(msg) { super(msg); this.code = 'EDATAKEY'; } }

const kidOf = (key) => crypto.createHash('sha256').update(key).digest('hex').slice(0, 8);
const b64u = (buf) => Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => Buffer.from(String(s || '').replace(/-/g, '+').replace(/_/g, '/'), 'base64');
const WID = /^w-[0-9a-f]{6,20}$/;
// (a file's name as the product keeps it, any language, spaces too; never a step up, a NUL or a control character)
const okName = (n) => typeof n === 'string' && n.length >= 1 && n.length <= 500 && !/[\u0000-\u001f\u007f]/.test(n) && !n.split('/').includes('..');

/** A file of the product sealed by a data key? */
function isSealedData(buf) { return Buffer.isBuffer(buf) && buf.length >= HEAD && buf.subarray(0, MAGIC.length).equals(MAGIC); }
/** Do these first bytes of a file carry the mark? (a look at the start of a file on the disk, without reading it all) */
function hasSealMark(head) { return Buffer.isBuffer(head) && head.length >= MAGIC.length && head.subarray(0, MAGIC.length).equals(MAGIC); }

// ── a record sealed in segments (09.12.2026, part A3, its second part: the records of meetings) ─────────────────────
const MAGIC2 = Buffer.from('\u0000BBDATA2', 'latin1');
const SEG_V = 1;
const SEG = 64 * 1024;
const SEG_MIN = 16; const SEG_MAX = 16 * 1024 * 1024;
const SEG_HEAD = MAGIC2.length + 1 + 4 + IV;
/** Do these first bytes of a file carry the mark of a record sealed in segments? */
function hasRecordMark(head) { return Buffer.isBuffer(head) && head.length >= MAGIC2.length && head.subarray(0, MAGIC2.length).equals(MAGIC2); }
/** Sealed by a data key, whole or in segments? (a reader that opens both says what it has by this) */
function isSealedAny(buf) { return isSealedData(buf) || hasRecordMark(buf); }
function segHeader(seg, base) {
  const h = Buffer.alloc(SEG_HEAD);
  MAGIC2.copy(h, 0); h[MAGIC2.length] = SEG_V; h.writeUInt32BE(seg, MAGIC2.length + 1); base.copy(h, MAGIC2.length + 5);
  return h;
}
/** The header of a record: { seg, base, head } or null when it is not one this code reads. */
function segHeaderOf(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < SEG_HEAD || !hasRecordMark(buf) || buf[MAGIC2.length] !== SEG_V) return null;
  const seg = buf.readUInt32BE(MAGIC2.length + 1);
  if (seg < SEG_MIN || seg > SEG_MAX) return null;
  return { seg, base: Buffer.from(buf.subarray(MAGIC2.length + 5, SEG_HEAD)), head: Buffer.from(buf.subarray(0, SEG_HEAD)) };
}
/**
 * How a record of `disk` bytes on the disk lies: { n segments, size of the plain file }, or null when no record the
 * writer makes is that long (a file cut inside a tag, or an empty last segment after a full one).
 */
function segLayout(disk, seg) {
  const body = disk - SEG_HEAD;
  if (!Number.isSafeInteger(body) || body < TAG) return null;
  const n = Math.ceil(body / (seg + TAG));
  const last = body - (n - 1) * (seg + TAG) - TAG;
  if (last < 0 || last > seg || (last === 0 && n !== 1)) return null;
  return { n, size: (n - 1) * seg + last };
}
const U64 = (1n << 64n) - 1n;
function segNonce(base, i) {
  const iv = Buffer.from(base);
  iv.writeBigUInt64BE((base.readBigUInt64BE(4) + BigInt(i)) & U64, 4);
  return iv;
}
function segAad(head, i, last, what) {
  const x = Buffer.alloc(9); x.writeBigUInt64BE(BigInt(i), 0); x[8] = last ? 1 : 0;
  return Buffer.concat([head, x, what]);
}
function sealSeg(dek, h, i, last, what, plain) {
  const c = crypto.createCipheriv('aes-256-gcm', dek, segNonce(h.base, i), { authTagLength: TAG });
  c.setAAD(segAad(h.head, i, last, what));
  return Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
}
function openSeg(dek, h, i, last, what, sealed, wid) {
  if (sealed.length < TAG) throw new DataKeyError(`a sealed record of ${wid} is cut short`);
  try {
    const d = crypto.createDecipheriv('aes-256-gcm', dek, segNonce(h.base, i), { authTagLength: TAG });
    d.setAAD(segAad(h.head, i, last, what)); d.setAuthTag(sealed.subarray(sealed.length - TAG));
    return Buffer.concat([d.update(sealed.subarray(0, sealed.length - TAG)), d.final()]);
  } catch { throw new DataKeyError(`a sealed record of ${wid} does not open: it was changed, cut, put together from others, or it belongs to another project or name`); }
}
/**
 * What a file on the disk is, from its first bytes and its size alone (nothing else is read): { sealed, size, disk,
 * seg } (`size` the plain file's; -1 for a sealed record whose length no writer makes), or null when it is not a file.
 */
function recordInfo(file) {
  let st; try { st = fs.statSync(file); } catch { return null; }
  if (!st.isFile()) return null;
  const head = Buffer.alloc(SEG_HEAD); let got = 0;
  let fd = null; try { fd = fs.openSync(file, 'r'); got = fs.readSync(fd, head, 0, SEG_HEAD, 0); } catch { return null; } finally { if (fd !== null) try { fs.closeSync(fd); } catch { /* closed */ } }
  const b = head.subarray(0, got);
  if (hasRecordMark(b)) { const h = segHeaderOf(b); const l = h ? segLayout(st.size, h.seg) : null; return { sealed: 'record', size: l ? l.size : -1, disk: st.size, seg: h ? h.seg : 0 }; }
  if (hasSealMark(b)) return { sealed: 'whole', size: Math.max(0, st.size - HEAD), disk: st.size, seg: 0 };
  return { sealed: false, size: st.size, disk: st.size, seg: 0 };
}
/**
 * A plain record, as openRecord gives a sealed one: { sealed: false, size, stream(from, to), bytes() }. A file the
 * background sealed in its place after it was looked at (lib/meetmedia.js sealOld) is an error here, never its sealed
 * bytes given out as if they were the record: what is read is looked at again, by its own first bytes.
 */
const MOVED = 'the record was sealed meanwhile: ask for it again';
function plainRecord(file, size = null) {
  const n = size === null ? fs.statSync(file).size : size;
  async function* range(from, to) {
    if (to < from) return;
    const f = await fs.promises.open(file, 'r');
    try {
      const head = Buffer.alloc(MAGIC.length); const { bytesRead: got } = await f.read(head, 0, head.length, 0);
      if (hasRecordMark(head.subarray(0, got)) || hasSealMark(head.subarray(0, got))) throw new DataKeyError(MOVED);
      for (let at = from; at <= to;) {
        const b = Buffer.alloc(Math.min(SEG, to - at + 1)); const { bytesRead } = await f.read(b, 0, b.length, at);
        if (!bytesRead) break;
        yield b.subarray(0, bytesRead); at += bytesRead;
      }
    } finally { await f.close(); }
  }
  return { sealed: false, size: n,
    stream: (from = 0, to = n - 1) => Readable.from(range(Math.max(0, from), Math.min(to, n - 1)), { objectMode: false }),
    bytes: async () => { const b = await fs.promises.readFile(file); if (isSealedAny(b)) throw new DataKeyError(MOVED); return b; } };
}
/** The whole of a record sealed in segments, from its bytes: the plain bytes, or an error. */
function openSegBuf(dek, wid, what, buf) {
  const h = segHeaderOf(buf);
  const l = h ? segLayout(buf.length, h.seg) : null;
  if (!h || !l) throw new DataKeyError(`a sealed record of ${wid} is damaged or cut short`);
  const out = [];
  for (let i = 0; i < l.n; i++) {
    const at = SEG_HEAD + i * (h.seg + TAG); const len = (i === l.n - 1 ? l.size - i * h.seg : h.seg) + TAG;
    out.push(openSeg(dek, h, i, i === l.n - 1, what, buf.subarray(at, at + len), wid));
  }
  return Buffer.concat(out);
}
/** A stream that seals what flows through it in segments (the header first, the last segment at the end). */
function segSealer(dek, what, seg = SEG) {
  if (!Number.isInteger(seg) || seg < SEG_MIN || seg > SEG_MAX) throw new DataKeyError('a segment is 16 bytes to 16 MiB');
  const h0 = crypto.randomBytes(IV);
  const h = { seg, base: h0, head: segHeader(seg, h0) };
  let rest = Buffer.alloc(0); let i = 0; let headed = false;
  const head = (t) => { if (!headed) { headed = true; t.push(h.head); } };
  return new Transform({
    transform(chunk, enc, cb) {
      try {
        head(this);
        rest = rest.length ? Buffer.concat([rest, chunk]) : Buffer.from(chunk);
        // (a full segment goes out only when more follows it: the last one is sealed as the last at the end)
        while (rest.length > seg) { this.push(sealSeg(dek, h, i, false, what, rest.subarray(0, seg))); i += 1; rest = rest.subarray(seg); }
        cb();
      } catch (e) { cb(e); }
    },
    flush(cb) {
      try { head(this); this.push(sealSeg(dek, h, i, true, what, rest)); rest = Buffer.alloc(0); cb(); } catch (e) { cb(e); }
    },
  });
}

// ── the masters ─────────────────────────────────────────────────────────────────────────────────────────
/** The local master: a key derived from the service's key at rest, never the same bytes as it. */
function localMaster(serviceKey) {
  if (!Buffer.isBuffer(serviceKey) || serviceKey.length !== 32) throw new DataKeyError('the local master needs the service key (32 bytes)');
  const kek = Buffer.from(crypto.hkdfSync('sha256', serviceKey, HKDF_SALT, HKDF_INFO, 32));
  const kid = kidOf(kek);
  // (the local master opens at once: a reader that cannot wait, the store's read of a text, gets the key at its first
  // read, lib/meetseal.js)
  function unwrapSync(wid, w) {
    if (w.kid !== kid) throw new DataKeyError(`the data key of ${wid} is wrapped by local key ${w.kid}, the key here is ${kid}`);
    const iv = Buffer.from(String(w.iv || ''), 'base64'); const tag = Buffer.from(String(w.tag || ''), 'base64');
    if (iv.length !== IV || tag.length !== TAG) throw new DataKeyError(`the data key of ${wid} is damaged`);
    try {
      const d = crypto.createDecipheriv('aes-256-gcm', kek, iv, { authTagLength: TAG });
      d.setAAD(Buffer.from(`${wid}/datakey`, 'utf8')); d.setAuthTag(tag);
      return Buffer.concat([d.update(Buffer.from(String(w.data || ''), 'base64')), d.final()]);
    } catch { throw new DataKeyError(`the data key of ${wid} does not open with local key ${kid}: it was changed or belongs to another project`); }
  }
  return {
    kind: 'local', kid,
    async wrap(wid, dek) {
      const iv = crypto.randomBytes(IV);
      const c = crypto.createCipheriv('aes-256-gcm', kek, iv, { authTagLength: TAG });
      c.setAAD(Buffer.from(`${wid}/datakey`, 'utf8'));
      const data = Buffer.concat([c.update(dek), c.final()]);
      return { kind: 'local', kid, alg: 'A256GCM', iv: iv.toString('base64'), tag: c.getAuthTag().toString('base64'), data: data.toString('base64') };
    },
    async unwrap(wid, w) { return unwrapSync(wid, w); },
    unwrapSync,
  };
}

/** The machine's token for the vault (the instance metadata service), kept until five minutes before it ends. */
function vaultBearer({ fetchImpl = fetch, token = null, clock = () => Date.now() }) {
  let tok = null; // { value, until }
  return async function bearer() {
    if (token) return typeof token === 'function' ? token() : token;
    if (tok && clock() < tok.until) return tok.value;
    const r = await fetchImpl('http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fvault.azure.net', { headers: { Metadata: 'true' }, signal: AbortSignal.timeout(10000) });
    if (!r.ok) throw new DataKeyError(`the machine's identity gave no token for the vault (${r.status})`);
    const j = await r.json();
    const until = (Number(j.expires_on) * 1000 || clock() + 3600000) - 300000;
    tok = { value: String(j.access_token || ''), until };
    if (!tok.value) throw new DataKeyError('the machine\'s identity gave an empty token');
    return tok.value;
  };
}

/**
 * The vault's master: `vault` the short name of the Key Vault, `key` its key's name. The machine's identity gives the
 * token (the instance metadata service; `token` may be given instead, for a test). The key's version is the one the
 * vault calls current when a key is wrapped; a copy names its own version in `kid`, so an older version still unwraps
 * what it wrapped.
 */
function kvMaster({ vault, key, fetchImpl = fetch, token = null, clock = () => Date.now() }) {
  if (!/^[a-z0-9-]{3,24}$/i.test(String(vault || '')) || !/^[a-z0-9-]{1,127}$/i.test(String(key || ''))) throw new DataKeyError('the vault master needs a vault and a key name: kv:<vault>/<key>');
  const base = `https://${vault}.vault.azure.net`;
  const bearer = vaultBearer({ fetchImpl, token, clock });
  async function post(url, body) {
    const r = await fetchImpl(url, { method: 'POST', headers: { Authorization: `Bearer ${await bearer()}`, 'Content-Type': 'application/json' }, body: JSON.stringify(body), signal: AbortSignal.timeout(15000) });
    const text = await r.text();
    let j = null; try { j = JSON.parse(text); } catch { j = null; }
    // (the vault's answer names what is wrong; never a key or a token, which it does not echo)
    if (!r.ok) throw new DataKeyError(`the vault refused (${r.status}${j && j.error && j.error.code ? `: ${String(j.error.code).slice(0, 60)}` : ''})`);
    return j || {};
  }
  const own = (kid) => typeof kid === 'string' && kid.startsWith(`${base}/keys/${key}/`) && /^[0-9a-f]{32}$/i.test(kid.slice(`${base}/keys/${key}/`.length));
  return {
    kind: 'kv', kid: `${base}/keys/${key}`,
    async wrap(wid, dek) {
      const j = await post(`${base}/keys/${key}/wrapkey?api-version=7.4`, { alg: 'RSA-OAEP-256', value: b64u(dek) });
      if (!own(j.kid) || !j.value) throw new DataKeyError('the vault answered a wrap with no key version or no value');
      return { kind: 'kv', kid: j.kid, alg: 'RSA-OAEP-256', data: String(j.value) };
    },
    async unwrap(wid, w) {
      if (!own(w.kid)) throw new DataKeyError(`the data key of ${wid} is wrapped by another vault key`);
      const j = await post(`${w.kid}/unwrapkey?api-version=7.4`, { alg: w.alg || 'RSA-OAEP-256', value: String(w.data || '') });
      const dek = unb64u(j.value);
      if (dek.length !== 32) throw new DataKeyError(`the vault unwrapped the data key of ${wid} into ${dek.length} bytes, not 32`);
      return dek;
    },
  };
}

// ── the room's master (step 5 «Запечатана кімната», 11.12.2026) ───────────────────────────────────────────
const OAEP = crypto.constants.RSA_PKCS1_OAEP_PADDING;
// (the project in the OAEP label: a copy put into another project's file does not open there, and the vault's own
// unwrapkey, which takes no label, does not open it at all)
const roomLabel = (wid) => Buffer.from(`bb-room-datakey/${wid}`, 'utf8');
/** The first 16 hex of the SHA-256 of a public key's SubjectPublicKeyInfo: what a copy names, never a secret. */
const spkiFp = (pub) => crypto.createHash('sha256').update(pub.export({ type: 'spki', format: 'der' })).digest('hex').slice(0, 16);
function rsaOnly(k, what) {
  if (k.asymmetricKeyType !== 'rsa' || !(k.asymmetricKeyDetails && k.asymmetricKeyDetails.modulusLength >= 2048)) throw new DataKeyError(`${what}: an RSA key of 2048 bits or more`);
  return k;
}
/** A public key from a KeyObject, a PEM, or a JWK as the vault gives it (kty RSA or RSA-HSM, n, e). */
function publicOf(k) {
  let out;
  try {
    if (k instanceof crypto.KeyObject) out = k.type === 'public' ? k : crypto.createPublicKey(k);
    else if (k && typeof k === 'object' && !Buffer.isBuffer(k) && typeof k.n === 'string') out = crypto.createPublicKey({ key: { kty: 'RSA', n: k.n, e: k.e }, format: 'jwk' });
    else out = crypto.createPublicKey(k);
  } catch { throw new DataKeyError('the room key\'s public half: not a public key (PEM, or a JWK with n and e)'); }
  return rsaOnly(out, 'the room key\'s public half');
}

/**
 * The room's key handed over by the launcher (ops/room): read once from the pipe it left open (DESK_ROOM_KEY_FD) and
 * the pipe closed, the bytes read wiped, the key kept as a KeyObject in this process only. A file is refused: the key
 * never comes from a disk. What comes is one frame, so the read ends with the frame and never waits for the pipe's end:
 *
 *   «BBROOMK1» (8) · the length of kid, u16 big-endian · kid: the vault's id of the key released, with its version
 *   (ASCII) · the length of the key, u32 big-endian · the key: PKCS#8 DER
 *
 * The kid binds the key to the one version it was released as: a master of another version never takes it (a key of
 * the old version handed over while the product names the new one would wrap new copies under the wrong half).
 * -> { kid, key }; one read per process (a second master of the same fd gets the same).
 */
const ROOM_KEY_MAGIC = Buffer.from('BBROOMK1', 'latin1');
const ROOM_KID = /^https:\/\/[A-Za-z0-9-]{3,24}\.vault\.azure\.net\/keys\/[A-Za-z0-9-]{1,127}\/[0-9a-f]{32}$/;
/** The frame of a released key, as the launcher writes it (and a test). */
function roomKeyFrame(kid, key) {
  if (!ROOM_KID.test(String(kid || ''))) throw new DataKeyError('a released key\'s frame needs the kid of its version');
  const der = key instanceof crypto.KeyObject ? key.export({ type: 'pkcs8', format: 'der' }) : Buffer.from(key);
  const k = Buffer.from(kid, 'latin1'); const h = Buffer.alloc(2); h.writeUInt16BE(k.length); const l = Buffer.alloc(4); l.writeUInt32BE(der.length);
  return Buffer.concat([ROOM_KEY_MAGIC, h, k, l, der]);
}
const roomKeys = new Map();
function roomKeyFromFd(fd) {
  const n = Number(fd);
  if (!Number.isInteger(n) || n < 3 || n > 1023) throw new DataKeyError('DESK_ROOM_KEY_FD: the number of a pipe the launcher left open (3 or more)');
  if (roomKeys.has(n)) return roomKeys.get(n);
  let st; try { st = fs.fstatSync(n); } catch { throw new DataKeyError(`DESK_ROOM_KEY_FD: ${n} is not open in this process`); }
  if (!st.isFIFO() && !st.isSocket()) throw new DataKeyError(`DESK_ROOM_KEY_FD: ${n} is not a pipe (the room's key never comes from a file)`);
  let waits = 0; const got = [];
  // (exactly `len` bytes; a pipe left non-blocking is waited for a short while: the launcher wrote before it started us)
  const read = (len) => {
    const b = Buffer.alloc(len); let at = 0;
    while (at < len) {
      let r;
      try { r = fs.readSync(n, b, at, len - at, null); } catch (e) {
        if (e.code === 'EAGAIN' && waits++ < 500) { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10); continue; }
        throw new DataKeyError(`DESK_ROOM_KEY_FD: the launcher's frame did not come whole (${e.code || 'read failed'})`);
      }
      if (!r) throw new DataKeyError('DESK_ROOM_KEY_FD: the pipe ended inside the frame');
      at += r;
    }
    got.push(b);
    return b;
  };
  let kid; let der;
  try {
    if (!read(ROOM_KEY_MAGIC.length).equals(ROOM_KEY_MAGIC)) throw new DataKeyError('DESK_ROOM_KEY_FD: not a frame of a released key');
    const kl = read(2).readUInt16BE(0);
    if (kl < 1 || kl > 400) throw new DataKeyError('DESK_ROOM_KEY_FD: not a frame of a released key');
    kid = read(kl).toString('latin1');
    if (!ROOM_KID.test(kid)) throw new DataKeyError('DESK_ROOM_KEY_FD: the frame names no key version of a vault');
    const dl = read(4).readUInt32BE(0);
    if (dl < 64 || dl > 16384) throw new DataKeyError('DESK_ROOM_KEY_FD: not a frame of a released key');
    der = read(dl);
  } finally { try { fs.closeSync(n); } catch { /* closed */ } }
  let k;
  try { k = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' }); } catch { k = null; } finally { for (const b of got) b.fill(0); }
  if (!k) throw new DataKeyError('DESK_ROOM_KEY_FD: what came is not a private key (PKCS#8 DER)');
  rsaOnly(k, 'the room\'s key');
  const out = { kid, key: k };
  roomKeys.set(n, out);
  return out;
}

/**
 * The room's master: `vault` the Key Vault, `key` the room key's name, `version` its version (the released key is that
 * one). `privateKey`: the released key (in the room; a KeyObject, as roomKeyFromFd gives it). `publicKey`: its public
 * half where the private one is not (a PEM, a JWK or a KeyObject); without either it is asked of the vault (GET of the
 * key's version, the machine's token), which must call it exportable (a key the vault gives out only under a release
 * policy). With the private key the master wraps and opens (`opens`); without it, it only wraps.
 */
function skrMaster({ vault, key, version, privateKey = null, publicKey = null, fetchImpl = fetch, token = null, clock = () => Date.now() }) {
  if (!/^[a-z0-9-]{3,24}$/i.test(String(vault || '')) || !/^[a-z0-9-]{1,127}$/i.test(String(key || '')) || !/^[0-9a-f]{32}$/.test(String(version || ''))) throw new DataKeyError('the room master needs a vault, a key name and its version (32 small hex): skr:<vault>/<key>/<version>');
  const kid = `https://${vault}.vault.azure.net/keys/${key}/${version}`;
  let priv = null;
  if (privateKey) {
    try { priv = privateKey instanceof crypto.KeyObject ? privateKey : crypto.createPrivateKey(privateKey); } catch { throw new DataKeyError('the room\'s key: not a private key'); }
    if (priv.type !== 'private') throw new DataKeyError('the room\'s key: not a private key');
    rsaOnly(priv, 'the room\'s key');
  }
  let pub = priv ? crypto.createPublicKey(priv) : publicKey ? publicOf(publicKey) : null;
  // (a released key and a public half both given: they must be the one key, or the room would open none of the copies)
  if (priv && publicKey && spkiFp(publicOf(publicKey)) !== spkiFp(pub)) throw new DataKeyError('the released key is not the room key whose public half is named');
  const bearer = vaultBearer({ fetchImpl, token, clock });
  // (the room's mark on a copy it made or took: HMAC-SHA256 under a key derived from the released key itself, so only a
  // process that holds that key makes or checks one. The public half makes a copy, never a mark: a copy added outside,
  // by anybody who can write the project's key file, bears none, and the room does not take it alone; a finding of
  // GitHub's review of #839)
  // (derived from the private exponent itself, not from one encoding of the key: the same key gives the same mark key
  // however the vault, the launcher or a test wrote it down)
  const markKey = priv ? Buffer.from(crypto.hkdfSync('sha256', unb64u(priv.export({ format: 'jwk' }).d), Buffer.alloc(0), Buffer.from(`bb room copy v1|${kid}`, 'utf8'), 32)) : null;
  const markOf = (wid, w) => b64u(crypto.createHmac('sha256', markKey).update(`bb room copy v1|${wid}|${w.kid}|${w.fp}|${w.alg}|${w.data}`, 'utf8').digest());
  const marked = (wid, w) => {
    if (!markKey || typeof w.mark !== 'string') return false;
    const a = Buffer.from(w.mark, 'utf8'); const b = Buffer.from(markOf(wid, w), 'utf8');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  };
  let asking = null;
  async function publicHalf() {
    if (pub) return pub;
    if (!asking) {
      asking = (async () => {
        const r = await fetchImpl(`${kid}?api-version=7.4`, { headers: { Authorization: `Bearer ${await bearer()}` }, signal: AbortSignal.timeout(15000) });
        const text = await r.text();
        let j = null; try { j = JSON.parse(text); } catch { j = null; }
        if (!r.ok) throw new DataKeyError(`the vault refused (${r.status}${j && j.error && j.error.code ? `: ${String(j.error.code).slice(0, 60)}` : ''})`);
        const k = (j && j.key) || {};
        if (k.kid !== kid || !/^RSA(-HSM)?$/.test(String(k.kty || ''))) throw new DataKeyError('the vault answered with another key, or not an RSA one');
        if (!(j.attributes && j.attributes.exportable === true && j.release_policy)) throw new DataKeyError('the vault does not call this key one it releases only under a policy (exportable, with a release policy): not a room key');
        pub = publicOf(k);
        return pub;
      })().catch((e) => { asking = null; throw e; });
    }
    return asking;
  }
  const fp = () => (pub ? spkiFp(pub) : null);
  // (unmarked: a copy without the room's mark is opened too; only to take it once another copy confirms it, or to say
  // in a check whether it opens, never to seal with it)
  function unwrapSync(wid, w, { unmarked = false } = {}) {
    if (w.kid !== kid) throw new DataKeyError(`the data key of ${wid} is wrapped for another room key`);
    if (!priv) throw new DataKeyError(`the data key of ${wid} is wrapped for the room: only the room opens it (no released key in this process)`);
    if (w.fp !== fp()) throw new DataKeyError(`the data key of ${wid} is wrapped for another public half of the room key`);
    if (!unmarked && !marked(wid, w)) throw Object.assign(new DataKeyError(`the copy of the data key of ${wid} under the room's key bears no mark of the room: the room did not make it, nor take it (a copy added outside is taken once, when the vault's copy opens into the same key)`), { code: 'EROOMCOPY' });
    let dek;
    try { dek = crypto.privateDecrypt({ key: priv, padding: OAEP, oaepHash: 'sha256', oaepLabel: roomLabel(wid) }, unb64u(w.data)); } catch { throw new DataKeyError(`the data key of ${wid} does not open with the room key: it was changed or belongs to another project`); }
    if (dek.length !== 32) throw new DataKeyError(`the room key opened the data key of ${wid} into ${dek.length} bytes, not 32`);
    return dek;
  }
  return {
    kind: 'skr', kid, opens: !!priv,
    /** The fingerprint of the public half (16 hex), once it is known. */
    fp,
    publicHalf,
    async wrap(wid, dek) {
      const p = await publicHalf();
      const data = crypto.publicEncrypt({ key: p, padding: OAEP, oaepHash: 'sha256', oaepLabel: roomLabel(wid) }, dek);
      const w = { kind: 'skr', kid, alg: 'RSA-OAEP-256', fp: spkiFp(p), data: b64u(data) };
      // (in the room a copy it makes bears its mark; outside, none can)
      return markKey ? { ...w, mark: markOf(wid, w) } : w;
    },
    async unwrap(wid, w) { return unwrapSync(wid, w); },
    unwrapSync,
    /** In the room: the copy with the room's mark on it (the room takes a copy it opened and that another confirmed). */
    mark(wid, w) { if (!markKey) throw new DataKeyError('only the room puts its mark on a copy'); const { mark: _m, ...rest } = w; return { ...rest, mark: markOf(wid, rest) }; },
    /** In the room: does the copy bear the room's mark (false outside the room: nothing there checks one)? */
    marked,
    /** A copy made here with the public half alone, looked at without opening it: its key, its half, its length. */
    looksRight(w) { return !!pub && w.kind === 'skr' && w.kid === kid && w.fp === spkiFp(pub) && w.alg === 'RSA-OAEP-256' && unb64u(w.data).length === pub.asymmetricKeyDetails.modulusLength / 8; },
  };
}

/**
 * DESK_DATA_MASTER -> a master, or null when there is none (no service key, nothing named). The room's master takes
 * its released key from DESK_ROOM_KEY_FD (in the room) and its public half from the file DESK_ROOM_PUBLIC (a PEM or a
 * JWK) or else the vault; `roomKey` and `roomPublic` give them instead (a test, a tool).
 */
function masterFrom({ spec = process.env.DESK_DATA_MASTER, serviceKey = null, fetchImpl, clock, roomKey, roomKeyFd = process.env.DESK_ROOM_KEY_FD, roomPublic, roomPublicFile = process.env.DESK_ROOM_PUBLIC } = {}) {
  const s = String(spec || '').trim();
  if (!s || s === 'local') return serviceKey ? localMaster(serviceKey) : null;
  const m = s.match(/^kv:([a-z0-9-]{3,24})\/([a-z0-9-]{1,127})$/i);
  if (m) return kvMaster({ vault: m[1], key: m[2], ...(fetchImpl ? { fetchImpl } : {}), ...(clock ? { clock } : {}) });
  const r = s.match(/^skr:([a-z0-9-]{3,24})\/([a-z0-9-]{1,127})\/([0-9a-f]{32})$/i);
  if (r) {
    // (the key released for this very version, or none: one of another version only wraps nothing here)
    const released = roomKey === undefined && roomKeyFd ? roomKeyFromFd(roomKeyFd) : null;
    const kid = `https://${r[1]}.vault.azure.net/keys/${r[2]}/${r[3]}`;
    const privateKey = roomKey !== undefined ? roomKey : released && released.kid === kid ? released.key : null;
    let publicKey = roomPublic !== undefined ? roomPublic : null;
    if (publicKey === null && roomPublicFile) {
      let text; try { text = fs.readFileSync(roomPublicFile, 'utf8'); } catch { throw new DataKeyError(`DESK_ROOM_PUBLIC: ${roomPublicFile} cannot be read`); }
      // (a PEM, a JWK, or the vault's answer about the key as it is: { key: { kty, n, e, … } })
      publicKey = text.trim().startsWith('{') ? (() => { let j; try { j = JSON.parse(text); } catch { throw new DataKeyError('DESK_ROOM_PUBLIC: not a JWK'); } return j && j.key && typeof j.key.n === 'string' ? j.key : j; })() : text;
    }
    return skrMaster({ vault: r[1], key: r[2], version: r[3], privateKey, publicKey, ...(fetchImpl ? { fetchImpl } : {}), ...(clock ? { clock } : {}) });
  }
  if (s === 'off') return null;
  throw new DataKeyError(`DESK_DATA_MASTER: «local», «off», «kv:<vault>/<key>» or «skr:<vault>/<key>/<version>», not «${s.slice(0, 60)}»`);
}

/**
 * The room (step 5, «Запечатана кімната»; a finding of GitHub's review of #839): in
 * the room the product starts only with the room's key open and every seal on. Without that it would write new data
 * plain (with no master the seals are off: server.js, lib/people.js, lib/dbseal.js, lib/journalseal.js, lib/keygate.js)
 * or serve nothing. In the room means: the launcher left the key's pipe (DESK_ROOM_KEY_FD), the runner named the release
 * it runs (BBROOM_RELEASE), or DESK_DATA_MASTER names the room's key (skr:). There a key that did not come (no pipe, a
 * broken or cut frame, an unreadable DESK_ROOM_PUBLIC), a master of another kind, one that only wraps (a key of another
 * version) or a seal switch that is not on stops the start (EROOMSTART) before anything is written; server.js then exits
 * 3, a code the launcher's unit does not restart on, so the key is not released again for nothing. Elsewhere nothing
 * changes.
 *   roomStart({ env }) -> null outside the room; in it { master, confirm } (the room's master, open; the vault's master
 *   of DESK_DATA_CONFIRM, set for the move only, or null), or it throws
 */
const ROOM_SEALS = ['DESK_DATA_SEAL', 'DESK_DB_SEAL', 'DESK_LISTS_SEAL', 'DESK_JOURNALS_SEAL'];
const isRoomSpec = (v) => /^\s*skr:/i.test(String(v || ''));
function inRoom(env = process.env) {
  return !!(String(env.DESK_ROOM_KEY_FD || '').trim() || String(env.BBROOM_RELEASE || '').trim() || isRoomSpec(env.DESK_DATA_MASTER));
}
function roomStart({ env = process.env, fetchImpl, clock } = {}) {
  if (!inRoom(env)) return null;
  const no = (why) => { throw Object.assign(new DataKeyError(`in the room the product starts only with the room's key open and every seal on: ${why}`), { code: 'EROOMSTART' }); };
  const off = ROOM_SEALS.filter((k) => env[k] !== 'on');
  if (off.length) no(`${off.join(', ')} not on`);
  if (!isRoomSpec(env.DESK_DATA_MASTER)) no('DESK_DATA_MASTER does not name the room\'s key (skr:<vault>/<key>/<version>)');
  if (!String(env.DESK_ROOM_KEY_FD || '').trim()) no('no pipe of the launcher (DESK_ROOM_KEY_FD)');
  let m = null;
  try {
    m = masterFrom({ spec: env.DESK_DATA_MASTER, roomKeyFd: env.DESK_ROOM_KEY_FD, roomPublicFile: env.DESK_ROOM_PUBLIC, ...(fetchImpl ? { fetchImpl } : {}), ...(clock ? { clock } : {}) });
  } catch (e) { no(`the room's key did not come (${String((e && e.message) || e).slice(0, 200)})`); }
  if (!m || m.kind !== 'skr' || m.opens !== true) no('the key that came is not the version DESK_DATA_MASTER names: the master would only wrap');
  // (DESK_DATA_CONFIRM, for the move only: the vault's master whose copy confirms a room copy added outside, which the
  // room then takes and marks; createDataKeys `confirm`. Anything but the vault's is refused)
  let confirm = null;
  const c = String(env.DESK_DATA_CONFIRM || '').trim();
  if (c) {
    if (!/^kv:/i.test(c)) no('DESK_DATA_CONFIRM names the vault\'s master (kv:<vault>/<key>) or nothing');
    try { confirm = masterFrom({ spec: c, ...(fetchImpl ? { fetchImpl } : {}), ...(clock ? { clock } : {}) }); } catch (e) { no(`DESK_DATA_CONFIRM: ${String((e && e.message) || e).slice(0, 200)}`); }
  }
  return { master: m, confirm };
}

// ── the data keys ───────────────────────────────────────────────────────────────────────────────────────
// (`projectDir`: where a project's folder is, when not <home>/ws/<wid>: a project in the trash, tools/datakeys.js)
// (`confirm`: in the room, the vault's master: a copy under the room's key that bears no mark of the room, one added
// outside by rewrap, is taken once, when the vault's copy in the same file opens into the very same key; it never opens
// a key for use by itself. `unmarked`: a read-only check of the room, ops/room/check/room-open.js, that opens a copy
// without the mark to say whether the key opens it; such a process never makes a key, never seals, never rewraps)
function createDataKeys({ home, serviceKey = null, master = undefined, others = [], log = () => {}, projectDir = null, confirm = null, unmarked = false } = {}) {
  if (!home) throw new Error('createDataKeys needs the home of the state');
  // master: the one new copies are made under; others: masters that may still open older copies (a move in progress)
  const m = master === undefined ? masterFrom({ serviceKey }) : master;
  const openers = [m, ...others].filter(Boolean);
  // (a master may only wrap here: the room's outside the room)
  const canOpen = openers.some((o) => o.opens !== false);
  const keys = new Map();      // wid -> the data key, in this process only
  const pending = new Map();   // wid -> the promise of its first unwrap or making, so two requests make one key

  const fileOf = (wid) => { if (!WID.test(String(wid))) throw new DataKeyError('no such project'); return path.join(projectDir ? projectDir(wid) : path.join(home, 'ws', wid), FILE); };
  const readFile = (wid) => { const f = fileOf(wid); try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch (e) { if (e.code === 'ENOENT') return null; throw new DataKeyError(`the data key file of ${wid} cannot be read`); } };
  const writeFile = (wid, j) => {
    const f = fileOf(wid);
    if (!fs.existsSync(path.dirname(f))) throw new DataKeyError('no such project');
    const tmp = `${f}.${process.pid}.${crypto.randomBytes(3).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(j, null, 1), { mode: 0o600 });
    fs.renameSync(tmp, f);
  };
  // (a new file is made only where there is none: written aside, then linked in, which fails when one is there already;
  // a key file is never half written, and never put over another)
  const createFile = (wid, j) => {
    const f = fileOf(wid);
    if (!fs.existsSync(path.dirname(f))) throw new DataKeyError('no such project');
    const tmp = `${f}.${process.pid}.${crypto.randomBytes(3).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(j, null, 1), { mode: 0o600 });
    try { fs.linkSync(tmp, f); return true; } catch (e) { if (e.code === 'EEXIST') return false; throw e; } finally { try { fs.unlinkSync(tmp); } catch { /* gone */ } }
  };
  const wrapsOf = (j) => (j && j.v === 1 && Array.isArray(j.wrap) ? j.wrap.filter((w) => w && typeof w === 'object' && typeof w.kind === 'string') : []);

  // (this process holds the room's key: its master marks, and checks a mark)
  const roomHere = () => !!m && m.kind === 'skr' && m.opens === true && typeof m.mark === 'function';
  // (`take`: a copy of the room's own without its mark may be taken here, confirmed by the vault's copy; drop never takes)
  async function unwrapAny(wid, j, { take = true } = {}) {
    const wraps = wrapsOf(j);
    if (!wraps.length) throw new DataKeyError(`the data key file of ${wid} holds no copy`);
    const fails = [];
    // (the current master first, then the others that are given, each only with a copy of its own kind)
    for (const o of openers) for (const w of wraps.filter((x) => x.kind === o.kind)) {
      try {
        const dek = unmarked && o.kind === 'skr' && typeof o.unwrapSync === 'function' ? o.unwrapSync(wid, w, { unmarked: true }) : await o.unwrap(wid, w);
        if (dek.length === 32 && kidOf(dek) === j.check) return dek; fails.push('a copy opened into another key');
      } catch (e) { fails.push(String(e.message || e).slice(0, 160)); }
    }
    if (take && confirm && roomHere()) { const t = await takeCopy(wid, j, fails); if (t) return t.dek; }
    throw new DataKeyError(`the data key of ${wid} does not open here (${openers.length ? fails.join('; ') || 'no copy under a master of this server' : 'no master is configured'})`);
  }

  /**
   * In the room: a copy of the room's own that bears no mark (added outside by rewrap, with the public half alone) is
   * opened, and taken only when a copy under `confirm` (the vault's) in the same file opens into the very same key; the
   * room's mark goes on it then (the file written only while it is still what was read), and from then on it opens
   * alone. A copy planted later by somebody who can write the file is taken only if they also planted a vault copy that
   * the vault opens for the room: so the room's identity keeps the vault's unwrap only for the move (design step 5).
   */
  async function takeCopy(wid, j, fails, { dry = false } = {}) {
    const theirs = wrapsOf(j).filter((w) => w.kind === confirm.kind);
    for (const w of wrapsOf(j).filter((x) => ownCopy(x) && !m.marked(wid, x))) {
      let dek;
      try { dek = m.unwrapSync(wid, w, { unmarked: true }); } catch (e) { fails.push(String(e.message || e).slice(0, 160)); continue; }
      if (dek.length !== 32 || kidOf(dek) !== j.check) { fails.push('a copy opened into another key'); continue; }
      for (const c of theirs) {
        let other;
        try { other = await confirm.unwrap(wid, c); } catch (e) { fails.push(`the ${confirm.kind} copy does not confirm the room's (${String(e.message || e).slice(0, 120)})`); continue; }
        if (!Buffer.isBuffer(other) || !other.equals(dek)) { fails.push(`the ${confirm.kind} copy opens into another key than the room's`); continue; }
        if (dry) return { dek, would: true, taken: false };
        // (written only while the file is still what was read; else the key serves this once and is taken next time)
        if (JSON.stringify(readFile(wid)) !== JSON.stringify(j)) return { dek, would: false, taken: false };
        writeFile(wid, { ...j, wrap: j.wrap.map((x) => (x === w ? m.mark(wid, x) : x)), taken: new Date().toISOString() });
        log('info', 'data keys: the room took its copy, confirmed by another master\'s', { wid, by: confirm.kind });
        return { dek, would: false, taken: true };
      }
      if (!theirs.length) fails.push(`no ${confirm.kind} copy to confirm the room's`);
    }
    return null;
  }

  /** The project's data key, made the first time (a new project, or one that never had one). */
  function ensure(wid) {
    if (unmarked) return Promise.reject(new DataKeyError('a check of the room makes no data key and seals nothing'));
    if (keys.has(wid)) return Promise.resolve(keys.get(wid));
    if (pending.has(wid)) return pending.get(wid);
    const p = (async () => {
      const j = readFile(wid);
      if (j) { const dek = await unwrapAny(wid, j); keys.set(wid, dek); return dek; }
      if (!m) throw new DataKeyError('no master is configured: a data key is not made without one');
      // (the room's master outside the room wraps but does not open: a key made here could not be opened back by this
      // process after a restart, so it is made only in the room; outside, a project gets the room's copy by rewrap)
      if (m.opens === false) throw new DataKeyError('the room\'s master makes a data key only in the room, where its copy is opened back (outside it a copy is added by rewrap)');
      const dek = crypto.randomBytes(32);
      const w = await m.wrap(wid, dek);
      // (the copy is opened once before it is kept: a master that wraps into something it cannot open is found now,
      // before anything is sealed with the key)
      const back = await m.unwrap(wid, w);
      if (!back.equals(dek)) throw new DataKeyError('the master wrapped the data key into something it does not open');
      // (a project whose file appeared meanwhile, another process: its key wins, this one was never used)
      if (!createFile(wid, { v: 1, made: new Date().toISOString(), check: kidOf(dek), wrap: [w] })) { const other = await unwrapAny(wid, readFile(wid)); keys.set(wid, other); return other; }
      log('info', 'data keys: a project got its data key', { wid, master: m.kind });
      keys.set(wid, dek);
      return dek;
    })().finally(() => pending.delete(wid));
    pending.set(wid, p);
    return p;
  }
  /** The project's data key when it has one, null when it has none yet; never makes one. */
  async function key(wid) {
    if (keys.has(wid)) return keys.get(wid);
    const j = readFile(wid);
    if (!j) return null;
    const dek = await unwrapAny(wid, j);
    keys.set(wid, dek);
    return dek;
  }
  const has = (wid) => !!readFile(wid);
  // (a copy of the current master's own: the same kind and its key; the vault's copies name a version of its key)
  // (the room's: its version and its public half too, so a copy made under a wrong half is never taken for its own)
  const ownCopy = (w) => w.kind === m.kind && (w.kid === m.kid || String(w.kid || '').startsWith(`${m.kid}/`)) && (typeof m.fp !== 'function' || w.fp === m.fp());
  // (a key file is written over only while it is still what was read: two runs never lose each other's copy)
  const stillSame = (wid, j) => { if (JSON.stringify(readFile(wid)) !== JSON.stringify(j)) throw new DataKeyError(`the data key file of ${wid} changed meanwhile: nothing was written, run it again`); };
  /**
   * A copy under the current master is added, when there is none: the data key itself stays the same, and the copies
   * there stay until somebody says so (`drop`). The new copy is opened back before it is kept wherever the master
   * opens here (`checked`); the room's master outside the room wraps with its public half alone, and its copy is only
   * looked at here (its key, its half, its length) and opened in the room. `dry`: everything but the write.
   * -> { made, had: the project has a key, would: a dry run would add one, checked }
   */
  async function rewrap(wid, { dry = false } = {}) {
    if (!m) throw new DataKeyError('no master is configured');
    if (unmarked) throw new DataKeyError('a check of the room adds no copy');
    const j = readFile(wid);
    if (!j) return { made: false, had: false, would: false, checked: false };
    if (typeof m.publicHalf === 'function') await m.publicHalf();
    if (wrapsOf(j).some(ownCopy)) return { made: false, had: true, would: false, checked: false };
    const dek = await unwrapAny(wid, j);
    const w = await m.wrap(wid, dek);
    let checked = false;
    if (m.opens !== false) {
      if (!(await m.unwrap(wid, w)).equals(dek)) throw new DataKeyError('the new copy does not open into the same key');
      checked = true;
    } else if (typeof m.looksRight !== 'function' || !m.looksRight(w)) throw new DataKeyError('the new copy is not one the room key opens');
    if (dry) return { made: false, had: true, would: true, checked };
    stillSame(wid, j);
    writeFile(wid, { ...j, wrap: [...wrapsOf(j), w], rewrapped: new Date().toISOString() });
    log('info', 'data keys: a copy under another master', { wid, master: m.kind, checked });
    return { made: true, had: true, would: false, checked };
  }
  /**
   * The copies of one kind go, once what stays opens here into the key: never the last copy. So the copies under the
   * vault go only where the room's key opens the room's copy: in the room. `dry`: everything but the write.
   */
  async function drop(wid, kind, { dry = false } = {}) {
    const j = readFile(wid);
    if (!j) return { dropped: 0 };
    if (unmarked) throw new DataKeyError('a check of the room takes no copy away');
    const keep = wrapsOf(j).filter((w) => w.kind !== kind);
    if (!keep.length) throw new DataKeyError('the last copy of a data key is never taken away');
    // (what stays must open by itself: a copy of the room's without its mark does not count, nor is it taken here)
    const dek = await unwrapAny(wid, { ...j, wrap: keep }, { take: false });
    if (kidOf(dek) !== j.check) throw new DataKeyError('what stays does not open into the key');
    const n = wrapsOf(j).length - keep.length;
    if (!n) return { dropped: 0 };
    if (dry) return { dropped: 0, would: n };
    stillSame(wid, j);
    writeFile(wid, { ...j, wrap: keep });
    return { dropped: n };
  }
  /**
   * In the room, with `confirm`: the room's own copy of a project that bears no mark (added outside by rewrap) is taken
   * at once: opened, confirmed by the copy under `confirm` opening into the very same key, and marked (tools/datakeys.js
   * take; the product does it when it first opens the key). `dry`: everything but the write.
   * -> { taken, had: the copy bears the mark already, would, none: no copy under the room's key (or no key) }
   */
  async function take(wid, { dry = false } = {}) {
    if (unmarked) throw new DataKeyError('a check of the room takes no copy');
    if (!roomHere()) throw new DataKeyError('only the room takes a copy: its key is not held in this process');
    if (!confirm) throw new DataKeyError('a copy is taken only when another master confirms it (DESK_DATA_CONFIRM, --confirm)');
    const j = readFile(wid);
    const own = wrapsOf(j).filter(ownCopy);
    if (!own.length) return { taken: false, had: false, would: false, none: true };
    if (own.some((w) => m.marked(wid, w))) return { taken: false, had: true, would: false, none: false };
    const fails = [];
    const t = await takeCopy(wid, j, fails, { dry });
    if (!t) throw new DataKeyError(`the room's copy of ${wid} is not taken (${fails.join('; ') || 'nothing confirms it'})`);
    if (!t.would && !t.taken) throw new DataKeyError(`the data key file of ${wid} changed meanwhile: nothing was written, run it again`);
    return { taken: t.taken, had: false, would: t.would, none: false };
  }
  /** In the room: true when the room's copy of the project bears its mark, false when it bears none, null when there is
   *  no copy under the room's key here or this process does not hold the room's key (nothing to say). */
  function marked(wid) {
    if (!roomHere()) return null;
    const own = wrapsOf(readFile(wid)).filter(ownCopy);
    return own.length ? own.some((w) => m.marked(wid, w)) : null;
  }
  const forget = (wid) => { keys.delete(wid); };

  // ── sealing a file ────────────────────────────────────────────────────────────────────────────────────
  const aad = (wid, name) => { if (!okName(name)) throw new DataKeyError('not a name of a file'); return Buffer.from(`${wid}/${name}`, 'utf8'); };
  /** bytes -> the sealed bytes: the mark, the nonce, the tag, the data. The project's key is made when it has none. */
  async function seal(wid, name, buf) { const dek = await ensure(wid); return sealBytes(dek, wid, name, buf); }
  /** Sealed bytes (whole, or a record in segments) -> the bytes. Plain bytes (a file from before) come back as they are. */
  async function open(wid, name, buf) {
    if (!isSealedAny(buf)) return Buffer.from(buf);
    const dek = await key(wid);
    if (!dek) throw new DataKeyError(`a sealed file of ${wid} and no data key for it`);
    return hasRecordMark(buf) ? openSegBuf(dek, wid, aad(wid, name), buf) : openBytes(dek, wid, name, buf);
  }

  // ── at once, with the key already in this process (part A3) ───────────────────────────────────────────
  // A write of the product is mostly synchronous (lib/pagefiles.js put), and a master of the vault answers over the
  // network. So a write seals only with a key this process already holds: `sealNow` gives null otherwise, and `warm`
  // asks for the key in the background, so the next write is sealed. A file written plain meanwhile reads as plain
  // and is sealed later (lib/pagefiles.js sealOld). A read that meets a sealed file and no key here is an error.
  const loaded = (wid) => keys.has(wid);
  /**
   * The project's key at once, without waiting: the one this process holds, or a copy under a master that opens
   * without the network (the local one). null otherwise (the vault answers over the network: `warm` asks it). Never
   * makes a key.
   */
  function keySync(wid) {
    if (keys.has(wid)) return keys.get(wid);
    let j = null; try { j = readFile(wid); } catch { return null; }
    if (!j) return null;
    for (const o of openers) {
      if (typeof o.unwrapSync !== 'function') continue;
      for (const w of wrapsOf(j).filter((x) => x.kind === o.kind)) {
        try { const dek = o.unwrapSync(wid, w, unmarked ? { unmarked: true } : undefined); if (dek.length === 32 && kidOf(dek) === j.check) { keys.set(wid, dek); return dek; } } catch { /* the next copy, or the vault later */ }
      }
    }
    return null;
  }
  function warm(wid) { if (keys.has(wid) || !m) return; ensure(wid).catch((e) => log('warn', 'data keys: a project\'s key did not open', { wid, err: String(e.message || e).slice(0, 200) })); }
  function sealBytes(dek, wid, name, buf) {
    if (unmarked) throw new DataKeyError('a check of the room seals nothing');
    const iv = crypto.randomBytes(IV);
    const c = crypto.createCipheriv('aes-256-gcm', dek, iv, { authTagLength: TAG });
    c.setAAD(aad(wid, name));
    const data = Buffer.concat([c.update(Buffer.from(buf)), c.final()]);
    return Buffer.concat([MAGIC, iv, c.getAuthTag(), data]);
  }
  function openBytes(dek, wid, name, buf) {
    const iv = buf.subarray(MAGIC.length, MAGIC.length + IV); const tag = buf.subarray(MAGIC.length + IV, HEAD);
    try {
      const d = crypto.createDecipheriv('aes-256-gcm', dek, iv, { authTagLength: TAG });
      d.setAAD(aad(wid, name)); d.setAuthTag(tag);
      return Buffer.concat([d.update(buf.subarray(HEAD)), d.final()]);
    } catch { throw new DataKeyError(`a sealed file of ${wid} does not open: it was changed, or it belongs to another project or name`); }
  }
  // ── keys derived from the data key (11.12.2026: the blind indexes of stage 3 of step 4, lib/blindindex.js) ────────
  // A purpose of its own gets a key of its own: HKDF-SHA256(the data key, no salt, info), 32 bytes, never the AES key
  // itself. info names the purpose, the project and what within it («bb blind index v1|<wid>|<kind>»), so a key of one
  // purpose or project is never another's. Kept beside the data key it came from (a WeakMap on that key: a key let go
  // takes its derived ones with it).
  const derived = new WeakMap();
  const SUB_INFO = /^bb [a-z0-9 ]{1,60} v\d+\|w-[0-9a-f]{6,20}(?:\|[A-Za-z0-9_.:-]{1,60})*$/;
  function subOf(dek, wid, info) {
    if (!SUB_INFO.test(String(info)) || String(info).split('|')[1] !== wid) throw new DataKeyError('a derived key names its purpose and its own project');
    let byInfo = derived.get(dek); if (!byInfo) { byInfo = new Map(); derived.set(dek, byInfo); }
    let k = byInfo.get(info); if (!k) { k = Buffer.from(crypto.hkdfSync('sha256', dek, Buffer.alloc(0), Buffer.from(info, 'utf8'), 32)); byInfo.set(info, k); }
    return k;
  }
  /** A key derived from the project's data key at once, or null when this process does not hold that key yet (then it
   *  is asked for, as sealNow does). Never makes a data key. */
  function subkeyNow(wid, info) { const dek = keySync(wid); if (!dek) { if (m) key(wid).catch((e) => log('warn', 'data keys: a project\'s key did not open', { wid, err: String(e.message || e).slice(0, 200) })); return null; } return subOf(dek, wid, info); }
  /** …and waiting for it; the project's data key is made the first time (as `seal` makes it). */
  async function subkey(wid, info) { return subOf(await ensure(wid), wid, info); }
  /** Sealed bytes now, or null when this process does not hold the project's key yet (then it is asked for). */
  function sealNow(wid, name, buf) { const dek = keySync(wid); if (!dek) { warm(wid); return null; } return sealBytes(dek, wid, name, buf); }
  /** The bytes now: plain ones as they are; sealed ones with the key this process holds, an error without it. */
  function openNow(wid, name, buf) {
    if (!isSealedAny(buf)) return Buffer.from(buf);
    const dek = keySync(wid);
    // (a project's key that is not here yet is asked for: only where it has one, never made by a read)
    // (notYet: the key is being asked for and opens by itself, lib/store.js keyNotYet; with no master, or with no key
    // file of the project to open (a lost one), it never would: a failure, said where it is met)
    if (!dek) {
      if (!m) throw new DataKeyError(`a sealed file of ${wid}: this process has no master to open its key with`);
      if (!canOpen) throw new DataKeyError(`a sealed file of ${wid}: no master of this process opens its key here (the room's key opens only in the room)`);
      key(wid).catch((e) => log('warn', 'data keys: a project\'s key did not open', { wid, err: String(e.message || e).slice(0, 200) }));
      let kept = false; try { kept = has(wid); } catch { kept = false; }
      if (!kept) throw new DataKeyError(`a sealed file of ${wid}: the project has no data key file to open it with`);
      throw Object.assign(new DataKeyError(`a sealed file of ${wid}: its key is not open in this process yet`), { notYet: true });
    }
    return hasRecordMark(buf) ? openSegBuf(dek, wid, aad(wid, name), buf) : openBytes(dek, wid, name, buf);
  }

  // ── a record of a meeting, sealed in segments (09.12.2026, A3, its second part) ───────────────────────────────────
  /** A stream that seals for this project and name what flows through it (the project's key is made when it has none). */
  async function sealer(wid, name, { seg = SEG } = {}) { const what = aad(wid, name); const dek = await ensure(wid); return segSealer(dek, what, seg); }
  /**
   * `from` (a path, or a readable) sealed in segments into the file `to`: written aside, then renamed into its place
   * (a half written record never stands under its name). -> { size: the plain bytes, disk: the bytes on the disk }
   */
  async function sealInto(wid, name, from, to, o = {}) {
    const t = await sealer(wid, name, o);
    const tmp = `${to}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    let size = 0;
    const src = typeof from === 'string' ? fs.createReadStream(from) : from;
    const count = new Transform({ transform(c, e, cb) { size += c.length; cb(null, c); } });
    try {
      await pipeline(src, count, t, fs.createWriteStream(tmp, { mode: 0o600 }));
      fs.renameSync(tmp, to);
    } catch (e) { try { fs.unlinkSync(tmp); } catch { /* not written */ } throw e; }
    return { size, disk: fs.statSync(to).size };
  }
  /**
   * The one way a record is read, whatever it is: plain from before, sealed whole, or sealed in segments.
   * -> { sealed, size: the plain bytes, stream(from, to): those bytes (both ends in), bytes(): all of them }
   * A record in segments: its header and its size on the disk say where each segment is, a range opens only the
   * segments it needs, and the last segment is opened here, so a file cut short is refused before a byte is given.
   */
  async function openRecord(wid, name, file) {
    const what = aad(wid, name);
    const info = recordInfo(file);
    if (!info) throw new DataKeyError('no such record');
    if (!info.sealed) return plainRecord(file, info.size);
    const dek = await key(wid);
    if (!dek) throw new DataKeyError(`a sealed record of ${wid} and no data key for it`);
    if (info.sealed === 'whole') {
      const buf = openBytes(dek, wid, name, await fs.promises.readFile(file));
      return { sealed: true, size: buf.length, stream: (from = 0, to = buf.length - 1) => Readable.from(Math.min(to, buf.length - 1) < Math.max(0, from) ? [] : [buf.subarray(Math.max(0, from), Math.min(to, buf.length - 1) + 1)]), bytes: async () => buf };
    }
    const fh = await fs.promises.open(file, 'r');
    let h; let l;
    try {
      const head = Buffer.alloc(SEG_HEAD);
      await fh.read(head, 0, SEG_HEAD, 0);
      h = segHeaderOf(head);
      const st = await fh.stat();
      l = h ? segLayout(st.size, h.seg) : null;
      if (!h || !l) throw new DataKeyError(`a sealed record of ${wid} is damaged or cut short`);
      // (the last segment, opened now: a cut file has none sealed as the last)
      const i = l.n - 1; const len = l.size - i * h.seg + TAG; const b = Buffer.alloc(len);
      await fh.read(b, 0, len, SEG_HEAD + i * (h.seg + TAG));
      openSeg(dek, h, i, true, what, b, wid);
    } finally { await fh.close(); }
    const size = l.size;
    async function* range(from, to) {
      if (to < from) return;
      const f = await fs.promises.open(file, 'r');
      try {
        for (let i = Math.floor(from / h.seg); i <= Math.floor(to / h.seg); i++) {
          const len = (i === l.n - 1 ? size - i * h.seg : h.seg) + TAG; const b = Buffer.alloc(len);
          const { bytesRead } = await f.read(b, 0, len, SEG_HEAD + i * (h.seg + TAG));
          if (bytesRead !== len) throw new DataKeyError(`a sealed record of ${wid} is cut short`);
          const p = openSeg(dek, h, i, i === l.n - 1, what, b, wid);
          const s = i * h.seg;
          yield p.subarray(Math.max(0, from - s), Math.min(p.length, to - s + 1));
        }
      } finally { await f.close(); }
    }
    return { sealed: true, size,
      stream: (from = 0, to = size - 1) => Readable.from(range(Math.max(0, from), Math.min(to, size - 1)), { objectMode: false }),
      bytes: async () => { const out = []; for await (const c of range(0, size - 1)) out.push(c); return Buffer.concat(out); } };
  }

  return { master: m ? { kind: m.kind, kid: m.kid, opens: m.opens !== false } : null, ensure, key, has, rewrap, drop, take, marked, seal, open, forget, loaded, warm, sealNow, openNow, sealer, sealInto, openRecord, subkeyNow, subkey };
}

/**
 * For a process outside the product that holds no keys of its own but may ask the vault: an operator's copy of a
 * project, made by root on the server outside the product. The project's data key from the vault master the product
 * names (DESK_DATA_MASTER), as an opener for lib/store.js `sealTextsWith`: it opens sealed texts, never seals. null
 * where the master is not the vault's (the local one lives in the product's own credential, out of reach here) or the
 * project has no key yet. An error of the vault is the caller's to say: the copy then goes without those texts.
 */
async function textOpenerFor({ spec = '', home, wid, fetchImpl } = {}) {
  if (!/^kv:/.test(String(spec || '').trim())) return null;
  const dk = createDataKeys({ home, master: masterFrom({ spec: String(spec).trim(), ...(fetchImpl ? { fetchImpl } : {}) }) });
  if (!(await dk.key(wid))) return null;
  return { names: () => false, seal: () => null, open: (w, name, buf) => dk.openNow(w, name, buf) };
}

module.exports = { textOpenerFor, createDataKeys, localMaster, kvMaster, skrMaster, roomKeyFromFd, roomKeyFrame, ROOM_KEY_MAGIC, masterFrom, roomStart, inRoom, ROOM_SEALS, isSealedData, isSealedAny, hasSealMark, hasRecordMark, recordInfo, plainRecord, segLayout, DataKeyError, FILE, MARK: MAGIC, RECORD_MARK: MAGIC2, SEG, SEG_HEAD };
