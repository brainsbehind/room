'use strict';
// The room's runner (ops/room, step 5 «Запечатана кімната»; README.md «A release»).
// The room's image pins this file and what it trusts (trust.json: {"repo", "release_key": PEM, "log": {"key": PEM,
// "origin": one tree of the log, or "name": any tree the log signs under that name}, "entry": the product's first file});
// the product's code is not in the image, so a release needs no new image.
// A release is four files:
//   release.json   what is released: {"archive_sha256","commit","kind":"bb-room-release/1","made","repo"}, canonical
//                  JSON (sorted keys, no spaces), so its bytes have one meaning
//   release.sig    the release key's signature of release.json (ECDSA P-256, SHA-256, DER), in base64
//   archive.tar    the product's files of that commit, as `git archive` makes them (its pax header names the commit)
//   entry.json     the transparency log's entry of it, in Rekor's shape: a hashedrekord of release.json's SHA-256 with
//                  that signature and key, an inclusion proof up to a tree head (checkpoint) the log signed, and the
//                  log's signed promise of the entry
// and, when the release carries the room's image (image/: manifest.json, manifest.sig, entry.json; ops/room/release.js
// --image, decision 42), that image's manifest, signed by the release key and held by the log the same way: the
// product shows it (lib/roomreport.js), so the runner takes no release whose image/ does not hold
// The runner runs a release only when all of it holds: the signature is the release key's; the log holds an entry of
// this very statement, signature and key, provably inside a tree whose head the log signed; the archive is the one the
// statement names and of the commit it names; the release is not older than the one the room ran before. Then it
// unpacks the archive into a new folder (files and folders only: no link, no path out of the folder; folders 755,
// files 444, an executable 555, whatever the umask) and runs the product from there, passing the room's key
// descriptor on untouched (it never reads it), with the commit (BBROOM_RELEASE) and the release's folder
// (BBROOM_RELEASE_DIR: release.json, release.sig, entry.json, for the product to show as they are, lib/roomreport.js).
// A release that is in the log is one anybody can see; one that is not never runs here.
//
//   node runner.js --release <dir> --trust <trust.json> [--last <file>] --check
//   node runner.js --release <dir> --trust <trust.json> [--last <file>] --into <new dir>
// Exit: 0 (--check: the release holds; otherwise the product's own exit), 2 the release does not hold, 3 bad use.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const KIND = 'bb-room-release/1';
const FIELDS = ['archive_sha256', 'commit', 'kind', 'made', 'repo'];

class ReleaseError extends Error {
  constructor(message) { super(message); this.name = 'ReleaseError'; }
}
const fail = (m) => { throw new ReleaseError(m); };
const sha256 = (b) => crypto.createHash('sha256').update(b).digest();

/** JSON with its keys sorted and no spaces (RFC 8785 for what a release and a log entry hold: strings, integers). */
function canonical(v) {
  if (v === null || typeof v === 'boolean') return JSON.stringify(v);
  if (typeof v === 'number') { if (!Number.isSafeInteger(v)) fail('canonical JSON: whole numbers only'); return String(v); }
  if (typeof v === 'string') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (typeof v === 'object') return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`;
  return fail('canonical JSON: not a JSON value');
}

function unb64(s, what) {
  if (typeof s !== 'string' || !s || !/^[A-Za-z0-9+/]+={0,2}$/.test(s) || s.length % 4) fail(`${what}: not base64`);
  return Buffer.from(s, 'base64');
}
function hash32(s, what) {
  if (typeof s !== 'string' || !/^[0-9a-f]{64}$/.test(s)) fail(`${what}: not a SHA-256 in hex`);
  return Buffer.from(s, 'hex');
}

/** An ECDSA P-256 public key (PEM or KeyObject): the release key, and a Rekor log's key. */
function p256(k, what) {
  let key;
  try { key = k instanceof crypto.KeyObject ? k : crypto.createPublicKey(k); } catch { return fail(`${what}: not a public key`); }
  if (key.type !== 'public' || key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails.namedCurve !== 'prime256v1') fail(`${what}: not an ECDSA P-256 public key`);
  return key;
}
const spki = (k) => k.export({ type: 'spki', format: 'der' });
function verifies(data, key, sig) {
  try { return crypto.verify('sha256', data, { key, dsaEncoding: 'der' }, sig); } catch { return false; }
}

/** trust.json -> what the image trusts. */
function trustOf(t) {
  if (!t || typeof t !== 'object') fail('trust: not an object');
  if (typeof t.repo !== 'string' || !/^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/.test(t.repo)) fail('trust: repo is <owner>/<name>');
  const log = t.log || {};
  // the log as its checkpoints name it: one tree (origin, «rekor.sigstore.dev - 1193050959916656506»), or any tree the
  // log signs under its name (name, «rekor.sigstore.dev»: Rekor starts a new tree, a shard, under the same key now and
  // then, and its origin names the tree); the log's key is what is trusted either way
  const named = log.name !== undefined;
  if (named === (log.origin !== undefined)) fail('trust: the log is named by its origin or by its name, one of them');
  if (named ? typeof log.name !== 'string' || !/^[\x21-\x7e]{1,120}$/.test(log.name) : typeof log.origin !== 'string' || !/^[\x21-\x7e][\x20-\x7e]{0,200}$/.test(log.origin)) fail('trust: the log\'s origin or name is the one in its checkpoints');
  const signer = named ? log.name : log.origin.split(' ')[0];
  const originOk = named ? (o) => o === log.name || (o.startsWith(`${log.name} - `) && /^[0-9]{1,20}$/.test(o.slice(log.name.length + 3))) : (o) => o === log.origin;
  const entry = t.entry === undefined ? 'server.js' : t.entry;
  if (typeof entry !== 'string' || !safePath(entry)) fail('trust: entry is a file of the release');
  const logKey = p256(log.key, 'trust: log.key');
  const trust = { repo: t.repo, releaseKey: p256(t.release_key, 'trust: release_key'), log: { originOk, signer, key: logKey, id: sha256(spki(logKey)) }, entry };
  made.add(trust);
  return trust;
}
const made = new WeakSet(); // (what trustOf made: anything else given as trust goes through it)

// ── the release statement and its signature ────────────────────────────────────────────────────────────
function statementOf(bytes, trust) {
  let s;
  try { s = JSON.parse(bytes.toString('utf8')); } catch { return fail('release.json: not JSON'); }
  if (!s || typeof s !== 'object' || Array.isArray(s)) fail('release.json: not an object');
  if (!Buffer.from(canonical(s), 'utf8').equals(bytes)) fail('release.json: not in its canonical form (sorted keys, no spaces, no line end)');
  if (Object.keys(s).join(',') !== FIELDS.join(',')) fail(`release.json: holds ${FIELDS.join(', ')} and nothing else`);
  if (s.kind !== KIND) fail(`release.json: not a ${KIND}`);
  if (s.repo !== trust.repo) fail(`release.json: a release of ${String(s.repo).slice(0, 80)}, not of ${trust.repo}`);
  if (typeof s.commit !== 'string' || !/^([0-9a-f]{40}|[0-9a-f]{64})$/.test(s.commit)) fail('release.json: commit is a commit id');
  hash32(s.archive_sha256, 'release.json: archive_sha256');
  if (typeof s.made !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(s.made) || Number.isNaN(Date.parse(s.made))) fail('release.json: made is a UTC time (2026-12-11T10:00:00Z)');
  return s;
}

function signatureOf(text, statementBytes, trust) {
  const sig = unb64(String(text).trim(), 'release.sig');
  if (!verifies(statementBytes, trust.releaseKey, sig)) fail('release.sig: not the release key\'s signature of release.json');
  return sig;
}

// ── the transparency log ───────────────────────────────────────────────────────────────────────────────
const leafHash = (b) => sha256(Buffer.concat([Buffer.from([0]), b]));
const nodeHash = (l, r) => sha256(Buffer.concat([Buffer.from([1]), l, r]));

/** The root an inclusion proof leads to (RFC 9162 2.1.3.2): the leaf `index` of a tree of `size`. */
function rootFromInclusion(index, size, leaf, hashes) {
  if (!Number.isSafeInteger(index) || !Number.isSafeInteger(size) || index < 0 || index >= size) fail('inclusion proof: the index is not in the tree');
  if (!Array.isArray(hashes) || hashes.length > 64) fail('inclusion proof: no list of hashes');
  let fn = BigInt(index); let sn = BigInt(size - 1); let r = leaf;
  for (const h of hashes) {
    const p = hash32(h, 'inclusion proof');
    if (sn === 0n) fail('inclusion proof: longer than the tree');
    if ((fn & 1n) === 1n || fn === sn) {
      r = nodeHash(p, r);
      if ((fn & 1n) === 0n) { while ((fn & 1n) === 0n && fn !== 0n) { fn >>= 1n; sn >>= 1n; } }
    } else {
      r = nodeHash(r, p);
    }
    fn >>= 1n; sn >>= 1n;
  }
  if (sn !== 0n) fail('inclusion proof: shorter than the tree');
  return r;
}

/** A checkpoint (a signed note: origin, tree size, root hash in base64, then a blank line and «— <name> <base64>»
 * lines; a line's bytes are the key's hint, 4 bytes, then its signature) signed by the log's key. */
function checkpointOf(text, log) {
  if (typeof text !== 'string' || text.length > 8192) fail('checkpoint: not one');
  const at = text.indexOf('\n\n');
  if (at < 0) fail('checkpoint: not signed');
  const body = text.slice(0, at + 1);
  const lines = body.split('\n');
  if (lines.length < 4) fail('checkpoint: no tree size or root');
  if (!log.originOk(lines[0])) fail(`checkpoint: of another log (${lines[0].slice(0, 80)})`);
  if (!/^[1-9][0-9]{0,14}$/.test(lines[1])) fail('checkpoint: no tree size');
  const root = unb64(lines[2], 'checkpoint: root');
  if (root.length !== 32) fail('checkpoint: the root is not a SHA-256');
  const hint = log.id.subarray(0, 4);
  let signed = false;
  for (const l of text.slice(at + 2).split('\n').filter(Boolean)) {
    const m = l.match(/^\u2014 (\S+) ([A-Za-z0-9+/]+={0,2})$/);
    if (!m) fail('checkpoint: a signature line that is not one');
    const raw = Buffer.from(m[2], 'base64');
    if (m[1] === log.signer && raw.length > 4 && raw.subarray(0, 4).equals(hint) && verifies(Buffer.from(body, 'utf8'), log.key, raw.subarray(4))) signed = true;
  }
  if (!signed) fail('checkpoint: not signed by the log\'s key');
  return { size: Number(lines[1]), root };
}

/** An entry the log holds (Rekor's answer: {"<uuid>": {…}} or the entry itself), whatever it says: the log's promise of
 * it is the log's, and it is a leaf of a tree whose head the log signed. -> its body and where it is. */
function logEntryOf(answer, log) {
  let e = answer;
  if (e && typeof e === 'object' && !('body' in e) && Object.keys(e).length === 1) e = Object.values(e)[0];
  if (!e || typeof e !== 'object') fail('entry.json: not a log entry');
  if (e.logID !== log.id.toString('hex')) fail('entry.json: an entry of another log');
  if (!Number.isSafeInteger(e.logIndex) || e.logIndex < 0 || !Number.isSafeInteger(e.integratedTime)) fail('entry.json: no index or time in the log');
  const body = unb64(e.body, 'entry.json: body');
  // the log's promise of the entry as it took it (signedEntryTimestamp)
  const v = e.verification || {};
  const promise = canonical({ body: e.body, integratedTime: e.integratedTime, logID: e.logID, logIndex: e.logIndex });
  if (!verifies(Buffer.from(promise, 'utf8'), log.key, unb64(v.signedEntryTimestamp, 'entry.json: signedEntryTimestamp'))) fail('entry.json: the log\'s promise of the entry is not the log\'s');
  // the proof: the entry is a leaf of a tree whose head the log signed
  const p = v.inclusionProof || {};
  const root = rootFromInclusion(p.logIndex, p.treeSize, leafHash(body), p.hashes);
  if (!root.equals(hash32(p.rootHash, 'inclusion proof: root'))) fail('inclusion proof: it leads to another root');
  const cp = checkpointOf(p.checkpoint, log);
  if (cp.size !== p.treeSize || !cp.root.equals(root)) fail('checkpoint: the log signed another tree than the proof\'s');
  return { body, logIndex: e.logIndex, integratedTime: e.integratedTime, treeSize: p.treeSize, leafIndex: p.logIndex };
}

/** The log's entry of this release: in the log (logEntryOf), and a hashedrekord of release.json's SHA-256 with this
 * signature by the release key. -> where it is in the log. */
function entryOf(answer, statementBytes, sig, trust) {
  const { body, ...at } = logEntryOf(answer, trust.log);
  // what the entry says: a hashedrekord of release.json's SHA-256, signed with release.sig by the release key
  let rec;
  try { rec = JSON.parse(body.toString('utf8')); } catch { return fail('entry.json: its body is not JSON'); }
  if (!rec || rec.kind !== 'hashedrekord' || rec.apiVersion !== '0.0.1') fail('entry.json: not a hashedrekord 0.0.1');
  const spec = rec.spec || {};
  const h = (spec.data && spec.data.hash) || {};
  if (h.algorithm !== 'sha256' || h.value !== sha256(statementBytes).toString('hex')) fail('entry.json: the log\'s entry is of another release');
  const s = spec.signature || {};
  if (!unb64(s.content, 'entry.json: signature').equals(sig)) fail('entry.json: the log holds this release with another signature');
  let k;
  try { k = crypto.createPublicKey(unb64(s.publicKey && s.publicKey.content, 'entry.json: key').toString('utf8')); } catch (err) { if (err instanceof ReleaseError) throw err; return fail('entry.json: its key is not a public key'); }
  if (!spki(k).equals(spki(trust.releaseKey))) fail('entry.json: the log holds this release signed by another key');
  return at;
}

// ── the archive ────────────────────────────────────────────────────────────────────────────────────────
function safePath(p) {
  if (typeof p !== 'string' || !p || p.length > 1024 || p.includes('\0') || p.startsWith('/') || p.includes('\\')) return false;
  return p.split('/').every((seg) => seg !== '' && seg !== '.' && seg !== '..');
}
const field = (h, at, len) => { const b = h.subarray(at, at + len); const z = b.indexOf(0); return (z < 0 ? b : b.subarray(0, z)).toString('utf8'); };
function octal(h, at, len, what) {
  const s = field(h, at, len).trim();
  if (!/^[0-7]{1,12}$/.test(s)) fail(`archive.tar: ${what} is not a number`);
  return parseInt(s, 8);
}
function paxOf(data) {
  const out = {};
  let at = 0;
  while (at < data.length) {
    const sp = data.indexOf(0x20, at);
    if (sp < 0) fail('archive.tar: a pax header that is not one');
    const len = Number(data.subarray(at, sp).toString('latin1'));
    if (!Number.isSafeInteger(len) || len <= sp - at + 1 || at + len > data.length || data[at + len - 1] !== 0x0a) fail('archive.tar: a pax header that is not one');
    const rec = data.subarray(sp + 1, at + len - 1).toString('utf8');
    const eq = rec.indexOf('=');
    if (eq <= 0) fail('archive.tar: a pax header that is not one');
    out[rec.slice(0, eq)] = rec.slice(eq + 1);
    at += len;
  }
  return out;
}

/** The files and folders of a `git archive` tar of `commit` -> { dirs: [path], files: [{ path, exec, data }] }. */
function archiveOf(buf, commit) {
  const dirs = []; const files = []; const seen = new Set();
  let at = 0; let pax = null; let named = null;
  for (;;) {
    if (at + 512 > buf.length) fail('archive.tar: cut short');
    const h = buf.subarray(at, at + 512);
    if (h.every((b) => b === 0)) break;
    const want = octal(h, 148, 8, 'a header checksum');
    let sum = 0; for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 0x20 : h[i];
    if (sum !== want) fail('archive.tar: a header\'s checksum is wrong');
    if (field(h, 257, 6) !== 'ustar') fail('archive.tar: not a ustar archive');
    const type = String.fromCharCode(h[156] || 0x30);
    const size = octal(h, 124, 12, 'a size');
    const data = buf.subarray(at + 512, at + 512 + size);
    if (data.length !== size) fail('archive.tar: cut short');
    at += 512 + Math.ceil(size / 512) * 512;
    if (type === 'g') {
      if (named !== null || files.length || dirs.length) fail('archive.tar: a global header after the start');
      named = paxOf(data).comment || '';
      continue;
    }
    if (type === 'x') { if (pax) fail('archive.tar: two pax headers for one entry'); pax = paxOf(data); continue; }
    const prefix = field(h, 345, 155);
    let p = pax && pax.path !== undefined ? pax.path : (prefix ? `${prefix}/${field(h, 0, 100)}` : field(h, 0, 100));
    pax = null;
    if (type === '5') p = p.replace(/\/$/, '');
    if (!safePath(p)) fail(`archive.tar: a path out of the release (${JSON.stringify(p.slice(0, 120))})`);
    if (seen.has(p)) fail(`archive.tar: ${p} twice`);
    seen.add(p);
    if (type === '5') dirs.push(p);
    else if (type === '0') files.push({ path: p, exec: (octal(h, 100, 8, 'a mode') & 0o111) !== 0, data });
    else fail(`archive.tar: ${p} is not a file or a folder (a link or a device): a release holds none`);
  }
  if (pax) fail('archive.tar: a pax header with no entry');
  if (named !== commit) fail('archive.tar: not the archive of the commit the release names (git archive names it in its header)');
  if (!files.length) fail('archive.tar: no file');
  return { dirs, files };
}

function unpack(arch, into) {
  // (each mode is set where it is made, never left to the umask of whoever runs this: folders 755, files 444, an
  // executable 555. The release's sandbox runs the tests with UMask=0077, where a mode given to mkdir or open alone
  // came out 700 and 400)
  fs.mkdirSync(into, { mode: 0o755 }); fs.chmodSync(into, 0o755);
  const folder = (d) => { if (fs.existsSync(d)) return; folder(path.dirname(d)); fs.mkdirSync(d, { mode: 0o755 }); fs.chmodSync(d, 0o755); };
  for (const d of arch.dirs) folder(path.join(into, d));
  for (const f of arch.files) {
    const to = path.join(into, f.path);
    const rel = path.relative(into, to);
    if (!rel || rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) fail(`archive.tar: ${f.path} out of the release`);
    folder(path.dirname(to));
    const mode = f.exec ? 0o555 : 0o444;
    const fd = fs.openSync(to, 'wx', mode);
    try { fs.fchmodSync(fd, mode); fs.writeFileSync(fd, f.data); } finally { fs.closeSync(fd); }
  }
}

// ── the room's image a release carries ─────────────────────────────────────────────────────────────────
/** A prod image's manifest (ops/room/build.sh): its PCR 4, the same in base64 and in hex. -> the parsed manifest */
function imageManifestOf(bytes) {
  let m;
  try { m = JSON.parse(Buffer.from(bytes).toString('utf8')); } catch { return fail('manifest.json: not JSON'); }
  if (!m || typeof m !== 'object' || Array.isArray(m)) fail('manifest.json: not a manifest');
  if (m.variant !== 'prod') fail(`manifest.json: only a prod image's manifest is published (this is ${String(m.variant || 'unnamed').slice(0, 20)})`);
  const raw = typeof m.pcr4_b64 === 'string' && /^[A-Za-z0-9+/]{43}=$/.test(m.pcr4_b64) ? Buffer.from(m.pcr4_b64, 'base64') : null;
  if (!raw || raw.length !== 32) fail('manifest.json: no PCR 4 (32 bytes, base64)');
  if (String(m.pcr4_hex || '').toLowerCase() !== raw.toString('hex')) fail('manifest.json: its PCR 4 in hex and in base64 differ');
  return m;
}

/** The image a release carries: { manifest, signature, entry } (bytes, text, parsed JSON), signed by the release key
 * and held by the log. -> what the room may say of it */
function verifyImage(img, trust) {
  const bytes = Buffer.isBuffer(img.manifest) ? img.manifest : fail('image/manifest.json: not given');
  const m = imageManifestOf(bytes);
  const sig = unb64(String(img.signature).trim(), 'image/manifest.sig');
  if (!verifies(bytes, trust.releaseKey, sig)) fail('image/manifest.sig: not the release key\'s signature of manifest.json');
  const at = entryOf(img.entry, bytes, sig, trust);
  return { pcr4: m.pcr4_b64, sha256: sha256(bytes).toString('hex'), logIndex: at.logIndex, treeSize: at.treeSize };
}

// ── one release, whole ─────────────────────────────────────────────────────────────────────────────────
/**
 * Whether a release holds. `files`: { statement, signature, archive, entry } (bytes, text, bytes, parsed JSON);
 * `last`: the release the room ran before ({ made, commit }) or null. -> what the room may say of it; throws a
 * ReleaseError with what does not hold.
 */
function verifyRelease(files, trustIn, last = null) {
  const trust = made.has(trustIn) ? trustIn : trustOf(trustIn);
  const statementBytes = Buffer.isBuffer(files.statement) ? files.statement : Buffer.from(String(files.statement), 'utf8');
  const s = statementOf(statementBytes, trust);
  const sig = signatureOf(files.signature, statementBytes, trust);
  const at = entryOf(files.entry, statementBytes, sig, trust);
  const archive = Buffer.isBuffer(files.archive) ? files.archive : fail('archive.tar: not given');
  if (!sha256(archive).equals(hash32(s.archive_sha256, 'release.json: archive_sha256'))) fail('archive.tar: not the archive the release names');
  const arch = archiveOf(archive, s.commit);
  if (!arch.files.some((f) => f.path === trust.entry)) fail(`archive.tar: no ${trust.entry}`);
  if (last && last.made) {
    if (s.made < last.made) fail(`release.json: older (${s.made}) than the release the room ran before (${last.made})`);
    if (s.made === last.made && s.commit !== last.commit) fail('release.json: another commit made at the very time of the one run before');
  }
  let image = null;
  if (files.image) {
    try { image = verifyImage(files.image, trust); } catch (e) { if (e instanceof ReleaseError) fail(`the release's image: ${e.message}`); throw e; }
  }
  return { commit: s.commit, made: s.made, archiveSha256: s.archive_sha256, statementSha256: sha256(statementBytes).toString('hex'), ...at, archive: arch, image, trust };
}

function readRelease(dir) {
  const read = (n) => { try { return fs.readFileSync(path.join(dir, n)); } catch { return fail(`${n}: not in ${dir}`); } };
  const json = (n) => { try { return JSON.parse(read(n).toString('utf8')); } catch (e) { if (e instanceof ReleaseError) throw e; return fail(`${n}: not JSON`); } };
  const out = { statement: read('release.json'), signature: read('release.sig').toString('utf8'), archive: read('archive.tar'), entry: json('entry.json') };
  // (an image/ there is the release's: all three of its files, or the release is not taken)
  if (fs.existsSync(path.join(dir, 'image'))) out.image = { manifest: read('image/manifest.json'), signature: read('image/manifest.sig').toString('utf8'), entry: json('image/entry.json') };
  return out;
}

function main(argv) {
  const say = (s) => process.stdout.write(`bbroom-runner: ${s}\n`);
  const opt = (n) => { const i = argv.indexOf(n); return i >= 0 && i + 1 < argv.length ? argv[i + 1] : null; };
  const rel = opt('--release'); const trustFile = opt('--trust'); const lastFile = opt('--last');
  // (absolute: the product starts in it, so a relative one would be looked for inside itself)
  const into = opt('--into') ? path.resolve(opt('--into')) : null;
  const check = argv.includes('--check');
  if (!rel || !trustFile || (!check && !into)) { process.stderr.write('usage: runner.js --release <dir> --trust <trust.json> [--last <file>] (--check | --into <new dir>)\n'); return 3; }
  let r;
  try {
    let trust;
    try { trust = trustOf(JSON.parse(fs.readFileSync(trustFile, 'utf8'))); } catch (e) { if (e instanceof ReleaseError) throw e; return fail(`trust: ${trustFile} cannot be read`); }
    let last = null;
    if (lastFile && fs.existsSync(lastFile)) {
      // (the room's own record of the release it ran: anything else there is not a reason to run an older one)
      try { last = JSON.parse(fs.readFileSync(lastFile, 'utf8')); } catch { last = null; }
      if (!last || typeof last.made !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(last.made) || typeof last.commit !== 'string') fail(`last: ${lastFile} is not the record of the release run before`);
    }
    r = verifyRelease(readRelease(rel), trust, last);
  } catch (e) {
    if (!(e instanceof ReleaseError)) throw e;
    say(`REFUSED: ${e.message}`);
    return 2;
  }
  say(`release ${r.commit} made ${r.made}: signed by the release key, in the log at ${r.logIndex} (a tree of ${r.treeSize}), archive ${r.archiveSha256.slice(0, 16)}, ${r.archive.files.length} files${r.image ? `; its image PCR 4 ${r.image.pcr4}, in the log at ${r.image.logIndex}` : ''}`);
  if (check) return 0;
  // the room's key descriptor, when there is one, is the launcher's pipe (3), checked before anything is unpacked: a
  // descriptor 3 that is not a pipe is one of this process's own, never to be handed on
  const stdio = ['ignore', 'inherit', 'inherit'];
  const keyFd = process.env.DESK_ROOM_KEY_FD;
  if (keyFd !== undefined && keyFd !== '') {
    let st = null;
    try { st = keyFd === '3' ? fs.fstatSync(3) : null; } catch { st = null; }
    if (!st || !(st.isFIFO() || st.isSocket())) { say(`REFUSED: DESK_ROOM_KEY_FD is ${JSON.stringify(keyFd.slice(0, 8))}, not the launcher's pipe on descriptor 3`); return 2; }
    stdio.push(3);
  }
  try { unpack(r.archive, into); } catch (e) { say(`REFUSED: ${e.message}`); return 2; }
  if (lastFile) {
    const tmp = `${lastFile}.${process.pid}.new`;
    fs.writeFileSync(tmp, `${JSON.stringify({ made: r.made, commit: r.commit, log_index: r.logIndex })}\n`);
    fs.renameSync(tmp, lastFile);
  }
  // the product, from the release's folder; the room's key descriptor (DESK_ROOM_KEY_FD, 3) goes on as it came
  const { spawn } = require('node:child_process');
  say(`running ${r.trust.entry} of ${r.commit.slice(0, 12)}`);
  let child;
  try {
    // (BBROOM_RELEASE_DIR: the folder of what was checked, so the product can show it as it is, lib/roomreport.js;
    // BBROOM_IMAGE: the SHA-256 of the image's manifest checked here, so the product shows that one only, never one
    // put into the folder after; none when the release carries no image, whatever the runner itself was given)
    const env = { ...process.env, BBROOM_RELEASE: r.commit, BBROOM_RELEASE_DIR: path.resolve(rel) };
    delete env.BBROOM_IMAGE;
    if (r.image) env.BBROOM_IMAGE = r.image.sha256;
    child = spawn(process.execPath, [path.join(into, r.trust.entry)], { cwd: into, stdio, env });
  } catch (e) { say(`the product did not start: ${e.code || e.message}`); return 2; }
  child.on('error', (e) => { say(`the product did not start: ${e.code || e.message}`); process.exitCode = 2; });
  for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => child.kill(sig));
  child.on('exit', (code, signal) => { process.exitCode = code === null ? 128 + (require('node:os').constants.signals[signal] || 0) : code; });
  return null;
}

module.exports = { verifyRelease, readRelease, verifyImage, imageManifestOf, archiveOf, unpack, trustOf, canonical, statementOf, logEntryOf, entryOf, rootFromInclusion, checkpointOf, leafHash, nodeHash, ReleaseError, KIND };

if (require.main === module) {
  const code = main(process.argv.slice(2));
  if (code !== null) process.exitCode = code;
}
