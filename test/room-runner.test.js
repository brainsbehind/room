'use strict';
// 11.12.2026, step 5 «Запечатана кімната» (ops/room/README.md «A release»): the room's runner
// (ops/room/runner/runner.js) runs a release only when the release key signed it AND a transparency log holds it.
// Here with a made-up log of Rekor's shape (an RFC 6962 tree, a signed checkpoint, a signed promise per entry), built
// in test/fake-rekor.js with its own code, and made-up keys; nothing goes to the public log or anywhere else:
//   · a release that holds is run: its files unpacked into a new folder, its first file started there with the room's
//     key descriptor passed on;
//   · it is refused, and nothing is unpacked or run, when: release.json is changed, not canonical, of another repository;
//     the signature is another key's; the log has no entry of it, or one of another release, signature or key; the
//     inclusion proof, the checkpoint or the promise is not the log's or does not add up; the archive is not the one
//     named, not of the commit named, or holds a link, a path out of the folder, a name twice; it is older than the
//     release the room ran before;
//   · the inclusion proofs of every leaf of trees of 1 to 33 leaves check, and a proof for another leaf or index does not
//     (another size may lead to the same root: the log's signed checkpoint binds the root to its size).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFileSync, spawnSync } = require('node:child_process');
const { tmpdir } = require('./tmp');
const { roomReport } = require('../lib/roomreport');
const R = require('../ops/room/runner/runner');

const RUNNER = path.join(__dirname, '..', 'ops', 'room', 'runner', 'runner.js');
const { fakeLog, mth, proofPath, sha, ec, pem } = require('./fake-rekor');
const REPO = 'brainsbehind/workspace';

// (the made-up transparency log in Rekor's shape is test/fake-rekor.js, shared with the release's own tests)

// ── a made-up repository and its release ─────────────────────────────────────────────────────────────────────
const git = (dir, ...args) => String(execFileSync('git', ['-C', dir, '-c', 'user.name=dev', '-c', 'user.email=dev@example.com', ...args])).trim();
function repo(files = { 'server.js': SERVER, 'lib/a.js': 'module.exports = 1;\n', 'web/index.html': '<p>made up</p>\n' }) {
  const dir = tmpdir('room-runner-repo-');
  execFileSync('git', ['init', '-q', '-b', 'main', dir]);
  for (const [n, c] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(dir, n)), { recursive: true }); fs.writeFileSync(path.join(dir, n), c); }
  git(dir, 'add', '-A'); git(dir, 'commit', '-q', '-m', 'made up');
  return { dir, commit: git(dir, 'rev-parse', 'HEAD'), archive: execFileSync('git', ['-C', dir, 'archive', '--format=tar', 'HEAD']) };
}
// (the product's first file in the made-up release: says where it runs, and what it got on descriptor 3)
const SERVER = `'use strict';
const fs = require('node:fs');
let key = 'none'; try { key = fs.readFileSync(3).toString(); } catch {}
process.stdout.write('product: release ' + process.env.BBROOM_RELEASE + ' from ' + process.env.BBROOM_RELEASE_DIR + ' in ' + __dirname + ', descriptor 3: ' + key + '\\n');
`;

function release({ r = repo(), log = fakeLog(), signer = ec(), made = '2026-12-11T10:00:00Z', statement, logSigner, archive } = {}) {
  const st = statement || Buffer.from(R.canonical({ archive_sha256: sha(archive || r.archive).toString('hex'), commit: r.commit, kind: R.KIND, made, repo: REPO }));
  const sig = crypto.sign('sha256', st, { key: signer.privateKey, dsaEncoding: 'der' });
  const body = Buffer.from(R.canonical({ apiVersion: '0.0.1', kind: 'hashedrekord', spec: { data: { hash: { algorithm: 'sha256', value: sha(st).toString('hex') } }, signature: { content: sig.toString('base64'), publicKey: { content: Buffer.from(pem((logSigner || signer).publicKey)).toString('base64') } } } }));
  const index = log.add(body);
  log.add(Buffer.from('a later entry of somebody else'));
  return { files: { statement: st, signature: sig.toString('base64'), archive: archive || r.archive, entry: log.entry(index) }, trust: { repo: REPO, release_key: pem(signer.publicKey), log: log.trust }, r, log, signer, index };
}
const refused = (fn, re) => assert.throws(fn, (e) => e instanceof R.ReleaseError && re.test(e.message), String(re));
const inner = (entry) => Object.values(entry)[0];
const withEntry = (rel, change) => { const e = structuredClone(rel.files.entry); change(inner(e)); return { ...rel.files, entry: e }; };

test('a release signed by the release key and held by the log holds; what the room may say of it', () => {
  const rel = release();
  const v = R.verifyRelease(rel.files, rel.trust);
  assert.equal(v.commit, rel.r.commit);
  assert.equal(v.made, '2026-12-11T10:00:00Z');
  assert.equal(v.logIndex, 1000000 + rel.index);
  assert.equal(v.leafIndex, rel.index);
  assert.equal(v.treeSize, rel.log.leaves.length);
  assert.equal(v.statementSha256, sha(rel.files.statement).toString('hex'));
  assert.deepEqual(v.archive.files.map((f) => f.path).sort(), ['lib/a.js', 'server.js', 'web/index.html']);
  // (Rekor's answer with or without its uuid around it)
  assert.equal(R.verifyRelease({ ...rel.files, entry: inner(rel.files.entry) }, rel.trust).commit, rel.r.commit);
});

test('release.json: one byte changed, not canonical, another repository, another kind, a field more: refused', () => {
  const rel = release();
  const st = rel.files.statement.toString();
  refused(() => R.verifyRelease({ ...rel.files, statement: Buffer.from(st.replace('2026-12-11', '2026-12-12')) }, rel.trust), /release\.sig: not the release key's signature/);
  const resign = (text) => release({ statement: Buffer.from(text), r: rel.r });
  for (const [text, re] of [
    [JSON.stringify(JSON.parse(st), null, 1), /not in its canonical form/],
    [`${st}\n`, /not in its canonical form/],
    [JSON.stringify(Object.fromEntries(Object.entries(JSON.parse(st)).reverse())), /not in its canonical form/],
    [st.replace(REPO, 'someone/else'), /a release of someone\/else/],
    [st.replace(R.KIND, 'bb-room-release/0'), /not a bb-room-release\/1/],
    [R.canonical({ ...JSON.parse(st), extra: 'x' }), /nothing else/],
    [st.replace(rel.r.commit, 'HEAD'), /commit is a commit id/],
    [st.replace('2026-12-11T10:00:00Z', 'yesterday'), /made is a UTC time/],
    ['[1,2]', /not an object/],
  ]) { const x = resign(text); refused(() => R.verifyRelease(x.files, x.trust), re); }
});

test('the signature: another key\'s, broken, not base64: refused, even when the log holds it', () => {
  const rel = release();
  const other = release({ r: rel.r, signer: ec() });
  // signed and logged by another key, checked against ours
  refused(() => R.verifyRelease(other.files, { ...other.trust, release_key: rel.trust.release_key }), /not the release key's signature/);
  const sig = Buffer.from(rel.files.signature, 'base64'); sig[sig.length - 3] ^= 1;
  refused(() => R.verifyRelease({ ...rel.files, signature: sig.toString('base64') }, rel.trust), /not the release key's signature/);
  refused(() => R.verifyRelease({ ...rel.files, signature: 'not base64!' }, rel.trust), /release\.sig: not base64/);
  // (an RSA or Ed25519 release key is not one this trusts)
  const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  refused(() => R.verifyRelease(rel.files, { ...rel.trust, release_key: pem(rsa.publicKey) }), /not an ECDSA P-256 public key/);
});

test('the log: no entry of this release, one of another release, signature or key, another log: refused', () => {
  const rel = release();
  const two = release({ r: rel.r, log: rel.log, signer: rel.signer, made: '2026-12-11T11:00:00Z' });
  // the entry of another release of the same key, in the same log
  refused(() => R.verifyRelease({ ...rel.files, entry: two.files.entry }, rel.trust), /the log's entry is of another release/);
  // logged with another signature of the same statement (ECDSA signs anew each time)
  const again = crypto.sign('sha256', rel.files.statement, { key: rel.signer.privateKey, dsaEncoding: 'der' }).toString('base64');
  refused(() => R.verifyRelease({ ...rel.files, signature: again }, rel.trust), /with another signature/);
  // logged as signed by another key than the release key
  const other = ec();
  const third = release({ r: rel.r, log: rel.log, signer: rel.signer, logSigner: other });
  refused(() => R.verifyRelease(third.files, rel.trust), /signed by another key/);
  // the same release in another log, or with the log named otherwise
  const elsewhere = release({ r: rel.r, signer: rel.signer, log: fakeLog() });
  refused(() => R.verifyRelease(elsewhere.files, rel.trust), /an entry of another log/);
  refused(() => R.verifyRelease(rel.files, { ...rel.trust, log: { ...rel.trust.log, origin: 'rekor.example.test - 4243' } }), /checkpoint: of another log/);
  // an entry of another kind, really in the log
  const intoto = rel.log.add(Buffer.from(R.canonical({ apiVersion: '0.0.1', kind: 'intoto', spec: { content: { hash: { algorithm: 'sha256', value: sha(rel.files.statement).toString('hex') } } } })));
  refused(() => R.verifyRelease({ ...rel.files, entry: rel.log.entry(intoto) }, rel.trust), /not a hashedrekord 0\.0\.1/);
  // a body changed after the log took it: the log's promise and the proof no longer hold
  refused(() => R.verifyRelease(withEntry(rel, (e) => { e.body = Buffer.from(Buffer.from(e.body, 'base64').toString().replace('sha256', 'sha512')).toString('base64'); }), rel.trust), /promise of the entry is not the log's/);
  refused(() => R.verifyRelease({ ...rel.files, entry: {} }, rel.trust), /another log/);
});

test('a release that carries its image (image/): taken only when the image is a prod one, signed by the release key and held by the log', () => {
  const rel = release();
  const pcr = crypto.randomBytes(32);
  const img = (m, { signer = rel.signer } = {}) => {
    const bytes = Buffer.from(JSON.stringify(m));
    const sig = crypto.sign('sha256', bytes, { key: signer.privateKey, dsaEncoding: 'der' });
    const body = Buffer.from(R.canonical({ apiVersion: '0.0.1', kind: 'hashedrekord', spec: { data: { hash: { algorithm: 'sha256', value: sha(bytes).toString('hex') } }, signature: { content: sig.toString('base64'), publicKey: { content: Buffer.from(pem(signer.publicKey)).toString('base64') } } } }));
    return { manifest: bytes, signature: sig.toString('base64'), entry: rel.log.entry(rel.log.add(body)) };
  };
  const prod = { image: 'room-prod', variant: 'prod', pcr4_hex: pcr.toString('hex').toUpperCase(), pcr4_b64: pcr.toString('base64') };
  const ok = R.verifyRelease({ ...rel.files, image: img(prod) }, rel.trust);
  assert.equal(ok.image.pcr4, pcr.toString('base64'));
  assert.equal(R.verifyRelease(rel.files, rel.trust).image, null, 'a release without one');
  refused(() => R.verifyRelease({ ...rel.files, image: img({ ...prod, variant: 'debug' }) }, rel.trust), /the release's image: manifest\.json: only a prod image's manifest/);
  refused(() => R.verifyRelease({ ...rel.files, image: img({ ...prod, pcr4_hex: 'ab'.repeat(32) }) }, rel.trust), /the release's image: manifest\.json: its PCR 4 in hex and in base64 differ/);
  refused(() => R.verifyRelease({ ...rel.files, image: img(prod, { signer: ec() }) }, rel.trust), /the release's image: image\/manifest\.sig: not the release key's signature/);
  // signed by the release key, with the entry of something else of the log
  refused(() => R.verifyRelease({ ...rel.files, image: { ...img(prod), entry: rel.files.entry } }, rel.trust), /the release's image: entry\.json: the log's entry is of another release/);
  refused(() => R.verifyRelease({ ...rel.files, image: { ...img(prod), manifest: undefined } }, rel.trust), /image\/manifest\.json: not given/);
});

test('the proof: a hash changed, another index, another size, too short or long, another root: refused', () => {
  const rel = release();
  const proof = (change) => withEntry(rel, (e) => change(e.verification.inclusionProof));
  refused(() => R.verifyRelease(proof((p) => { p.hashes[0] = sha(Buffer.from('x')).toString('hex'); }), rel.trust), /leads to another root/);
  refused(() => R.verifyRelease(proof((p) => { p.logIndex ^= 1; }), rel.trust), /another root|longer|shorter/);
  // (a proof can lead to the same root in a bigger tree: the checkpoint is what binds a root to its size)
  refused(() => R.verifyRelease(proof((p) => { p.treeSize += 1; }), rel.trust), /another root|longer|shorter|signed another tree/);
  refused(() => R.verifyRelease(proof((p) => { p.hashes.pop(); }), rel.trust), /another root|shorter/);
  refused(() => R.verifyRelease(proof((p) => { p.hashes.push(p.hashes[0]); }), rel.trust), /another root|longer/);
  refused(() => R.verifyRelease(proof((p) => { p.logIndex = p.treeSize; }), rel.trust), /not in the tree/);
  // a proof and its root made up together for a tree the log never signed
  refused(() => R.verifyRelease(proof((p) => { p.hashes = [sha(Buffer.from('y')).toString('hex')]; p.treeSize = 2; p.logIndex = 0; p.rootHash = R.nodeHash(R.leafHash(Buffer.from(inner(rel.files.entry).body, 'base64')), sha(Buffer.from('y'))).toString('hex'); }), rel.trust), /checkpoint: the log signed another tree/);
});

test('the log trusted by its name holds any of its trees (a new shard), never another log\'s; by its origin, that tree only', () => {
  const shard = release({ log: fakeLog({ origin: 'rekor.example.test - 999' }) });
  const byName = { ...shard.trust, log: { name: 'rekor.example.test', key: shard.trust.log.key } };
  assert.equal(R.verifyRelease(shard.files, byName).commit, shard.r.commit);
  refused(() => R.verifyRelease(shard.files, { ...shard.trust, log: { origin: 'rekor.example.test - 4242', key: shard.trust.log.key } }), /checkpoint: of another log/);
  const longer = release({ log: fakeLog({ origin: 'rekor.example.test - 42421' }) });
  refused(() => R.verifyRelease(longer.files, { ...longer.trust, log: { origin: 'rekor.example.test - 4242', key: longer.trust.log.key } }), /checkpoint: of another log/);
  const plain = release({ log: fakeLog({ origin: 'rekor.example.test' }) });
  assert.equal(R.verifyRelease(plain.files, { ...plain.trust, log: { name: 'rekor.example.test', key: plain.trust.log.key } }).commit, plain.r.commit);
  for (const o of ['rekor.example.testx - 1', 'rekor.example.test - 12a', 'rekor.example.test -  1', 'other.example.test - 1']) {
    const x = release({ log: fakeLog({ origin: o }) });
    refused(() => R.verifyRelease(x.files, { ...x.trust, log: { name: 'rekor.example.test', key: x.trust.log.key } }), /of another log|not signed by the log's key/);
  }
  refused(() => R.verifyRelease(shard.files, { ...shard.trust, log: { ...shard.trust.log, name: 'rekor.example.test' } }), /by its origin or by its name, one of them/);
  refused(() => R.verifyRelease(shard.files, { ...shard.trust, log: { key: shard.trust.log.key } }), /by its origin or by its name, one of them/);
});

test('the checkpoint and the promise: not the log\'s key, not its name, its hint or its tree: refused', () => {
  const rel = release(); const log = rel.log;
  const cp = (opts, size, root) => withEntry(rel, (e) => { const p = e.verification.inclusionProof; p.checkpoint = log.checkpoint(size || p.treeSize, root || Buffer.from(p.rootHash, 'hex'), opts); });
  assert.equal(R.verifyRelease(cp({}), rel.trust).commit, rel.r.commit, 'the same checkpoint made again');
  refused(() => R.verifyRelease(cp({ signer: ec().privateKey }), rel.trust), /not signed by the log's key/);
  refused(() => R.verifyRelease(cp({ name: 'rekor.other.test' }), rel.trust), /not signed by the log's key/);
  refused(() => R.verifyRelease(cp({ hint: Buffer.from('abcd') }), rel.trust), /not signed by the log's key/);
  refused(() => R.verifyRelease(cp({ o: 'rekor.example.test - 1' }), rel.trust), /of another log/);
  refused(() => R.verifyRelease(cp({}, inner(rel.files.entry).verification.inclusionProof.treeSize + 1), rel.trust), /signed another tree/);
  refused(() => R.verifyRelease(cp({}, null, sha(Buffer.from('z'))), rel.trust), /signed another tree/);
  refused(() => R.verifyRelease(withEntry(rel, (e) => { e.verification.inclusionProof.checkpoint = e.verification.inclusionProof.checkpoint.replace('\n\n', '\n'); }), rel.trust), /not signed|no tree size/);
  refused(() => R.verifyRelease(withEntry(rel, (e) => { e.verification.inclusionProof.checkpoint += 'not a signature\n'; }), rel.trust), /not one/);
  // (a tree size past what a number holds exactly is not one)
  refused(() => R.verifyRelease(cp({}, 9007199254740993), rel.trust), /checkpoint: no tree size/);
  // (a trust that looks parsed is parsed again: a made-up key object does not pass for the release key)
  refused(() => R.verifyRelease(rel.files, { releaseKey: 'x', repo: REPO, log: {} }), /trust: /);
  // the promise (signedEntryTimestamp) covers the body, the time and the index
  refused(() => R.verifyRelease(withEntry(rel, (e) => { e.integratedTime += 1; }), rel.trust), /promise of the entry is not the log's/);
  refused(() => R.verifyRelease(withEntry(rel, (e) => { e.logIndex += 1; }), rel.trust), /promise of the entry is not the log's/);
  refused(() => R.verifyRelease(withEntry(rel, (e) => { e.verification.signedEntryTimestamp = crypto.sign('sha256', Buffer.from('x'), { key: log.key.privateKey, dsaEncoding: 'der' }).toString('base64'); }), rel.trust), /promise/);
});

/** A tar as `git archive` makes it, with entries we choose (for what git never makes). */
function tar(entries, commit) {
  const block = (name, type, data = Buffer.alloc(0), { mode = 0o644, link = '', prefix = '' } = {}) => {
    const h = Buffer.alloc(512);
    h.write(name, 0, 100, 'utf8'); h.write(`${mode.toString(8).padStart(7, '0')}\0`, 100); h.write('0000000\0', 108); h.write('0000000\0', 116);
    h.write(`${data.length.toString(8).padStart(11, '0')}\0`, 124); h.write('00000000000\0', 136); h.write(type, 156);
    h.write(link, 157, 100); h.write('ustar\0', 257); h.write('00', 263); h.write(prefix, 345, 155);
    h.fill(0x20, 148, 156); let s = 0; for (const b of h) s += b; h.write(`${s.toString(8).padStart(6, '0')}\0 `, 148);
    return Buffer.concat([h, data, Buffer.alloc((512 - (data.length % 512)) % 512)]);
  };
  const pax = (kv) => Buffer.from(Object.entries(kv).map(([k, v]) => { const rec = ` ${k}=${v}\n`; let n = rec.length + 1; while (String(n).length + rec.length !== n) n++; return `${n}${rec}`; }).join(''));
  const out = commit === null ? [] : [block('pax_global_header', 'g', pax({ comment: commit }))];
  for (const e of entries) {
    if (e.pax) out.push(block('PaxHeaders/x', 'x', pax(e.pax)));
    out.push(block(e.name, e.type || '0', Buffer.from(e.data || ''), e));
  }
  return Buffer.concat([...out, Buffer.alloc(1024)]);
}

test('the archive: not the one named, of another commit, a link, a path out, a name twice, a bad header: refused', () => {
  const r = repo();
  const ok = (entries, commit = r.commit) => { const a = tar(entries, commit); const x = release({ r, archive: a }); return R.verifyRelease(x.files, x.trust); };
  const no = (entries, re, commit = r.commit) => { const a = tar(entries, commit); const x = release({ r, archive: a }); refused(() => R.verifyRelease(x.files, x.trust), re); };
  const server = { name: 'server.js', data: SERVER };
  assert.deepEqual(ok([{ name: 'lib/', type: '5' }, server, { name: 'lib/b.js', data: 'x', mode: 0o755 }]).archive, { dirs: ['lib'], files: [{ path: 'server.js', exec: false, data: Buffer.from(SERVER) }, { path: 'lib/b.js', exec: true, data: Buffer.from('x') }] });
  // a long path through the ustar prefix and through a pax header, as git writes them
  const long = `${'d'.repeat(120)}/${'f'.repeat(90)}.js`;
  assert.ok(ok([server, { name: 'f'.repeat(90) + '.js', prefix: 'd'.repeat(120), data: '1' }]).archive.files.some((f) => f.path === long));
  assert.ok(ok([server, { name: 'short', pax: { path: `${'p'.repeat(200)}/x.js` }, data: '2' }]).archive.files.some((f) => f.path === `${'p'.repeat(200)}/x.js`));
  no([server], /not the archive of the commit/, 'f'.repeat(40));
  no([server], /not the archive of the commit/, null);
  no([server, { name: 'evil', type: '2', link: '/etc/shadow' }], /not a file or a folder/);
  no([server, { name: 'hard', type: '1', link: 'server.js' }], /not a file or a folder/);
  for (const bad of ['../x.js', '/etc/x', 'a/../../x', 'a//b', './x', 'a\\b']) no([server, { name: bad, data: 'x' }], /a path out of the release/);
  // (a name that only starts with two dots is a name)
  const dots = tar([server, { name: '..foo', data: 'x' }, { name: 'a/..b', data: 'y' }], r.commit);
  const into = path.join(tmpdir('room-runner-dots-'), 'run');
  const d = release({ r, archive: dots }); R.unpack(R.verifyRelease(d.files, d.trust).archive, into);
  assert.equal(fs.readFileSync(path.join(into, '..foo'), 'utf8'), 'x'); assert.equal(fs.readFileSync(path.join(into, 'a', '..b'), 'utf8'), 'y');
  no([server, { name: 'ok', pax: { path: '../../x' }, data: 'x' }], /a path out of the release/);
  no([server, { name: 'server.js', data: 'again' }], /server\.js twice/);
  no([{ name: 'lib/a.js', data: 'x' }], /no server\.js/);
  // the archive's bytes are what release.json names
  const x = release({ r });
  const other = Buffer.from(x.files.archive); other[600] ^= 1;
  refused(() => R.verifyRelease({ ...x.files, archive: other }, x.trust), /not the archive the release names/);
  // a header changed is caught by its checksum, the end by its length
  const a = tar([server], r.commit); a[512 + 512 + 10] ^= 1;
  const y = release({ r, archive: a }); refused(() => R.verifyRelease(y.files, y.trust), /checksum is wrong/);
  const cut = tar([server], r.commit).subarray(0, 1536);
  const z = release({ r, archive: cut }); refused(() => R.verifyRelease(z.files, z.trust), /cut short/);
});

test('an older release than the one run before is refused; the same one again is not', () => {
  const rel = release({ made: '2026-12-11T10:00:00Z' });
  assert.ok(R.verifyRelease(rel.files, rel.trust, { made: '2026-12-11T10:00:00Z', commit: rel.r.commit }));
  assert.ok(R.verifyRelease(rel.files, rel.trust, { made: '2026-12-10T23:00:00Z', commit: 'a'.repeat(40) }));
  refused(() => R.verifyRelease(rel.files, rel.trust, { made: '2026-12-11T10:00:01Z', commit: 'a'.repeat(40) }), /older .* than the release the room ran before/);
  refused(() => R.verifyRelease(rel.files, rel.trust, { made: '2026-12-11T10:00:00Z', commit: 'a'.repeat(40) }), /another commit made at the very time/);
});

test('inclusion proofs: every leaf of trees of 1 to 33 leaves; another leaf or index does not check', () => {
  // (a proof one hash short of the tree's height, or one hash past it, is not a proof at all)
  const four = ['a', 'b', 'c', 'd'].map((x) => Buffer.from(x));
  const p0 = proofPath(0, four).map((h) => h.toString('hex'));
  assert.throws(() => R.rootFromInclusion(0, 4, R.leafHash(four[0]), p0.slice(0, 1)), /shorter than the tree/);
  assert.throws(() => R.rootFromInclusion(0, 4, R.leafHash(four[0]), [...p0, p0[0]]), /longer than the tree/);
  assert.throws(() => R.rootFromInclusion(4, 4, R.leafHash(four[0]), p0), /not in the tree/);
  for (let n = 1; n <= 33; n++) {
    const leaves = Array.from({ length: n }, (_, i) => Buffer.from(`leaf ${n}.${i}`));
    const lh = leaves.map((l) => R.leafHash(l));
    const root = mth(leaves);
    for (let m = 0; m < n; m++) {
      const p = proofPath(m, leaves).map((h) => h.toString('hex'));
      assert.ok(R.rootFromInclusion(m, n, lh[m], p).equals(root), `${m} of ${n}`);
      if (n > 1) {
        assert.ok(!R.rootFromInclusion(m, n, lh[(m + 1) % n], p).equals(root), `another leaf at ${m} of ${n}`);
        let other; try { other = R.rootFromInclusion((m + 1) % n, n, lh[m], p); } catch { other = null; }
        assert.ok(!other || !other.equals(root), `another index for ${m} of ${n}`);
      }
    }
  }
});

test('the release\'s modes are its own whatever the umask of whoever runs it: folders 755 to the deepest, files 444, an executable 555', () => {
  const src = tmpdir('room-runner-modes-repo-');
  execFileSync('git', ['init', '-q', '-b', 'main', src]);
  for (const [n, c] of Object.entries({ 'server.js': SERVER, 'lib/deep/a.js': 'module.exports = 1;\n', 'bin/go': '#!/bin/sh\n' })) { fs.mkdirSync(path.dirname(path.join(src, n)), { recursive: true }); fs.writeFileSync(path.join(src, n), c); }
  fs.chmodSync(path.join(src, 'bin', 'go'), 0o755);
  git(src, 'add', '-A'); git(src, 'commit', '-q', '-m', 'made up');
  const rel = release({ r: { dir: src, commit: git(src, 'rev-parse', 'HEAD'), archive: execFileSync('git', ['-C', src, 'archive', '--format=tar', 'HEAD']) } });
  const dir = tmpdir('room-runner-modes-');
  const d = path.join(dir, 'rel'); fs.mkdirSync(d);
  fs.writeFileSync(path.join(d, 'release.json'), rel.files.statement); fs.writeFileSync(path.join(d, 'release.sig'), `${rel.files.signature}\n`); fs.writeFileSync(path.join(d, 'archive.tar'), rel.files.archive); fs.writeFileSync(path.join(d, 'entry.json'), JSON.stringify(rel.files.entry));
  fs.writeFileSync(path.join(dir, 'trust.json'), JSON.stringify(rel.trust));
  for (const mask of ['0o077', '0o022', '0o000']) {
    const into = path.join(dir, `run-${mask}`);
    const py = spawnSync('python3', ['-I', '-c', `import os,sys\nos.umask(${mask})\nos.execve(sys.argv[1], sys.argv[1:], dict(os.environ))`, process.execPath, RUNNER, '--release', d, '--trust', path.join(dir, 'trust.json'), '--into', into], { encoding: 'utf8', timeout: 60000 });
    assert.equal(py.status, 0, py.stdout + py.stderr);
    const m = (p) => fs.statSync(path.join(into, p)).mode & 0o777;
    assert.deepEqual(['', 'lib', 'lib/deep', 'bin', 'server.js', 'lib/deep/a.js', 'bin/go'].map(m), [0o755, 0o755, 0o755, 0o755, 0o444, 0o444, 0o555], mask);
  }
});

test('the runner end to end: --check says what holds; a release is unpacked into a new folder and run with descriptor 3 passed on; a refused one runs nothing', () => {
  const dir = tmpdir('room-runner-');
  const rel = release();
  const put = (d, files) => { fs.mkdirSync(d, { recursive: true }); fs.writeFileSync(path.join(d, 'release.json'), files.statement); fs.writeFileSync(path.join(d, 'release.sig'), `${files.signature}\n`); fs.writeFileSync(path.join(d, 'archive.tar'), files.archive); fs.writeFileSync(path.join(d, 'entry.json'), JSON.stringify(files.entry)); };
  put(path.join(dir, 'rel'), rel.files);
  fs.writeFileSync(path.join(dir, 'trust.json'), JSON.stringify(rel.trust));
  const run = (args, opts = {}) => spawnSync(process.execPath, [RUNNER, '--release', path.join(dir, 'rel'), '--trust', path.join(dir, 'trust.json'), ...args], { encoding: 'utf8', timeout: 60000, ...opts });
  const c = run(['--check']);
  assert.equal(c.status, 0, c.stdout + c.stderr);
  assert.match(c.stdout, new RegExp(`^bbroom-runner: release ${rel.r.commit} made 2026-12-11T10:00:00Z: signed by the release key, in the log at ${1000000 + rel.index} \\(a tree of ${rel.log.leaves.length}\\), archive [0-9a-f]{16}, 3 files\\n$`));
  // run: the room's key descriptor (here a pipe with a made-up frame) reaches the product untouched
  const into = path.join(dir, 'run-1'); const last = path.join(dir, 'last.json');
  const py = spawnSync('python3', ['-I', '-c', `import os,sys
r, w = os.pipe(); os.write(w, b'made-up frame'); os.close(w)
if r != 3: os.dup2(r, 3, inheritable=True)
os.set_inheritable(3, True)
os.umask(0o077)
os.execve(sys.argv[1], sys.argv[1:], dict(os.environ, DESK_ROOM_KEY_FD='3'))`, process.execPath, RUNNER, '--release', path.join(dir, 'rel'), '--trust', path.join(dir, 'trust.json'), '--last', last, '--into', into], { encoding: 'utf8', timeout: 60000 });
  assert.equal(py.status, 0, py.stdout + py.stderr);
  assert.match(py.stdout, new RegExp(`product: release ${rel.r.commit} from ${path.join(dir, 'rel').replace(/[.]/g, '\\.')} in ${into.replace(/[.]/g, '\\.')}, descriptor 3: made-up frame\\n`));
  // what the product shows of it (lib/roomreport.js, GET /api/room/attestation): the folder the runner checked, as it is
  const shown = roomReport({ env: { DESK_ROOM_KEY_FD: '3', BBROOM_RELEASE: rel.r.commit, BBROOM_RELEASE_DIR: path.join(dir, 'rel') } });
  assert.equal(shown.room, true);
  assert.equal(shown.release.commit, rel.r.commit);
  assert.equal(shown.release.statement, rel.files.statement.toString('utf8'));
  assert.equal(shown.release.signature, rel.files.signature);
  assert.equal(shown.release.log.index, 1000000 + rel.index);
  assert.equal(shown.release.archive_sha256, sha(rel.files.archive).toString('hex'));
  assert.deepEqual(shown.missing, ['image manifest', 'attestation report'], 'no image and no report in this test: said missing, nothing filled in');
  assert.equal(fs.readFileSync(path.join(into, 'lib', 'a.js'), 'utf8'), 'module.exports = 1;\n');
  // (run under umask 077, as the release's sandbox runs the tests: the modes are the release's own all the same)
  assert.equal(fs.statSync(path.join(into, 'server.js')).mode & 0o777, 0o444, 'the release\'s files are read only');
  assert.deepEqual([into, path.join(into, 'lib'), path.join(into, 'web')].map((d) => fs.statSync(d).mode & 0o777), [0o755, 0o755, 0o755]);
  assert.deepEqual(JSON.parse(fs.readFileSync(last, 'utf8')), { made: '2026-12-11T10:00:00Z', commit: rel.r.commit, log_index: 1000000 + rel.index });
  // a second run into the same folder: refused (a new folder each time)
  const again = run(['--into', into]);
  assert.equal(again.status, 2); assert.match(again.stdout, /REFUSED/);
  // an older release after it: refused, nothing unpacked
  const old = release({ r: rel.r, log: rel.log, signer: rel.signer, made: '2026-12-10T10:00:00Z' });
  put(path.join(dir, 'rel'), old.files);
  const o = run(['--last', last, '--into', path.join(dir, 'run-2')]);
  assert.equal(o.status, 2); assert.match(o.stdout, /^bbroom-runner: REFUSED: release\.json: older/m);
  assert.ok(!fs.existsSync(path.join(dir, 'run-2')));
  // a record of the release before that is not one: refused, not taken as «none»
  for (const junk of ['null', '{}', '{"made":"yesterday","commit":"x"}', 'not json']) {
    fs.writeFileSync(path.join(dir, 'junk.json'), junk);
    const j = run(['--last', path.join(dir, 'junk.json'), '--check']);
    assert.equal(j.status, 2, junk); assert.match(j.stdout, /REFUSED: last: .* is not the record of the release run before/);
  }
  assert.deepEqual(fs.readdirSync(dir).filter((f) => f.endsWith('.new')), [], 'the record is written whole or not at all');
  // a release the log does not hold: refused, nothing unpacked or run
  const unlogged = { ...rel.files, entry: old.files.entry };
  put(path.join(dir, 'rel'), unlogged);
  const u = run(['--into', path.join(dir, 'run-3')]);
  assert.equal(u.status, 2); assert.match(u.stdout, /REFUSED: entry\.json: the log's entry is of another release/); assert.doesNotMatch(u.stdout, /product:/);
  assert.ok(!fs.existsSync(path.join(dir, 'run-3')));
  assert.equal(run([]).status, 3);
  // the key descriptor named but not the launcher's pipe (here descriptor 3 is one of node's own), or another number:
  // refused before anything is unpacked, never handed on
  put(path.join(dir, 'rel'), rel.files);
  for (const fd of ['3', '4', 'x']) {
    const bad = run(['--into', path.join(dir, `run-fd-${fd}`)], { env: { ...process.env, DESK_ROOM_KEY_FD: fd } });
    assert.equal(bad.status, 2, bad.stdout + bad.stderr); assert.match(bad.stdout, /REFUSED: DESK_ROOM_KEY_FD is .*, not the launcher's pipe on descriptor 3/);
    assert.ok(!fs.existsSync(path.join(dir, `run-fd-${fd}`)));
  }
  // a relative folder is the runner's own working folder's
  put(path.join(dir, 'rel'), rel.files);
  const relative = spawnSync(process.execPath, [RUNNER, '--release', 'rel', '--trust', 'trust.json', '--into', 'run-4'], { cwd: dir, encoding: 'utf8', timeout: 60000 });
  assert.equal(relative.status, 0, relative.stdout + relative.stderr);
  assert.match(relative.stdout, new RegExp(`product: release ${rel.r.commit} from ${path.join(dir, 'rel').replace(/[.]/g, '\\.')} in ${path.join(dir, 'run-4').replace(/[.]/g, '\\.')}, descriptor 3: none\\n`), 'the folder of the release is given whole');
});
