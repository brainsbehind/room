'use strict';
// 14.12.2026, step 5 «Запечатана кімната» (ops/room/README.md «A release»; decisions 40 and 42
// of 12.12.2026): ops/room/release.js makes what the room's runner takes (release.json, release.sig, archive.tar,
// entry.json) and puts an image's manifest into the same log. Here with a made-up log in Rekor v1's shape
// (test/fake-rekor.js), a made-up Key Vault and a made-up machine identity, all on 127.0.0.1; nothing goes to the public
// log, to Azure or anywhere else:
//   · a release made, signed by a key file or in the vault, logged and checked holds for the runner itself;
//   · what goes to the log is a hashedrekord of the statement's SHA-256, the signature and the release key, nothing of
//     the statement or the archive; --dry-run sends nothing;
//   · a key that is not the release key trust.json names signs nothing; a key or token file others may read, a vault
//     or a log by plain http elsewhere than this machine, a key id without its version: refused before anything is
//     asked; the token is never printed;
//   · the log down a while is asked again; an entry it holds already is taken back (409); an answer without its proof
//     is asked for again; an answer that does not hold is kept aside, never as entry.json; a release the runner would
//     refuse is never sent;
//   · an image's manifest: a prod one only, signed and logged the same way, and checked.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');
const { execFileSync, execFile } = require('node:child_process');
const { tmpdir } = require('./tmp');
const { fakeLog, fakeRekor, sha, ec, pem } = require('./fake-rekor');
const R = require('../ops/room/runner/runner');
const REL = require('../ops/room/release');

const TOOL = path.join(__dirname, '..', 'ops', 'room', 'release.js');
const RUNNER = path.join(__dirname, '..', 'ops', 'room', 'runner', 'runner.js');
const REPO = 'brainsbehind/workspace';
const VERSION = 'a'.repeat(32);

/** The tool, run as it is run (a process of its own), while this one's made-up services answer. */
function run(args, env = {}) {
  return new Promise((resolve) => {
    execFile(process.execPath, [TOOL, ...args], { encoding: 'utf8', timeout: 60000, env: { ...process.env, BBROOM_RETRY_MS: '1', BBROOM_IMDS: '', ...env } }, (err, stdout, stderr) => {
      resolve({ status: err ? (typeof err.code === 'number' ? err.code : -1) : 0, stdout, stderr });
    });
  });
}

const git = (dir, ...args) => String(execFileSync('git', ['-C', dir, '-c', 'user.name=dev', '-c', 'user.email=dev@example.com', ...args])).trim();
function repo(files = { 'server.js': 'process.stdout.write("product\\n");\n', 'lib/a.js': 'module.exports = 1;\n' }) {
  const dir = tmpdir('room-release-repo-');
  execFileSync('git', ['init', '-q', '-b', 'main', dir]);
  for (const [n, c] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(dir, n)), { recursive: true }); fs.writeFileSync(path.join(dir, n), c); }
  git(dir, 'add', '-A'); git(dir, 'commit', '-q', '-m', 'made up');
  return { dir, commit: git(dir, 'rev-parse', 'HEAD') };
}

/** A made-up place: a release key (in a file, 600), a log, trust.json naming both. */
async function place({ log = fakeLog(), rekorOpts = {} } = {}) {
  const dir = tmpdir('room-release-');
  const key = ec();
  const keyFile = path.join(dir, 'release-key.pem');
  fs.writeFileSync(keyFile, key.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  const trust = { repo: REPO, release_key: pem(key.publicKey), log: log.trust };
  fs.writeFileSync(path.join(dir, 'trust.json'), JSON.stringify(trust));
  const rekor = await fakeRekor(log, rekorOpts);
  return { dir, key, keyFile, trustFile: path.join(dir, 'trust.json'), trust, log, rekor };
}

/** A made-up Key Vault with one EC P-256 key, and a made-up machine identity, on 127.0.0.1. The vault signs a SHA-256
 * only of bytes it is shown (`know`): Node signs no digest made elsewhere, and the tests know what is signed. */
async function fakeVault({ key = ec(), name = 'bb-release', version = VERSION, token = `made-up-token-${crypto.randomBytes(16).toString('hex')}`, kidOverride, signKid, badLength, signOther, kty = 'EC-HSM' } = {}) {
  const seen = []; const known = [];
  const jwk = key.publicKey.export({ format: 'jwk' });
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      seen.push({ method: req.method, url: req.url, body, headers: req.headers });
      const send = (code, j) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(j)); };
      if (req.url.startsWith('/metadata/identity/oauth2/token')) {
        if (req.headers.metadata !== 'true') return send(400, { error: 'no Metadata header' });
        return send(200, { access_token: token, resource: 'https://vault.azure.net', token_type: 'Bearer' });
      }
      if (req.headers.authorization !== `Bearer ${token}`) return send(401, { error: { code: 'Unauthorized', message: 'made-up vault: no token' } });
      const kid = `${base}/keys/${name}/${version}`;
      if (req.method === 'GET' && req.url === `/keys/${name}/${version}?api-version=7.4`) return send(200, { key: { kid: kidOverride || kid, kty, crv: 'P-256', x: jwk.x, y: jwk.y, key_ops: ['sign', 'verify'] }, attributes: { enabled: true } });
      if (req.method === 'POST' && req.url === `/keys/${name}/${version}/sign?api-version=7.4`) {
        const j = JSON.parse(body);
        const bytes = known.map((f) => fs.readFileSync(f)).find((b) => sha(b).toString('base64url') === j.value);
        if (j.alg !== 'ES256' || !bytes) return send(400, { error: { code: 'BadParameter', message: 'made-up vault: not a digest it knows' } });
        let raw = crypto.sign('sha256', signOther ? Buffer.from('something else') : bytes, { key: key.privateKey, dsaEncoding: 'ieee-p1363' });
        if (badLength) raw = raw.subarray(0, 63);
        return send(200, { kid: signKid || kidOverride || kid, value: raw.toString('base64url') });
      }
      return send(404, { error: { code: 'NotFound', message: 'made-up vault: no such key' } });
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  return { key, token, seen, base, kid: `${base}/keys/${name}/${version}`, know: (f) => known.push(f), close: () => new Promise((resolve) => server.close(resolve)) };
}

const tokenFile = (dir, token, mode = 0o600) => { const f = path.join(dir, `token-${mode.toString(8)}`); fs.writeFileSync(f, `${token}\n`, { mode }); fs.chmodSync(f, mode); return f; };
const posts = (rekor) => rekor.seen.filter((r) => r.method === 'POST');
const runnerCheck = (out, trustFile) => new Promise((resolve) => execFile(process.execPath, [RUNNER, '--release', out, '--trust', trustFile, '--check'], { encoding: 'utf8' }, (err, stdout, stderr) => resolve({ status: err ? err.code : 0, stdout, stderr })));

test('a release made, signed with a key file, logged and checked holds for the runner itself; the log gets the hash, the signature and the key, nothing else', async () => {
  const p = await place();
  const r = repo();
  const out = path.join(p.dir, 'rel-1');
  try {
    const m = await run(['make', '--git', r.dir, '--commit', 'HEAD', '--repo', REPO, '--out', out, '--made', '2026-12-14T10:00:00Z']);
    assert.equal(m.status, 0, m.stdout + m.stderr);
    assert.match(m.stdout, new RegExp(`^bbroom-release: made ${out.replace(/[.]/g, '\\.')}: ${REPO} ${r.commit} made 2026-12-14T10:00:00Z, archive [0-9a-f]{16}, 2 files\\n$`));
    const archive = execFileSync('git', ['-C', r.dir, 'archive', '--format=tar', r.commit]);
    assert.ok(fs.readFileSync(path.join(out, 'archive.tar')).equals(archive), 'the archive is git archive\'s of the commit');
    assert.equal(fs.readFileSync(path.join(out, 'release.json'), 'utf8'), R.canonical({ archive_sha256: sha(archive).toString('hex'), commit: r.commit, kind: R.KIND, made: '2026-12-14T10:00:00Z', repo: REPO }));
    const s = await run(['sign', '--out', out, '--trust', p.trustFile, '--key', `file:${p.keyFile}`]);
    assert.equal(s.status, 0, s.stdout + s.stderr);
    const sig = Buffer.from(fs.readFileSync(path.join(out, 'release.sig'), 'utf8').trim(), 'base64');
    assert.ok(crypto.verify('sha256', fs.readFileSync(path.join(out, 'release.json')), { key: p.key.publicKey, dsaEncoding: 'der' }, sig));
    const l = await run(['log', '--out', out, '--trust', p.trustFile, '--rekor', p.rekor.url]);
    assert.equal(l.status, 0, l.stdout + l.stderr);
    assert.match(l.stdout, /^bbroom-release: in the log at 1000005 \(a tree of 7\), at 2026-12-10T10:53:20Z\n$/);
    assert.equal(posts(p.rekor).length, 1);
    const sent = JSON.parse(posts(p.rekor)[0].body);
    assert.deepEqual(sent, { apiVersion: '0.0.1', kind: 'hashedrekord', spec: { data: { hash: { algorithm: 'sha256', value: sha(fs.readFileSync(path.join(out, 'release.json'))).toString('hex') } }, signature: { content: sig.toString('base64'), publicKey: { content: Buffer.from(pem(p.key.publicKey)).toString('base64') } } } });
    assert.doesNotMatch(posts(p.rekor)[0].body, new RegExp(`${r.commit}|brainsbehind|server\\.js`), 'nothing of the statement or the archive itself');
    const c = await run(['check', '--out', out, '--trust', p.trustFile]);
    assert.equal(c.status, 0, c.stdout + c.stderr);
    assert.match(c.stdout, new RegExp(`^bbroom-release: release ${r.commit} made 2026-12-14T10:00:00Z: holds: signed by the release key, in the log at 1000005 \\(a tree of 7\\), archive [0-9a-f]{16}, 2 files\\n$`));
    const rc = await runnerCheck(out, p.trustFile);
    assert.equal(rc.status, 0, rc.stdout + rc.stderr);
    assert.match(rc.stdout, new RegExp(`^bbroom-runner: release ${r.commit} made 2026-12-14T10:00:00Z: signed by the release key, in the log at 1000005`));
    // the folder: the four files the runner reads, readable by anybody (they are public), nothing else
    assert.deepEqual(fs.readdirSync(out).sort(), ['archive.tar', 'entry.json', 'release.json', 'release.sig']);
    for (const f of fs.readdirSync(out)) assert.equal(fs.statSync(path.join(out, f)).mode & 0o777, 0o644, f);
    assert.equal(fs.statSync(out).mode & 0o777, 0o755);
    // the same release logged again: the log's own record of it is taken back (409), nothing new in the log
    const size = p.log.leaves.length;
    fs.rmSync(path.join(out, 'entry.json'));
    const again = await run(['log', '--out', out, '--trust', p.trustFile, '--rekor', p.rekor.url]);
    assert.equal(again.status, 0, again.stdout + again.stderr);
    assert.equal(p.log.leaves.length, size);
    assert.equal(Object.keys(JSON.parse(fs.readFileSync(path.join(out, 'entry.json'), 'utf8')))[0], p.log.uuid(5));
    assert.deepEqual(p.rekor.seen.slice(-2).map((x) => x.method), ['POST', 'GET']);
    // --last: an older release than the one run before does not hold
    fs.writeFileSync(path.join(p.dir, 'last.json'), JSON.stringify({ made: '2026-12-15T00:00:00Z', commit: r.commit }));
    const older = await run(['check', '--out', out, '--trust', p.trustFile, '--last', path.join(p.dir, 'last.json')]);
    assert.equal(older.status, 2); assert.match(older.stdout, /REFUSED: release\.json: older/);
    fs.writeFileSync(path.join(p.dir, 'junk.json'), '{}');
    assert.equal((await run(['check', '--out', out, '--trust', p.trustFile, '--last', path.join(p.dir, 'junk.json')])).status, 3);
  } finally { await p.rekor.close(); }
});

test('the release key in Key Vault: signs in the vault (ES256 of the SHA-256), with the token of a file or of the machine\'s identity, never printed; the log down a while is asked again', async () => {
  const vault = await fakeVault();
  const log = fakeLog();
  const p = await place({ log, rekorOpts: { fail: 2 } });
  // (trust.json names the vault's key as the release key)
  p.trust.release_key = pem(vault.key.publicKey);
  fs.writeFileSync(p.trustFile, JSON.stringify(p.trust));
  const r = repo();
  try {
    const out = path.join(p.dir, 'rel-vault');
    vault.know(path.join(out, 'release.json'));
    const t = tokenFile(p.dir, vault.token);
    const rel = await run(['release', '--git', r.dir, '--commit', r.commit, '--out', out, '--trust', p.trustFile, '--key', vault.kid, '--token-file', t, '--rekor', p.rekor.url]);
    assert.equal(rel.status, 0, rel.stdout + rel.stderr);
    assert.match(rel.stdout, /bbroom-release: made .*\nbbroom-release: signed release\.json \([0-9a-f]{16}\) with the release key\nbbroom-release: in the log at \d+ .*\nbbroom-release: release [0-9a-f]{40} made \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ: holds: /);
    assert.ok(!(rel.stdout + rel.stderr).includes(vault.token), 'the token is never printed');
    // (made now, to the second)
    const made = JSON.parse(fs.readFileSync(path.join(out, 'release.json'), 'utf8')).made;
    assert.ok(Math.abs(Date.parse(made) - Date.now()) < 120000, made);
    // the vault: the key read, then one ES256 signature of release.json's SHA-256; the log: twice down, then taken
    assert.deepEqual(vault.seen.map((x) => `${x.method} ${x.url}`), [`GET /keys/bb-release/${VERSION}?api-version=7.4`, `POST /keys/bb-release/${VERSION}/sign?api-version=7.4`]);
    assert.deepEqual(JSON.parse(vault.seen[1].body), { alg: 'ES256', value: sha(fs.readFileSync(path.join(out, 'release.json'))).toString('base64url') });
    assert.equal(posts(p.rekor).length, 3, 'two answers 503, then taken');
    assert.equal((await runnerCheck(out, p.trustFile)).status, 0);
    // the machine's identity (IMDS): asked for a token for the vault with Metadata: true
    const out2 = path.join(p.dir, 'rel-imds');
    vault.know(path.join(out2, 'release.json'));
    const im = await run(['release', '--git', r.dir, '--commit', r.commit, '--out', out2, '--trust', p.trustFile, '--key', vault.kid, '--rekor', p.rekor.url, '--made', '2026-12-14T11:00:00Z'], { BBROOM_IMDS: vault.base });
    assert.equal(im.status, 0, im.stdout + im.stderr);
    const asked = vault.seen.find((x) => x.url.startsWith('/metadata/'));
    assert.equal(asked.url, '/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fvault.azure.net');
    assert.equal(asked.headers.metadata, 'true');
    assert.ok(!(im.stdout + im.stderr).includes(vault.token));
    // a made-up identity elsewhere than this machine is not taken
    const far = await run(['sign', '--out', out2, '--trust', p.trustFile, '--key', vault.kid], { BBROOM_IMDS: 'https://example.com' });
    assert.equal(far.status, 3, far.stdout + far.stderr); assert.match(far.stderr, /only a made-up identity on this machine/);
    // (a port that was free a moment ago: fetch refuses port 9 and the like by itself)
    const closed = await new Promise((resolve) => { const srv = http.createServer(); srv.listen(0, '127.0.0.1', () => { const { port } = srv.address(); srv.close(() => resolve(port)); }); });
    // no token at all (no file, no identity here): refused, nothing signed
    const none = await run(['sign', '--out', out2, '--trust', p.trustFile, '--key', vault.kid], { BBROOM_IMDS: `http://127.0.0.1:${closed}` });
    assert.equal(none.status, 2, none.stdout + none.stderr); assert.match(none.stdout, /REFUSED: the machine's identity gave no token \(ECONNREFUSED\): no --token-file and no identity here/);
    // a vault that does not answer: said so, the token never in what is said
    const gone = await run(['sign', '--out', out2, '--trust', p.trustFile, '--key', `http://127.0.0.1:${closed}/keys/bb-release/${VERSION}`, '--token-file', tokenFile(p.dir, vault.token)]);
    assert.equal(gone.status, 2, gone.stdout + gone.stderr); assert.match(gone.stdout, /REFUSED: the vault did not answer \(ECONNREFUSED\)/);
    assert.ok(!(gone.stdout + gone.stderr).includes(vault.token));
    // a wrong token: the vault's no, said
    const bad = await run(['sign', '--out', out2, '--trust', p.trustFile, '--key', vault.kid, '--token-file', tokenFile(p.dir, 'not-the-made-up-token-at-all')]);
    assert.equal(bad.status, 2); assert.match(bad.stdout, /REFUSED: the vault did not give the key \(401: made-up vault: no token\)/);
  } finally { await p.rekor.close(); await vault.close(); }
});

test('a key the room does not trust signs nothing; the vault naming another key, or a cut signature: refused, nothing written', async () => {
  const p = await place();
  const r = repo();
  const out = path.join(p.dir, 'rel');
  try {
    assert.equal((await run(['make', '--git', r.dir, '--commit', r.commit, '--repo', REPO, '--out', out])).status, 0);
    // another key file
    const other = path.join(p.dir, 'other.pem');
    fs.writeFileSync(other, ec().privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    const o = await run(['sign', '--out', out, '--trust', p.trustFile, '--key', `file:${other}`]);
    assert.equal(o.status, 2); assert.match(o.stdout, /REFUSED: --key \(a key file\) is not the release key trust\.json names/);
    assert.ok(!fs.existsSync(path.join(out, 'release.sig')));
    // the vault's key is not the release key
    const v1 = await fakeVault();
    try {
      const t = tokenFile(p.dir, v1.token);
      const x = await run(['sign', '--out', out, '--trust', p.trustFile, '--key', v1.kid, '--token-file', t]);
      assert.equal(x.status, 2); assert.match(x.stdout, /REFUSED: --key \(bb-release\/a{32}\) is not the release key trust\.json names/);
      assert.equal(v1.seen.filter((s) => s.method === 'POST').length, 0, 'nothing asked to be signed');
    } finally { await v1.close(); }
    // the vault naming another key than the one asked for, or giving 63 bytes for a signature
    for (const [opts, re] of [
      [{ kidOverride: 'https://kv-x.vault.azure.net/keys/bb-release/b'.padEnd(78, 'b') }, /the vault gave another key than the one named/],
      [{ signKid: 'https://kv-x.vault.azure.net/keys/bb-release/c'.padEnd(78, 'c') }, /the vault signed with another key than the one named/],
      [{ badLength: true }, /not an ES256 one \(64 bytes\)/],
      [{ signOther: true }, /the signature made is not the release key's/],
      [{ kty: 'RSA-HSM' }, /the vault's key is not an EC P-256 one \(RSA-HSM P-256\)/],
    ]) {
      const v = await fakeVault({ key: p.key, ...opts });
      try {
        v.know(path.join(out, 'release.json'));
        const x = await run(['sign', '--out', out, '--trust', p.trustFile, '--key', v.kid, '--token-file', tokenFile(p.dir, v.token)]);
        assert.equal(x.status, 2, x.stdout + x.stderr); assert.match(x.stdout, re);
        assert.ok(!fs.existsSync(path.join(out, 'release.sig')));
      } finally { await v.close(); }
    }
    assert.equal(p.rekor.seen.length, 0, 'the log was never asked');
  } finally { await p.rekor.close(); }
});

test('refused before anything is asked: key or token files others may read, plain http elsewhere, a key id without its version, flags wrong', async () => {
  const p = await place();
  const r = repo();
  const out = path.join(p.dir, 'rel');
  try {
    assert.equal((await run(['make', '--git', r.dir, '--commit', r.commit, '--repo', REPO, '--out', out])).status, 0);
    fs.chmodSync(p.keyFile, 0o640);
    const k = await run(['sign', '--out', out, '--trust', p.trustFile, '--key', `file:${p.keyFile}`]);
    assert.equal(k.status, 3); assert.match(k.stderr, /may be read by others than its owner \(mode 640\): chmod 600 first/);
    fs.chmodSync(p.keyFile, 0o600);
    const rsaFile = path.join(p.dir, 'rsa.pem');
    fs.writeFileSync(rsaFile, crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    const junk = await run(['sign', '--out', out, '--trust', p.trustFile, '--key', `https://kv-bb.vault.azure.net/keys/bb-release/${VERSION}`, '--token-file', tokenFile(p.dir, 'not a token: spaces and all')]);
    assert.equal(junk.status, 3); assert.match(junk.stderr, /--token-file: not a bearer token/);
    const t = await run(['sign', '--out', out, '--trust', p.trustFile, '--key', `https://kv-bb.vault.azure.net/keys/bb-release/${VERSION}`, '--token-file', tokenFile(p.dir, 'x'.repeat(40), 0o644)]);
    assert.equal(t.status, 3); assert.match(t.stderr, /--token-file: .* may be read by others/);
    for (const [key, re] of [
      [`http://kv-bb.vault.azure.net/keys/bb-release/${VERSION}`, /https only/],
      [`https://kv-bb.example.com/keys/bb-release/${VERSION}`, /a Key Vault key id with its version/],
      ['https://kv-bb.vault.azure.net/keys/bb-release', /a Key Vault key id with its version/],
      [`https://kv-bb.vault.azure.net/keys/bb-release/${VERSION}?x=1`, /a Key Vault key id with its version/],
      [`https://user:pw@kv-bb.vault.azure.net/keys/bb-release/${VERSION}`, /no user, password/],
      ['file:/nonexistent/key.pem', /cannot be read/],
      ['https://kv-bb.vault.azure.net/keys/bb-release/abc', /a Key Vault key id with its version/],
      [`file:${rsaFile}`, /--key: not an ECDSA P-256 key/],
    ]) {
      const x = await run(['sign', '--out', out, '--trust', p.trustFile, '--key', key]);
      assert.equal(x.status, 3, `${key}: ${x.stdout}${x.stderr}`); assert.match(x.stderr, re, key);
    }
    const plain = await run(['log', '--out', out, '--trust', p.trustFile, '--rekor', 'http://rekor.example.com']);
    assert.equal(plain.status, 3); assert.match(plain.stderr, /--rekor: https only/);
    for (const [args, re] of [
      [['make', '--git', r.dir, '--commit', r.commit, '--repo', REPO, '--out', out], /there already and not empty/],
      [['make', '--git', r.dir, '--commit', 'nope', '--repo', REPO, '--out', path.join(p.dir, 'x')], /not a commit of/],
      [['make', '--git', r.dir, '--commit', '--all', '--repo', REPO, '--out', path.join(p.dir, 'x')], /--commit: no value/],
      [['make', '--git', r.dir, '--commit', r.commit, '--repo', 'nobody', '--out', path.join(p.dir, 'x')], /--repo: <owner>\/<name>/],
      [['make', '--git', r.dir, '--commit', r.commit, '--repo', REPO, '--out', path.join(p.dir, 'x'), '--made', '2026-12-14 10:00'], /--made: a UTC time/],
      [['release', '--git', r.dir, '--commit', r.commit, '--repo', REPO, '--out', path.join(p.dir, 'x'), '--trust', p.trustFile, '--key', `file:${p.keyFile}`, '--rekor', p.rekor.url], /no --repo/],
      [['sign', '--out', out, '--trust', p.trustFile, '--key', `file:${p.keyFile}`, '--key', `file:${p.keyFile}`], /--key twice/],
      [['sign', '--out', out, '--trust', p.trustFile, '--keys', 'x'], /--keys: not a flag/],
      [['sign', '--out', out, '--key', `file:${p.keyFile}`], /--trust <trust\.json>/],
      [['sign', '--out', out, '--trust', path.join(p.dir, 'none.json'), '--key', `file:${p.keyFile}`], /not a trust\.json/],
      [['log', '--out', out, '--trust', p.trustFile], /--rekor is needed/],
      [['publish'], /a command: make, sign, log, check, release, image, trust or put/],
      [['put', '--out', out, '--trust', p.trustFile], /put: --to is needed/],
      [['put', '--out', out, '--to', path.join(p.dir, 'src')], /put: --trust <trust\.json>/],
      [['put', '--out', out, '--trust', p.trustFile, '--to', 'http://storage.example.com/c'], /--to: https only/],
      [['put', '--out', out, '--trust', p.trustFile, '--to', 'https://a.blob.core.windows.net/c?sig=x'], /--to: an address with no query/],
      [['put', '--out', out, '--trust', p.trustFile, '--to', 'src'], /--to: a folder \(an absolute path\)/],
      [['put', '--out', out, '--trust', p.trustFile, '--to', path.join(p.dir, 'src'), '--token-file', p.keyFile + '.none'], /--token-file: .* cannot be read/],
      [['release', '--git', r.dir, '--commit', r.commit, '--out', path.join(p.dir, 'x'), '--trust', p.trustFile, '--key', `https://kv-bb.example.com/keys/k/${VERSION}`, '--rekor', p.rekor.url], /a Key Vault key id with its version/],
      [['release', '--git', r.dir, '--commit', r.commit, '--out', path.join(p.dir, 'x'), '--trust', p.trustFile, '--key', `file:${p.keyFile}`, '--rekor', 'http://rekor.example.com'], /--rekor: https only/],
      [['image', '--manifest', p.keyFile, '--out', path.join(p.dir, 'x'), '--trust', p.trustFile, '--key', `file:${p.keyFile}`, '--rekor', 'ftp://rekor.example.com'], /--rekor: https only/],
    ]) {
      const x = await run(args);
      assert.equal(x.status, 3, `${args.join(' ')}: ${x.stdout}${x.stderr}`); assert.match(x.stderr, re, args.join(' '));
    }
    assert.ok(!fs.existsSync(path.join(p.dir, 'x')), 'no folder made by a use refused');
    assert.equal(p.rekor.seen.length, 0);
  } finally { await p.rekor.close(); }
});

test('the log: --dry-run sends nothing; a release the runner would refuse is never sent; an answer that does not hold is kept aside; a no and an outage are said', async () => {
  const p = await place();
  const r = repo();
  const out = path.join(p.dir, 'rel');
  try {
    assert.equal((await run(['make', '--git', r.dir, '--commit', r.commit, '--repo', REPO, '--out', out])).status, 0);
    assert.equal((await run(['sign', '--out', out, '--trust', p.trustFile, '--key', `file:${p.keyFile}`])).status, 0);
    const dry = await run(['log', '--out', out, '--trust', p.trustFile, '--rekor', p.rekor.url, '--dry-run']);
    assert.equal(dry.status, 0, dry.stdout + dry.stderr);
    assert.equal(p.rekor.seen.length, 0, 'nothing sent');
    const lines = dry.stdout.trim().split('\n');
    assert.equal(lines[0], `bbroom-release: dry run: nothing sent; to ${p.rekor.url} would go:`);
    assert.equal(JSON.parse(lines[1]).kind, 'hashedrekord');
    assert.ok(!fs.existsSync(path.join(out, 'entry.json')));
    // the archive changed after it was signed, or the statement: never sent; and never signed again
    const tar = fs.readFileSync(path.join(out, 'archive.tar'));
    fs.writeFileSync(path.join(out, 'archive.tar'), Buffer.concat([tar, Buffer.alloc(512)]));
    const sigWas = fs.readFileSync(path.join(out, 'release.sig'));
    const resign = await run(['sign', '--out', out, '--trust', p.trustFile, '--key', `file:${p.keyFile}`]);
    assert.equal(resign.status, 2); assert.match(resign.stdout, /REFUSED: archive\.tar: not the archive release\.json names/);
    assert.ok(fs.readFileSync(path.join(out, 'release.sig')).equals(sigWas), 'release.sig as it was');
    const changed = await run(['log', '--out', out, '--trust', p.trustFile, '--rekor', p.rekor.url]);
    assert.equal(changed.status, 2); assert.match(changed.stdout, /REFUSED: archive\.tar: not the archive release\.json names/);
    fs.writeFileSync(path.join(out, 'archive.tar'), tar);
    const st = fs.readFileSync(path.join(out, 'release.json'));
    fs.writeFileSync(path.join(out, 'release.json'), Buffer.from(st.toString().replace(/"made":"[^"]+"/, '"made":"2030-01-01T00:00:00Z"')));
    const resigned = await run(['log', '--out', out, '--trust', p.trustFile, '--rekor', p.rekor.url]);
    assert.equal(resigned.status, 2); assert.match(resigned.stdout, /REFUSED: release\.json: its signature is not the release key's: not sent/);
    fs.writeFileSync(path.join(out, 'release.json'), st);
    assert.equal(p.rekor.seen.length, 0);
  } finally { await p.rekor.close(); }
  // a log that answers with another entry: kept as entry.refused.json, never entry.json
  for (const [opts, re, status] of [
    [{ wrong: true }, /REFUSED: the log's answer does not hold \(entry\.json: the log's entry is of another release\); kept as entry\.refused\.json/, 2],
    [{ reject: true }, /REFUSED: the log did not take the entry \(400: unmarshalling entry: not a hashedrekord 0\.0\.1\)/, 2],
    [{ fail: 99 }, /REFUSED: the log did not answer after 6 tries \(503: made-up outage\)/, 2],
    [{ noProof: true }, /in the log at/, 0],
  ]) {
    const q = await place({ rekorOpts: opts });
    try {
      const o = path.join(q.dir, 'rel');
      assert.equal((await run(['make', '--git', r.dir, '--commit', r.commit, '--repo', REPO, '--out', o])).status, 0);
      assert.equal((await run(['sign', '--out', o, '--trust', q.trustFile, '--key', `file:${q.keyFile}`])).status, 0);
      const x = await run(['log', '--out', o, '--trust', q.trustFile, '--rekor', q.rekor.url]);
      assert.equal(x.status, status, JSON.stringify(opts) + x.stdout + x.stderr); assert.match(x.stdout, re);
      assert.equal(fs.existsSync(path.join(o, 'entry.json')), status === 0, JSON.stringify(opts));
      assert.equal(fs.existsSync(path.join(o, 'entry.refused.json')), Boolean(opts.wrong));
      if (opts.noProof) assert.deepEqual(q.rekor.seen.map((s) => s.method), ['POST', 'GET'], 'asked again for its proof');
    } finally { await q.rekor.close(); }
  }
});

test('an entry the log holds already (409): found by its Location, or by the UUID the log names when it gives none; a Location elsewhere is not followed', async () => {
  const r = repo();
  for (const [location, ok] of [[null, true], ['http://example.com/api/v1/log/entries/' + 'a'.repeat(64), false], ['/api/v1/log/somewhere-else', false]]) {
    const q = await place({ rekorOpts: { location } });
    try {
      const o = path.join(q.dir, 'rel');
      assert.equal((await run(['make', '--git', r.dir, '--commit', r.commit, '--repo', REPO, '--out', o])).status, 0);
      assert.equal((await run(['sign', '--out', o, '--trust', q.trustFile, '--key', `file:${q.keyFile}`])).status, 0);
      assert.equal((await run(['log', '--out', o, '--trust', q.trustFile, '--rekor', q.rekor.url])).status, 0);
      const first = fs.readFileSync(path.join(o, 'entry.json'), 'utf8');
      fs.rmSync(path.join(o, 'entry.json'));
      const x = await run(['log', '--out', o, '--trust', q.trustFile, '--rekor', q.rekor.url]);
      assert.equal(x.status, ok ? 0 : 2, `${location}: ${x.stdout}${x.stderr}`);
      if (ok) assert.equal(Object.keys(JSON.parse(fs.readFileSync(path.join(o, 'entry.json'), 'utf8')))[0], Object.keys(JSON.parse(first))[0]);
      else { assert.match(x.stdout, /REFUSED: the log holds this entry already and did not say where/); assert.ok(!fs.existsSync(path.join(o, 'entry.json'))); }
      assert.ok(q.rekor.seen.every((s) => !/example\.com/.test(s.url)), 'nothing asked elsewhere');
    } finally { await q.rekor.close(); }
  }
});

test('what the room would not take is never signed or sent: a release without the file the room starts, a debug image\'s manifest', async () => {
  const p = await place();
  try {
    const r = repo({ 'lib/a.js': 'module.exports = 1;\n' });
    const out = path.join(p.dir, 'rel');
    assert.equal((await run(['make', '--git', r.dir, '--commit', r.commit, '--repo', REPO, '--out', out])).status, 0);
    const sg = await run(['sign', '--out', out, '--trust', p.trustFile, '--key', `file:${p.keyFile}`]);
    assert.equal(sg.status, 2); assert.match(sg.stdout, /REFUSED: archive\.tar: no server\.js, the file the room starts/);
    assert.ok(!fs.existsSync(path.join(out, 'release.sig')), 'not signed');
    // signed by hand all the same: not sent
    fs.writeFileSync(path.join(out, 'release.sig'), crypto.sign('sha256', fs.readFileSync(path.join(out, 'release.json')), { key: p.key.privateKey, dsaEncoding: 'der' }).toString('base64'));
    const x = await run(['log', '--out', out, '--trust', p.trustFile, '--rekor', p.rekor.url]);
    assert.equal(x.status, 2); assert.match(x.stdout, /REFUSED: archive\.tar: no server\.js, the file the room starts/);
    // an image's folder made by hand with a debug manifest, signed by the release key: not sent
    const img = path.join(p.dir, 'img'); fs.mkdirSync(img);
    const pcr = crypto.randomBytes(32);
    const m = Buffer.from(JSON.stringify({ image: 'room-debug', variant: 'debug', pcr4_hex: pcr.toString('hex'), pcr4_b64: pcr.toString('base64') }));
    fs.writeFileSync(path.join(img, 'manifest.json'), m);
    fs.writeFileSync(path.join(img, 'manifest.sig'), crypto.sign('sha256', m, { key: p.key.privateKey, dsaEncoding: 'der' }).toString('base64'));
    const y = await run(['log', '--out', img, '--trust', p.trustFile, '--rekor', p.rekor.url]);
    assert.equal(y.status, 2); assert.match(y.stdout, /REFUSED: manifest\.json: only a prod image's manifest is published/);
    assert.equal(p.rekor.seen.length, 0);
  } finally { await p.rekor.close(); }
});

test('make: an archive the runner would refuse (a link in the commit) is never made', async () => {
  const r = repo();
  fs.symlinkSync('lib/a.js', path.join(r.dir, 'link.js'));
  git(r.dir, 'add', '-A'); git(r.dir, 'commit', '-q', '-m', 'a link');
  const out = path.join(tmpdir('room-release-link-'), 'rel');
  const x = await run(['make', '--git', r.dir, '--commit', 'HEAD', '--repo', REPO, '--out', out]);
  assert.equal(x.status, 2, x.stdout + x.stderr); assert.match(x.stdout, /REFUSED: the runner would refuse this archive: archive\.tar: link\.js is not a file or a folder/);
  assert.ok(!fs.existsSync(out));
});

test('an image\'s manifest (decision 42): a prod one, signed by the release key and logged, then checked; a debug one or one that does not add up is never sent', async () => {
  const p = await place();
  try {
    const pcr = crypto.randomBytes(32);
    const manifest = Buffer.from(`${JSON.stringify({ image: 'room-prod', variant: 'prod', pcr4_hex: pcr.toString('hex').toUpperCase(), pcr4_b64: pcr.toString('base64'), inputs: { kernel: 'made up' } }, null, 2)}\n`);
    const mf = path.join(p.dir, 'manifest-prod.json'); fs.writeFileSync(mf, manifest);
    const out = path.join(p.dir, 'image-1');
    const x = await run(['image', '--manifest', mf, '--out', out, '--trust', p.trustFile, '--key', `file:${p.keyFile}`, '--rekor', p.rekor.url]);
    assert.equal(x.status, 0, x.stdout + x.stderr);
    assert.match(x.stdout, new RegExp(`signed the manifest of room-prod \\(PCR 4 ${pcr.toString('base64').replace(/[+/]/g, '\\$&')}\\) with the release key\\n.*in the log at \\d+.*\\n.*image room-prod PCR 4 .*: signed by the release key, in the log at`));
    assert.deepEqual(fs.readdirSync(out).sort(), ['entry.json', 'manifest.json', 'manifest.sig']);
    assert.ok(fs.readFileSync(path.join(out, 'manifest.json')).equals(manifest), 'the manifest\'s bytes as the build wrote them');
    assert.equal(JSON.parse(posts(p.rekor)[0].body).spec.data.hash.value, sha(manifest).toString('hex'));
    const c = await run(['check', '--out', out, '--trust', p.trustFile]);
    assert.equal(c.status, 0, c.stdout + c.stderr);
    // the manifest changed after: its check does not hold
    fs.writeFileSync(path.join(out, 'manifest.json'), Buffer.from(manifest.toString().replace('made up', 'made up too')));
    const ch = await run(['check', '--out', out, '--trust', p.trustFile]);
    assert.equal(ch.status, 2); assert.match(ch.stdout, /REFUSED: manifest\.sig: not the release key's signature of manifest\.json/);
    const sent = posts(p.rekor).length;
    for (const [m, re] of [
      [{ image: 'room-debug', variant: 'debug', pcr4_hex: pcr.toString('hex'), pcr4_b64: pcr.toString('base64') }, /only a prod image's manifest is published \(this is debug\)/],
      [{ image: 'room-prod', variant: 'prod', pcr4_hex: crypto.randomBytes(32).toString('hex'), pcr4_b64: pcr.toString('base64') }, /its PCR 4 in hex and in base64 differ/],
      [{ image: 'room-prod', variant: 'prod', pcr4_hex: 'ab', pcr4_b64: 'qw==' }, /no PCR 4/],
    ]) {
      fs.writeFileSync(mf, JSON.stringify(m));
      const y = await run(['image', '--manifest', mf, '--out', path.join(p.dir, `image-${crypto.randomBytes(4).toString('hex')}`), '--trust', p.trustFile, '--key', `file:${p.keyFile}`, '--rekor', p.rekor.url]);
      assert.equal(y.status, 2, y.stdout + y.stderr); assert.match(y.stdout, re);
    }
    assert.equal(posts(p.rekor).length, sent, 'none of them sent');
  } finally { await p.rekor.close(); }
});

test('a release carries its image (--image): checked before anything is made, put in image/, checked again, shown on the room\'s page beside the report', async () => {
  const p = await place();
  try {
    const pcr = crypto.randomBytes(32);
    const mf = path.join(p.dir, 'manifest-prod.json');
    fs.writeFileSync(mf, `${JSON.stringify({ image: 'room-prod', variant: 'prod', pcr4_hex: pcr.toString('hex').toUpperCase(), pcr4_b64: pcr.toString('base64') }, null, 2)}\n`);
    const img = path.join(p.dir, 'image-1');
    assert.equal((await run(['image', '--manifest', mf, '--out', img, '--trust', p.trustFile, '--key', `file:${p.keyFile}`, '--rekor', p.rekor.url])).status, 0);
    const r = repo({ 'server.js': 'process.stdout.write(`product: image ${process.env.BBROOM_IMAGE}\\n`);\n' });
    const out = path.join(p.dir, 'rel');
    const x = await run(['release', '--git', r.dir, '--commit', r.commit, '--out', out, '--trust', p.trustFile, '--key', `file:${p.keyFile}`, '--rekor', p.rekor.url, '--image', img]);
    assert.equal(x.status, 0, x.stdout + x.stderr);
    assert.match(x.stdout, /holds: signed by the release key.*\nbbroom-release: image room-prod PCR 4 .*: signed by the release key, in the log at \d+/);
    assert.deepEqual(fs.readdirSync(path.join(out, 'image')).sort(), ['entry.json', 'manifest.json', 'manifest.sig']);
    for (const f of fs.readdirSync(path.join(out, 'image'))) {
      assert.ok(fs.readFileSync(path.join(out, 'image', f)).equals(fs.readFileSync(path.join(img, f))), f);
      assert.equal(fs.statSync(path.join(out, 'image', f)).mode & 0o777, 0o644, f);
    }
    assert.equal(fs.statSync(path.join(out, 'image')).mode & 0o777, 0o755);
    // the runner takes the release with its image, and says so
    const rc = await runnerCheck(out, p.trustFile);
    assert.equal(rc.status, 0, rc.stdout + rc.stderr);
    assert.match(rc.stdout, new RegExp(`; its image PCR 4 ${pcr.toString('base64').replace(/[+/]/g, '\\$&')}, in the log at \\d+\\n$`));
    // and tells the product which manifest it checked (BBROOM_IMAGE), whatever it was given itself
    const ran = await new Promise((resolve) => execFile(process.execPath, [RUNNER, '--release', out, '--trust', p.trustFile, '--into', path.join(p.dir, 'run-1')], { encoding: 'utf8', env: { ...process.env, BBROOM_IMAGE: 'f'.repeat(64) } }, (err, stdout, stderr) => resolve({ status: err ? err.code : 0, stdout, stderr })));
    assert.equal(ran.status, 0, ran.stdout + ran.stderr);
    assert.match(ran.stdout, new RegExp(`product: image ${sha(fs.readFileSync(mf)).toString('hex')}\\n`));
    const plain = path.join(p.dir, 'rel-plain');
    assert.equal((await run(['release', '--git', r.dir, '--commit', r.commit, '--out', plain, '--trust', p.trustFile, '--key', `file:${p.keyFile}`, '--rekor', p.rekor.url])).status, 0);
    const ran2 = await new Promise((resolve) => execFile(process.execPath, [RUNNER, '--release', plain, '--trust', p.trustFile, '--into', path.join(p.dir, 'run-2')], { encoding: 'utf8', env: { ...process.env, BBROOM_IMAGE: 'f'.repeat(64) } }, (err, stdout, stderr) => resolve({ status: err ? err.code : 0, stdout, stderr })));
    assert.equal(ran2.status, 0, ran2.stdout + ran2.stderr);
    assert.match(ran2.stdout, /product: image undefined\n/, 'a release without an image: none, not the runner\'s own');
    // the page: the image beside the report, and whether the two PCR 4 are the same
    const { roomReport } = require('../lib/roomreport');
    const b64u = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const tokenFor = (pcr4) => { const f = path.join(p.dir, `report-${crypto.randomBytes(4).toString('hex')}.jwt`); fs.writeFileSync(f, `${b64u({ alg: 'RS256' })}.${b64u({ iss: 'https://x.attest.azure.net', 'x-ms-azurevm-attested-pcr-values': { pcr4 } })}.c2ln`); return f; };
    const commit = JSON.parse(fs.readFileSync(path.join(out, 'release.json'), 'utf8')).commit;
    // (as the runner hands it to the product: BBROOM_IMAGE, the SHA-256 of the manifest it checked)
    const env = (pcr4) => ({ DESK_ROOM_KEY_FD: '3', BBROOM_RELEASE: commit, BBROOM_RELEASE_DIR: out, BBROOM_ATTESTATION: tokenFor(pcr4), BBROOM_IMAGE: sha(fs.readFileSync(mf)).toString('hex') });
    const same = roomReport({ env: env(pcr.toString('base64')) });
    assert.deepEqual(same.missing, []);
    assert.deepEqual([same.image.image, same.image.pcr4, same.image.same_pcr4], ['room-prod', pcr.toString('base64'), true]);
    assert.equal(roomReport({ env: env(crypto.randomBytes(32).toString('base64')) }).image.same_pcr4, false, 'another image\'s report');
    // the image's folder changed after: the release's check does not hold
    fs.chmodSync(path.join(out, 'image', 'manifest.json'), 0o644);
    fs.writeFileSync(path.join(out, 'image', 'manifest.json'), fs.readFileSync(mf, 'utf8').replace('room-prod', 'room-prod2'));
    const c = await run(['check', '--out', out, '--trust', p.trustFile]);
    assert.equal(c.status, 2); assert.match(c.stdout, /REFUSED: the release's image: image\/manifest\.sig: not the release key's signature of manifest\.json/);
    // and the runner does not take it, nor one whose image/ lacks a file
    const rr = await runnerCheck(out, p.trustFile);
    assert.equal(rr.status, 2); assert.match(rr.stdout, /REFUSED: the release's image: image\/manifest\.sig: not the release key's signature/);
    fs.copyFileSync(path.join(img, 'manifest.json'), path.join(out, 'image', 'manifest.json'));
    assert.equal((await runnerCheck(out, p.trustFile)).status, 0, 'put back');
    fs.rmSync(path.join(out, 'image', 'entry.json'));
    const half = await runnerCheck(out, p.trustFile);
    assert.equal(half.status, 2); assert.match(half.stdout, /REFUSED: image\/entry\.json: not in /);
    // an image's folder that does not hold, or is not one: nothing made
    fs.writeFileSync(path.join(img, 'manifest.json'), fs.readFileSync(mf, 'utf8').replace('room-prod', 'room-prod3'));
    const bad = await run(['release', '--git', r.dir, '--commit', r.commit, '--out', path.join(p.dir, 'rel-2'), '--trust', p.trustFile, '--key', `file:${p.keyFile}`, '--rekor', p.rekor.url, '--image', img]);
    assert.equal(bad.status, 2); assert.match(bad.stdout, /REFUSED: manifest\.sig: not the release key's signature/);
    const notOne = await run(['release', '--git', r.dir, '--commit', r.commit, '--out', path.join(p.dir, 'rel-2'), '--trust', p.trustFile, '--key', `file:${p.keyFile}`, '--rekor', p.rekor.url, '--image', p.dir + '/none']);
    assert.equal(notOne.status, 3); assert.match(notOne.stderr, /--image: .* is not an image's folder/);
    const elsewhere = await run(['make', '--git', r.dir, '--commit', r.commit, '--repo', REPO, '--out', path.join(p.dir, 'rel-2'), '--image', img]);
    assert.equal(elsewhere.status, 3); assert.match(elsewhere.stderr, /make: --image goes with release only/);
    assert.ok(!fs.existsSync(path.join(p.dir, 'rel-2')));
  } finally { await p.rekor.close(); }
});

test('trust: trust.json for the image from the two public keys, as the runner takes it; the log\'s id said to hold against Sigstore\'s own', async () => {
  const dir = tmpdir('room-release-trust-');
  const rk = ec(); const lk = ec();
  fs.writeFileSync(path.join(dir, 'release.pem'), pem(rk.publicKey)); fs.writeFileSync(path.join(dir, 'log.pem'), pem(lk.publicKey));
  const x = await run(['trust', '--repo', REPO, '--release-key', path.join(dir, 'release.pem'), '--log-key', path.join(dir, 'log.pem'), '--log-name', 'rekor.sigstore.dev']);
  assert.equal(x.status, 0, x.stdout + x.stderr);
  const t = JSON.parse(x.stdout);
  assert.deepEqual(Object.keys(t), ['repo', 'release_key', 'log']);
  assert.deepEqual(t.log, { name: 'rekor.sigstore.dev', key: pem(lk.publicKey) });
  R.trustOf(t);
  assert.match(x.stderr, new RegExp(`the log's id ${sha(lk.publicKey.export({ type: 'spki', format: 'der' })).toString('hex')}; the release key's SHA-256 [0-9a-f]{64}\\n$`));
  // an RSA key is not one the runner trusts
  const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  fs.writeFileSync(path.join(dir, 'rsa.pem'), pem(rsa.publicKey));
  const y = await run(['trust', '--repo', REPO, '--release-key', path.join(dir, 'rsa.pem'), '--log-key', path.join(dir, 'log.pem'), '--log-name', 'rekor.sigstore.dev']);
  assert.equal(y.status, 3); assert.match(y.stderr, /not an ECDSA P-256 public key/);
});

test('derOfRaw: the vault\'s r and s as DER, shortest form, a zero before a high bit; thousands of real signatures verify', () => {
  const raw = Buffer.concat([Buffer.alloc(31), Buffer.from([1]), Buffer.from([0x80]), Buffer.alloc(31)]);
  assert.equal(REL.derOfRaw(raw).toString('hex'), `3026020101022100${'80'}${'00'.repeat(31)}`);
  const zeros = Buffer.alloc(64); zeros[31] = 0; zeros[63] = 0x7f;
  assert.equal(REL.derOfRaw(zeros).toString('hex'), '3006020100' + '02017f');
  const k = ec();
  let leadingZero = 0;
  for (let i = 0; i < 3000; i++) {
    const m = Buffer.from(`statement ${i}`);
    const r = crypto.sign('sha256', m, { key: k.privateKey, dsaEncoding: 'ieee-p1363' });
    if (r[0] === 0 || r[32] === 0) leadingZero++;
    assert.ok(crypto.verify('sha256', m, { key: k.publicKey, dsaEncoding: 'der' }, REL.derOfRaw(r)), `signature ${i}`);
  }
  assert.ok(leadingZero > 0, 'some of them had a zero byte first');
  assert.throws(() => REL.derOfRaw(Buffer.alloc(63)), /64 bytes/);
});
