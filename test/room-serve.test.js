'use strict';
// The room's supervisor (ops/room/runner/serve.js) and the room's source (ops/room/release.js put): step 5 «Запечатана
// кімната», ops/room/README.md «The room runs the product». The supervisor holds the launcher's frame, takes
// the source's newest release only when it holds, gives every start of the product a pipe of its own with that frame,
// moves to a new release only once it answers, and goes back from one that does not. Everything here is made up: a
// made-up repository and product, a made-up log (test/fake-rekor.js), made-up storage and identity on 127.0.0.1.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');
const { execFileSync, spawn } = require('node:child_process');
const { tmpdir } = require('./tmp');
const R = require('../ops/room/runner/runner');
const S = require('../ops/room/runner/serve');
const REL = require('../ops/room/release');
const { roomKeyFrame } = require('../lib/datakeys');
const { fakeLog, sha, ec, pem } = require('./fake-rekor');

const SERVE = path.join(__dirname, '..', 'ops', 'room', 'runner', 'serve.js');
const DATAKEYS = path.join(__dirname, '..', 'lib', 'datakeys.js');
const REPO = 'brainsbehind/workspace';
const hex = (b) => sha(b).toString('hex');
const pause = (ms) => new Promise((r) => { setTimeout(r, ms); });

// ── a made-up product and its releases ─────────────────────────────────────────────────────────────────────
// (it takes the room's key as the product does, lib/datakeys.js roomKeyFromFd, and says what it got; mode.txt says
// how it behaves: ok answers /api/health, crash ends at once, silent answers 503; kids also starts a process in its
// group and one apart (detached, as a job), and kids-crash ends a second after it answered)
const SERVER = `'use strict';
const fs = require('node:fs'); const http = require('node:http'); const path = require('node:path'); const crypto = require('node:crypto');
let key = 'none';
if (process.env.DESK_ROOM_KEY_FD) {
  try { const k = require(${JSON.stringify(DATAKEYS)}).roomKeyFromFd(process.env.DESK_ROOM_KEY_FD); key = k.kid + ' ' + crypto.createHash('sha256').update(crypto.createPublicKey(k.key).export({ type: 'spki', format: 'der' })).digest('hex').slice(0, 16); } catch (e) { key = 'refused: ' + e.message; }
}
const mode = fs.readFileSync(path.join(__dirname, 'mode.txt'), 'utf8').trim();
const note = (x) => fs.appendFileSync(process.env.PRODUCT_LOG, JSON.stringify({ pid: process.pid, release: process.env.BBROOM_RELEASE, ...x }) + '\\n');
note({ started: true, dir: process.env.BBROOM_RELEASE_DIR, image: process.env.BBROOM_IMAGE || null, cwd: __dirname, key, mode });
if (mode === 'crash') process.exit(1);
if (mode.startsWith('kids')) {
  const { spawn } = require('node:child_process');
  const inGroup = spawn(process.execPath, ['-e', '/* room-serve kid */ setInterval(() => {}, 1000)'], { stdio: 'ignore' });
  const apart = spawn(process.execPath, ['-e', '/* room-serve kid */ process.on("SIGTERM", () => {}); setInterval(() => {}, 1000)'], { stdio: 'ignore', detached: true }); apart.unref();
  note({ kids: { inGroup: inGroup.pid, apart: apart.pid } });
  if (mode === 'kids-crash') setTimeout(() => process.exit(1), 1000);
}
const server = http.createServer((req, res) => { if (mode === 'silent') { res.writeHead(503); res.end('{}'); return; } res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ ok: true, release: process.env.BBROOM_RELEASE })); });
server.listen(Number(process.env.PORT), '127.0.0.1');
process.on('SIGTERM', () => { note({ stopped: true }); process.exit(0); });
`;
const git = (dir, ...args) => String(execFileSync('git', ['-C', dir, '-c', 'user.name=dev', '-c', 'user.email=dev@example.com', ...args])).trim();
function repo() {
  const dir = tmpdir('room-serve-repo-');
  execFileSync('git', ['init', '-q', '-b', 'main', dir]);
  fs.writeFileSync(path.join(dir, 'server.js'), SERVER);
  return dir;
}
/** A commit of the made-up product that behaves as `mode` says, released at `made`: the release's folder, as release.js makes it. */
// (`commit`: a commit there already, released again; `umask`: its archive made with another one, so other bytes)
function release(g, { mode = 'ok', made, log, signer, image = null, commit: again = null, umask = null }) {
  if (!again) {
    fs.writeFileSync(path.join(g, 'mode.txt'), `${mode}\n`);
    fs.writeFileSync(path.join(g, 'made.txt'), `${made}\n`);
    git(g, 'add', '-A'); git(g, 'commit', '-q', '-m', `${mode} ${made}`);
  }
  const commit = again || git(g, 'rev-parse', 'HEAD');
  const archive = execFileSync('git', ['-C', g, ...(umask ? ['-c', `tar.umask=${umask}`] : []), 'archive', '--format=tar', commit]);
  const st = Buffer.from(R.canonical({ archive_sha256: hex(archive), commit, kind: R.KIND, made, repo: REPO }));
  const out = tmpdir('room-serve-rel-');
  const signed = (bytes, d) => {
    const sig = crypto.sign('sha256', bytes, { key: signer.privateKey, dsaEncoding: 'der' });
    const body = Buffer.from(R.canonical({ apiVersion: '0.0.1', kind: 'hashedrekord', spec: { data: { hash: { algorithm: 'sha256', value: hex(bytes) } }, signature: { content: sig.toString('base64'), publicKey: { content: Buffer.from(pem(signer.publicKey)).toString('base64') } } } }));
    fs.writeFileSync(path.join(d, d === out ? 'release.sig' : 'manifest.sig'), `${sig.toString('base64')}\n`);
    fs.writeFileSync(path.join(d, 'entry.json'), JSON.stringify(log.entry(log.add(body))));
  };
  fs.writeFileSync(path.join(out, 'release.json'), st);
  fs.writeFileSync(path.join(out, 'archive.tar'), archive);
  signed(st, out);
  if (image) { const d = path.join(out, 'image'); fs.mkdirSync(d); fs.writeFileSync(path.join(d, 'manifest.json'), image); signed(image, d); }
  return { out, commit, made, id: hex(st), c12: commit.slice(0, 12) };
}
const manifestOf = (n) => { const raw = sha(Buffer.from(`made-up image ${n}`)); return Buffer.from(`${JSON.stringify({ variant: 'prod', image: `bbroom-prod-${n}.vhd`, pcr4_b64: raw.toString('base64'), pcr4_hex: raw.toString('hex') }, null, 1)}\n`); };
/** The release in A.out signed again: another signature (ECDSA's differ each time) and another entry in the log. */
function signedAgain(A, { log, signer, trust }) {
  const again = tmpdir('room-serve-again-');
  fs.cpSync(A.out, again, { recursive: true });
  const stA = fs.readFileSync(path.join(A.out, 'release.json'));
  const sig = crypto.sign('sha256', stA, { key: signer.privateKey, dsaEncoding: 'der' });
  fs.writeFileSync(path.join(again, 'release.sig'), `${sig.toString('base64')}\n`);
  fs.writeFileSync(path.join(again, 'entry.json'), JSON.stringify(log.entry(log.add(Buffer.from(R.canonical({ apiVersion: '0.0.1', kind: 'hashedrekord', spec: { data: { hash: { algorithm: 'sha256', value: hex(stA) } }, signature: { content: sig.toString('base64'), publicKey: { content: Buffer.from(pem(signer.publicKey)).toString('base64') } } } }))))));
  REL.check({ out: again, trust });
  return again;
}

// (a port below the range the system hands out by itself (ip_local_port_range): a connection made meanwhile, by this
// file or another one running beside it, takes its own port from that range, never this one before the product listens
// on it; a port of the range freed and then taken so stopped a release under load)
const LOW = (() => { try { return Number(fs.readFileSync('/proc/sys/net/ipv4/ip_local_port_range', 'utf8').trim().split(/\s+/)[0]); } catch { return 32768; } })();
async function freePort() {
  for (let i = 0; ; i++) {
    const s = http.createServer();
    const want = LOW > 11000 && i < 50 ? 10000 + crypto.randomInt(LOW - 10000) : 0;
    const ok = await new Promise((r) => { s.once('error', () => r(false)); s.listen(want, '127.0.0.1', () => r(true)); });
    if (!ok) continue;
    const { port } = s.address();
    await new Promise((r) => { s.close(r); });
    return port;
  }
}
const events = (file) => fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
// (every product and what it started, from every log a test kept: killed when this file ends, passed or failed, so a
// failed test never leaves a product holding a port or this process's output open)
const ours = (pid) => { let c = ''; try { c = fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8'); } catch { return false; } return /\/room-serve-[^/]+\/runs\d?\/run-\d+-[0-9a-f]{12}\/server\.js/.test(c) || c.includes('/* room-serve kid */'); };
const logs = new Set();
const keepLog = (f) => { logs.add(f); return f; };
process.on('exit', () => {
  for (const f of logs) {
    let es = []; try { es = events(f); } catch { es = []; }
    // (only a process that is still ours: a number freed by one of them may be another's by now)
    for (const e of es) for (const pid of [e.started ? e.pid : 0, ...(e.kids ? [e.kids.inGroup, e.kids.apart] : [])]) if (pid && ours(pid)) { try { process.kill(pid, 'SIGKILL'); } catch { /* gone */ } }
  }
});
async function until(fn, what, ms = 30000) {
  const end = Date.now() + ms;
  // (`what` may be a function: what is said at the end, not at the call)
  for (;;) { const v = await fn(); if (v) return v; if (Date.now() > end) assert.fail(`not in ${ms} ms: ${typeof what === 'function' ? what() : what}`); await pause(50); }
}
const health = async (port) => { try { const r = await fetch(`http://127.0.0.1:${port}/api/health`); return r.status === 200 ? r.json() : null; } catch { return null; } };

/** serve.js as the launcher starts it: the frame in a pipe on descriptor 3 (DESK_ROOM_KEY_FD=3), whatever else. */
function launch(args, { frame = null, env }) {
  const py = `import os,sys
data = bytes.fromhex(sys.argv[1])
env = dict(os.environ)
if data:
    r, w = os.pipe(); os.write(w, data); os.close(w)
    if r != 3:
        os.dup2(r, 3, inheritable=True); os.close(r)
    os.set_inheritable(3, True)
    env['DESK_ROOM_KEY_FD'] = '3'
os.execve(sys.argv[2], sys.argv[2:], env)`;
  const child = spawn('python3', ['-I', '-c', py, frame ? frame.toString('hex') : '', process.execPath, SERVE, ...args], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  const s = { child, out: '', err: '' };
  child.stdout.on('data', (d) => { s.out += d; });
  child.stderr.on('data', (d) => { s.err += d; });
  s.exited = new Promise((r) => { child.on('exit', (code) => r(code)); });
  s.saw = (re, what) => until(() => re.test(s.out), () => `${what || re}; said: ${s.out.slice(-1500)}; errors: ${s.err.slice(-800)}; exit: ${child.exitCode}`);
  s.gone = () => { if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL'); child.stdout.destroy(); child.stderr.destroy(); };
  return s;
}

test('the supervisor end to end: the newest release that holds runs with the launcher\'s frame; a newer one takes its place once it answers; one that does not start is left for the one before; older, unsigned and badly named ones are refused; a product that ends starts again; a start runs what was kept', async () => {
  const dir = tmpdir('room-serve-');
  const log = fakeLog(); const signer = ec();
  const trustJ = { repo: REPO, release_key: pem(signer.publicKey), log: log.trust };
  fs.writeFileSync(path.join(dir, 'trust.json'), JSON.stringify(trustJ));
  const trust = R.trustOf(trustJ);
  const src = path.join(dir, 'source'); const keep = path.join(dir, 'keep'); const runs = path.join(dir, 'runs');
  const g = repo();
  // the room's key as the launcher hands it over (lib/datakeys.js roomKeyFrame), and what the product says of it
  const kid = 'https://kv-bb-room.vault.azure.net/keys/room-key/0123456789abcdef0123456789abcdef';
  const roomKey = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const frame = roomKeyFrame(kid, roomKey.privateKey);
  const theKey = `${kid} ${hex(roomKey.publicKey.export({ type: 'spki', format: 'der' })).slice(0, 16)}`;
  const port = await freePort(); const plog = keepLog(path.join(dir, 'product.jsonl')); fs.writeFileSync(plog, '');
  // (BBROOM_IMAGE given to the supervisor: the product of a release with no image is told of none all the same)
  const env = { ...process.env, PORT: String(port), PRODUCT_LOG: plog, BBROOM_IMAGE: 'f'.repeat(64) };
  for (const k of ['DESK_ROOM_KEY_FD', 'BBROOM_RELEASE', 'BBROOM_RELEASE_DIR']) delete env[k];
  const args = ['--source', src, '--trust', path.join(dir, 'trust.json'), '--keep', keep, '--runs', runs, '--every', '0.2', '--ready', '20', '--stop', '5', '--pause', '0.2'];
  const started = (r) => events(plog).filter((e) => e.started && e.release === r.commit);
  const lastOf = (r) => ({ made: r.made, commit: r.commit, log_index: R.verifyRelease(R.readRelease(r.out), trust).logIndex });

  // the first release, put into the source as release.js puts it
  const A = release(g, { made: '2026-12-14T10:00:00Z', log, signer });
  assert.equal(await REL.putRelease({ out: A.out, trust, to: src }), `20261214T100000Z-${A.c12}`);
  assert.equal(fs.readFileSync(path.join(src, 'latest'), 'utf8'), `20261214T100000Z-${A.c12}\n`);
  let B; let D;
  const s1 = launch(args, { frame, env });
  try {
    await s1.saw(new RegExp(`bbroom-serve: the room runs release ${A.c12}\\n`));
    const [a] = started(A);
    assert.equal(a.key, theKey, 'the product took the room\'s key from its pipe, as from the launcher\'s');
    assert.equal(a.dir, path.join(keep, 'releases', A.id), 'the release\'s folder as checked, kept on the state disk');
    assert.match(a.cwd, new RegExp(`^${runs.replace(/[.]/g, '\\.')}/run-1-${A.c12}$`));
    assert.equal(a.image, null);
    assert.deepEqual(await health(port), { ok: true, release: A.commit });
    assert.equal(fs.readFileSync(path.join(keep, 'current'), 'utf8'), `${A.id}\n`);
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(keep, 'last.json'), 'utf8')), lastOf(A));
    assert.deepEqual([fs.statSync(path.join(keep, 'releases', A.id)).mode & 0o777, fs.statSync(path.join(keep, 'releases', A.id, 'archive.tar')).mode & 0o777], [0o755, 0o644]);
    assert.doesNotMatch(s1.out + s1.err, /BBROOMK1|PRIVATE/, 'nothing of the key is said');

    // a newer release: the product stops, the new one starts from a new folder with the same key, and is the room's once it answers
    B = release(g, { made: '2026-12-14T11:00:00Z', log, signer });
    await REL.putRelease({ out: B.out, trust, to: src });
    await s1.saw(new RegExp(`the room runs release ${B.c12}\\n`));
    const evB = events(plog);
    const stopA = evB.findIndex((e) => e.stopped && e.pid === a.pid); const startB = evB.findIndex((e) => e.started && e.release === B.commit);
    assert.ok(stopA >= 0 && stopA < startB, 'the release before stopped first');
    assert.equal(started(B)[0].key, theKey);
    assert.match(s1.out, new RegExp(`release ${B.commit} made 2026-12-14T11:00:00Z holds: in the log at \\d+; the room moves to it from ${A.c12}`));
    assert.deepEqual(fs.readdirSync(path.join(keep, 'releases')), [B.id], 'only the room\'s release is kept');
    assert.deepEqual(fs.readdirSync(runs), [`run-2-${B.c12}`]);
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(keep, 'last.json'), 'utf8')), lastOf(B));

    // a release whose product does not start: the one before starts again, and this one is never tried again
    const C = release(g, { mode: 'crash', made: '2026-12-14T12:00:00Z', log, signer });
    await REL.putRelease({ out: C.out, trust, to: src });
    await s1.saw(new RegExp(`REFUSED: release ${C.c12} did not start: never tried again; back to ${B.c12}\\n`));
    await s1.saw(new RegExp(`back to ${B.c12}\\n(.*\\n)*bbroom-serve: the product of ${B.c12} answers\\n`));
    await s1.saw(/the source's latest \(20261214T120000Z-[0-9a-f]{12}\) did not start before: not tried again\n/);
    await pause(800);
    assert.equal(started(C).length, 1, 'tried once');
    assert.ok(!s1.out.includes(`the product of ${C.c12} ended`), 'its end was the start\'s to answer, not a restart\'s');
    assert.equal(started(B).length, 2);
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(keep, 'refused.json'), 'utf8')).map((x) => [x.id, x.commit]), [[C.id, C.commit]]);
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(keep, 'last.json'), 'utf8')), lastOf(B));
    assert.equal(fs.readFileSync(path.join(keep, 'current'), 'utf8'), `${B.id}\n`);
    assert.deepEqual(fs.readdirSync(path.join(keep, 'releases')), [B.id]);

    // an older release than the room's: not taken, nothing stops
    D = release(g, { made: '2026-12-14T10:30:00Z', log, signer });
    await REL.putRelease({ out: D.out, trust, to: src });
    await s1.saw(/the source's latest \(20261214T103000Z-[0-9a-f]{12}, made 2026-12-14T10:30:00Z\) is not newer than the room's release \(made 2026-12-14T11:00:00Z\)\n/);
    // the room's release made again (another archive of the same commit, at the same time): not taken while the room runs it
    const B2 = release(g, { commit: B.commit, made: B.made, log, signer, umask: '0077' });
    assert.notEqual(B2.id, B.id); REL.check({ out: B2.out, trust });
    fs.cpSync(B2.out, path.join(src, 'again'), { recursive: true }); fs.writeFileSync(path.join(src, 'latest'), 'again\n');
    await s1.saw(/the source's latest \(again, made 2026-12-14T11:00:00Z\) is not newer than the room's release \(made 2026-12-14T11:00:00Z\)\n/);
    // one the release key did not sign: release.js does not put it, and the room does not take it from a source that has it
    const E = release(g, { made: '2026-12-14T13:00:00Z', log, signer: ec() });
    await assert.rejects(REL.putRelease({ out: E.out, trust, to: src }), /release\.sig: not the release key's signature/);
    fs.cpSync(E.out, path.join(src, 'unsigned'), { recursive: true }); fs.writeFileSync(path.join(src, 'latest'), 'unsigned\n');
    await s1.saw(/REFUSED: the source's latest: release\.sig: not the release key's signature of release\.json\n/);
    // a name that is not a folder of the source
    fs.writeFileSync(path.join(src, 'latest'), '../keep\n');
    await s1.saw(/REFUSED: the source's latest: latest: "\.\.\/keep" is not the name of a release's folder\n/);
    await pause(500);
    assert.equal(started(D).length + started(E).length, 0);
    assert.equal(started(B).length, 2, 'the room\'s release ran on');
    assert.deepEqual(await health(port), { ok: true, release: B.commit });

    // the product ends by itself: it starts again, with the key again
    const b2 = started(B)[1];
    process.kill(b2.pid, 'SIGKILL');
    await s1.saw(new RegExp(`the product of ${B.c12} ended \\(signal SIGKILL\\); it starts again in \\d+ s\\n`));
    await until(() => started(B).length === 3, 'B started again');
    assert.equal(started(B)[2].key, theKey);
    await until(async () => health(port), 'B answers again');

    // stopped: the product first
    s1.child.kill('SIGTERM');
    assert.equal(await s1.exited, 0, s1.err);
    assert.match(s1.out, /bbroom-serve: stopped\n$/);
    assert.ok(events(plog).some((e) => e.stopped && e.pid === started(B)[2].pid));
    assert.deepEqual(fs.readdirSync(runs), [], 'no folder of a run is left');
  } finally { s1.gone(); }

  // a start (the next boot): the release kept on the state disk runs, with a source that holds nothing
  fs.rmSync(path.join(src, 'latest'));
  fs.mkdirSync(path.join(runs, 'run-9-000000000000', 'lib'), { recursive: true }); fs.writeFileSync(path.join(runs, 'run-9-000000000000', 'lib', 'x.js'), '');
  fs.mkdirSync(path.join(keep, 'incoming-1-2')); fs.writeFileSync(path.join(keep, 'incoming-1-2', 'archive.tar'), '');
  // (records cut short by a stop before their rename; a file of another name stays)
  const cut = ['current.4241.new', 'last.json.4242.new', 'refused.json.4243.new'];
  for (const f of [...cut, 'last.json.new', 'notes.4244.new']) fs.writeFileSync(path.join(keep, f), '');
  const s2 = launch(args, { frame, env });
  try {
    await s2.saw(new RegExp(`the room's release: ${B.commit} made 2026-12-14T11:00:00Z, in the log at \\d+\\n`));
    await s2.saw(new RegExp(`the product of ${B.c12} answers\\n`));
    await s2.saw(/the source \(.*\) holds no release yet\n/);
    assert.deepEqual(fs.readdirSync(runs), [`run-1-${B.c12}`], 'a run\'s folder from before the start is gone');
    assert.ok(!fs.existsSync(path.join(keep, 'incoming-1-2')), 'and a fetch cut short');
    assert.deepEqual(cut.filter((f) => fs.existsSync(path.join(keep, f))), [], 'and the records cut short');
    assert.ok(fs.existsSync(path.join(keep, 'last.json.new')) && fs.existsSync(path.join(keep, 'notes.4244.new')));
    for (const f of ['last.json.new', 'notes.4244.new']) fs.rmSync(path.join(keep, f));
    assert.equal(started(B).at(-1).key, theKey);
    s2.child.kill('SIGTERM');
    assert.equal(await s2.exited, 0, s2.err);
  } finally { s2.gone(); }

  // a kept release changed on the disk: not run, and the source's own copy of it is taken again
  fs.appendFileSync(path.join(keep, 'releases', B.id, 'archive.tar'), 'x');
  fs.writeFileSync(path.join(src, 'latest'), `20261214T110000Z-${B.c12}\n`);
  const n = started(B).length;
  const s3 = launch(args, { frame, env });
  try {
    await s3.saw(/REFUSED: the release kept from before: archive\.tar: not the archive the release names\n/);
    await s3.saw(new RegExp(`the room runs release ${B.c12}\\n`));
    assert.equal(started(B).length, n + 1);
    s3.child.kill('SIGTERM');
    assert.equal(await s3.exited, 0, s3.err);
  } finally { s3.gone(); }

  // a kept release older than the release run before (the folder and `current` of another time): refused, and the
  // source's copy of the room's release runs
  fs.cpSync(A.out, path.join(keep, 'releases', A.id), { recursive: true });
  fs.writeFileSync(path.join(keep, 'current'), `${A.id}\n`);
  const s5 = launch(args, { frame, env });
  try {
    await s5.saw(/REFUSED: the release kept from before: release\.json: older \(2026-12-14T10:00:00Z\) than the release the room ran before \(2026-12-14T11:00:00Z\)\n/);
    await s5.saw(new RegExp(`the room runs release ${B.c12}\n`));
    assert.equal(started(A).length, 1, 'the older release did not run again');
    s5.child.kill('SIGTERM');
    assert.equal(await s5.exited, 0, s5.err);
  } finally { s5.gone(); }

  // a stop between naming the room's release and recording it (the record is of the release before): the record catches
  // up at the start, so a release of the source made between the two is not newer
  fs.writeFileSync(path.join(keep, 'last.json'), `${JSON.stringify(lastOf(A))}\n`);
  fs.writeFileSync(path.join(src, 'latest'), `20261214T103000Z-${D.c12}\n`);
  const s6 = launch(args, { frame, env });
  try {
    await s6.saw(new RegExp(`bbroom-serve: the record of the release run is the kept release's again \\(made 2026-12-14T11:00:00Z\\)\nbbroom-serve: the room's release: ${B.commit} made 2026-12-14T11:00:00Z, in the log at \\d+\n`));
    await s6.saw(/the source's latest \(20261214T103000Z-[0-9a-f]{12}, made 2026-12-14T10:30:00Z\) is not newer than the room's release \(made 2026-12-14T11:00:00Z\)\n/);
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(keep, 'last.json'), 'utf8')), lastOf(B));
    await pause(500);
    assert.equal(started(D).length, 0);
    s6.child.kill('SIGTERM');
    assert.equal(await s6.exited, 0, s6.err);
  } finally { s6.gone(); }

  // a kept folder that holds another release, one that holds, under the name of the room's: not run as it
  fs.rmSync(path.join(keep, 'releases', B.id), { recursive: true });
  fs.cpSync(D.out, path.join(keep, 'releases', B.id), { recursive: true });
  fs.rmSync(path.join(keep, 'last.json'));
  fs.rmSync(path.join(src, 'latest'));
  const s4 = launch(args, { frame, env });
  try {
    await s4.saw(new RegExp(`REFUSED: the release kept from before: .*releases/${B.id}: its release\\.json is not the release named ${B.id.slice(0, 16)}\n`));
    await s4.saw(/holds no release yet\n/);
    assert.equal(started(D).length, 0);
    s4.child.kill('SIGTERM');
    assert.equal(await s4.exited, 0, s4.err);
  } finally { s4.gone(); }

  // what ends it at once (exit 3, and the launcher does not start it again): a record of the release before that is
  // not one, a frame that is not the launcher's, a descriptor 3 that is no pipe
  const before = events(plog).filter((e) => e.started).length;
  fs.writeFileSync(path.join(keep, 'last.json'), '{"made":"yesterday"}');
  const j = launch(args, { frame, env });
  assert.equal(await j.exited, 3); assert.match(j.err, /last\.json is not the record of the release run before/);
  fs.writeFileSync(path.join(keep, 'last.json'), `${JSON.stringify(lastOf(B))}\n`);
  const f = launch(args, { frame: Buffer.from('a frame of nothing at all, long enough to be read whole and refused as one: '.repeat(3)), env });
  assert.equal(await f.exited, 3); assert.match(f.err, /DESK_ROOM_KEY_FD: what came is not a frame of a released key/);
  const notPipe = spawn(process.execPath, [SERVE, ...args], { env: { ...env, DESK_ROOM_KEY_FD: '3' }, stdio: ['ignore', 'pipe', 'pipe', fs.openSync(path.join(dir, 'trust.json'), 'r')] });
  let err = ''; notPipe.stderr.on('data', (d) => { err += d; });
  assert.equal(await new Promise((r) => notPipe.on('exit', r)), 3); assert.match(err, /descriptor 3 is not the launcher's pipe/);
  // a kept folder this user may not write (the state disk mounted read only, say): bad use too, never a start again
  // and again that would have the key released every half a minute (as root everything is writable: not checked)
  if (process.getuid && process.getuid() !== 0) {
    const ro = path.join(dir, 'ro'); fs.mkdirSync(ro); fs.chmodSync(ro, 0o555);
    try {
      for (const [flag, at] of [['--keep', path.join(ro, 'keep')], ['--runs', path.join(ro, 'runs')]]) {
        const w = launch(args.map((a, i) => (args[i - 1] === flag ? at : a)), { frame, env });
        assert.equal(await w.exited, 3, flag); assert.match(w.err, new RegExp(`${flag}: ${at.replace(/[.]/g, '\\.')} is not a folder this user may write \\(EACCES\\)`));
      }
    } finally { fs.chmodSync(ro, 0o755); }
  }
  assert.equal(events(plog).filter((e) => e.started).length, before, 'none of these started anything');
});

test('the source in a blob container: release.js puts a release with its image there and `latest` last, with the machine\'s identity; the supervisor reads it with its own, fetches a release once, and keeps running when the storage does not answer', async () => {
  const dir = tmpdir('room-serve-blob-');
  const log = fakeLog(); const signer = ec();
  const trust = R.trustOf({ repo: REPO, release_key: pem(signer.publicKey), log: log.trust });
  // the made-up identity (IMDS) and storage
  const tokens = []; const asked = [];
  const imds = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x');
    asked.push(u.searchParams.get('resource'));
    if (req.headers.metadata !== 'true' || u.pathname !== '/metadata/identity/oauth2/token') { res.writeHead(400); res.end(); return; }
    const t = `tok-${crypto.randomBytes(24).toString('hex')}`; tokens.push(t);
    res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ access_token: t, expires_on: String(Math.floor(Date.now() / 1000) + 3600) }));
  });
  const blobs = new Map(); const seen = []; const st = { putFail: 0, putLose: 0, putDeny: false, putsLeft: Infinity, getFail: false, readDeny: false, readFail: 0, readLose: 0, readOn: null, taken: 409, vanish: 0 };
  const storage = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const p = decodeURIComponent(new URL(req.url, 'http://x').pathname);
      seen.push({ method: req.method, p, auth: req.headers.authorization, version: req.headers['x-ms-version'], type: req.headers['x-ms-blob-type'], fresh: req.headers['if-none-match'] });
      // (as the storage asks of every authorized request: the version, and the time of the request, within 15 minutes)
      const at = Date.parse(req.headers['x-ms-date'] || '');
      if (!tokens.includes(String(req.headers.authorization || '').replace(/^Bearer /, '')) || req.headers['x-ms-version'] !== '2021-08-06' || !(Math.abs(Date.now() - at) < 900000)) { res.writeHead(403); res.end('AuthenticationFailed'); return; }
      if (req.method === 'PUT') {
        if (st.putDeny || st.putsLeft <= 0) { res.writeHead(403); res.end('AuthorizationPermissionMismatch'); return; }
        st.putsLeft -= 1;
        if (st.putFail > 0) { st.putFail--; res.writeHead(429); res.end('TooManyRequests'); return; }
        if (req.headers['x-ms-blob-type'] !== 'BlockBlob') { res.writeHead(400); res.end(); return; }
        // (written only where there is none, when asked so: 409 BlobAlreadyExists, or 412 as the documentation has it)
        // (vanish: there when it is written, gone when it is read back)
        if (req.headers['if-none-match'] === '*' && blobs.has(p)) { if (st.vanish > 0) { st.vanish--; blobs.delete(p); } res.writeHead(st.taken); res.end(st.taken === 409 ? 'BlobAlreadyExists' : 'ConditionNotMet'); return; }
        blobs.set(p, Buffer.concat(chunks));
        // (taken, and the answer never comes)
        if (st.putLose > 0) { st.putLose--; req.socket.destroy(); return; }
        res.writeHead(201); res.end(); return;
      }
      if (st.readDeny) { res.writeHead(403); res.end('AuthorizationPermissionMismatch'); return; }
      if (st.getFail) { res.writeHead(500); res.end('InternalError'); return; }
      // (a read busy, or cut off: of one blob only, when readOn names it)
      if (st.readFail > 0 && (!st.readOn || p === st.readOn)) { st.readFail--; res.writeHead(503); res.end('ServerBusy'); return; }
      if (st.readLose > 0 && (!st.readOn || p === st.readOn)) { st.readLose--; req.socket.destroy(); return; }
      // (one that says less than it sends, and one that says more than it sends and then breaks off)
      if (p.endsWith('/unsaid')) { res.writeHead(200); res.write(Buffer.alloc(1024)); res.end(Buffer.alloc(1024)); return; }
      if (p.endsWith('/oversaid')) { res.writeHead(200, { 'content-length': 100000000 }); res.write(Buffer.alloc(10)); setTimeout(() => res.destroy(), 50); return; }
      if (!blobs.has(p)) { res.writeHead(404); res.end('BlobNotFound'); return; }
      res.writeHead(200, { 'content-length': blobs.get(p).length }); res.end(blobs.get(p));
    });
  });
  await new Promise((r) => { imds.listen(0, '127.0.0.1', r); });
  await new Promise((r) => { storage.listen(0, '127.0.0.1', r); });
  const env0 = { BBROOM_IMDS: process.env.BBROOM_IMDS, BBROOM_RETRY_MS: process.env.BBROOM_RETRY_MS };
  process.env.BBROOM_IMDS = `http://127.0.0.1:${imds.address().port}`; process.env.BBROOM_RETRY_MS = '1';
  const url = `http://127.0.0.1:${storage.address().port}/bb-releases/room`;
  const lines = [];
  let s = null;
  try {
    const g = repo();
    const A = release(g, { made: '2026-12-14T10:00:00Z', log, signer, image: manifestOf(1) });
    const order = ['release.sig', 'entry.json', 'archive.tar', 'image/manifest.json', 'image/manifest.sig', 'image/entry.json', 'release.json'];
    const at = (nm) => order.map((f) => `/bb-releases/room/${nm}/${f}`);
    const sameAs = (nm, out) => at(nm).every((p, i) => blobs.has(p) && blobs.get(p).equals(fs.readFileSync(path.join(out, order[i]))));
    const ofKind = (method, from) => seen.slice(from).filter((x) => x.method === method).map((x) => x.p);
    // (the storage asks to wait once, then takes release.sig without an answer: asked again, it has it already, the same)
    st.putFail = 1; st.putLose = 1;
    const name = await REL.putRelease({ out: A.out, trust, to: url });
    assert.deepEqual([st.putFail, st.putLose], [0, 0]);
    assert.deepEqual(seen.filter((x) => x.p.endsWith('/release.sig')).map((x) => x.method), ['PUT', 'PUT', 'PUT', 'GET'], 'busy, taken without an answer, there already: read back');
    assert.deepEqual([...new Set(ofKind('PUT', 0))], at(name).concat('/bb-releases/room/latest'), 'release.json last of the release, `latest` last of all');
    assert.equal(String(blobs.get('/bb-releases/room/latest')), `${name}\n`);
    assert.ok(sameAs(name, A.out));
    assert.deepEqual([...new Set(asked)], ['https://storage.azure.com/']);
    // put again: the name holds release.json, so it is whole: its files are read and are the same, and only `latest` is
    // written; a read busy, or cut off, is asked again
    const held = at(name).map((p) => blobs.get(p));
    for (const trouble of ['readFail', 'readLose']) {
      st[trouble] = 1; st.readOn = `/bb-releases/room/${name}/release.json`;
      const from = seen.length;
      assert.equal(await REL.putRelease({ out: A.out, trust, to: url }), name);
      assert.deepEqual(ofKind('PUT', from), ['/bb-releases/room/latest']);
      assert.deepEqual(at(name).map((p) => ofKind('GET', from).filter((x) => x === p).length), [1, 1, 1, 1, 1, 1, 3], 'release.json: asked, asked again, read');
      assert.ok(at(name).every((p, i) => blobs.get(p) === held[i]), 'not written again');
      assert.equal(st[trouble], 0);
    }
    // a storage that never says what a name holds: refused, with what it said, and nothing written
    st.readFail = 4;
    let from = seen.length;
    await assert.rejects(REL.putRelease({ out: A.out, trust, to: url }), /the storage did not say what 20261214T100000Z-[0-9a-f]{12}\/release\.json holds \(503 ServerBusy\)$/);
    assert.deepEqual([st.readFail, ofKind('PUT', from)], [0, []]);
    st.readOn = null;
    // a «no» of the storage is not asked again (here `latest`, all a put again writes)
    st.putDeny = true;
    from = seen.length;
    await assert.rejects(REL.putRelease({ out: A.out, trust, to: url }), /the storage did not take latest \(403 AuthorizationPermissionMismatch\)$/);
    assert.deepEqual(ofKind('PUT', from), ['/bb-releases/room/latest'], 'a «no» of the storage is not asked again');
    st.putDeny = false;
    // the same release signed again, and the same release without its image (the image there would be taken with it):
    // other files under the name: refused; its files and `latest` stay
    blobs.set('/bb-releases/room/latest', Buffer.from('elsewhere\n'));
    await assert.rejects(REL.putRelease({ out: signedAgain(A, { log, signer, trust }), trust, to: url }), new RegExp(`^Refused: ${url}/${name} is there already, with other files \\(release\\.sig\\)$`));
    const bare = tmpdir('room-serve-bare-'); fs.cpSync(A.out, bare, { recursive: true }); fs.rmSync(path.join(bare, 'image'), { recursive: true });
    await assert.rejects(REL.putRelease({ out: bare, trust, to: url }), new RegExp(`^Refused: ${url}/${name} is there already, with other files \\(image/manifest\\.json\\)$`));
    assert.ok(at(name).every((p, i) => blobs.get(p) === held[i]));
    // a release put without an image, put again with one: refused, nothing written
    const B0 = release(g, { made: '2026-12-14T09:00:00Z', log, signer });
    const name0 = await REL.putRelease({ out: B0.out, trust, to: url });
    blobs.set('/bb-releases/room/latest', Buffer.from('elsewhere\n'));
    const dressed = tmpdir('room-serve-dressed-'); fs.cpSync(B0.out, dressed, { recursive: true }); fs.cpSync(path.join(A.out, 'image'), path.join(dressed, 'image'), { recursive: true });
    REL.check({ out: dressed, trust });
    from = seen.length;
    await assert.rejects(REL.putRelease({ out: dressed, trust, to: url }), new RegExp(`^Refused: ${url}/${name0} is there already, with other files \\(image/manifest\\.json\\)$`));
    assert.deepEqual(ofKind('PUT', from), []);
    assert.equal(String(blobs.get('/bb-releases/room/latest')), 'elsewhere\n');
    // a put cut short (the storage says no at the third file): nothing named, `latest` stays. Put again (409, or 412 as
    // the documentation has it): the files there are read back and are the same, the rest written, release.json last,
    // then `latest`; the same release signed again finds another release.sig there and is refused; a file there when it
    // is written and gone when it is read back is written again
    for (const [made, taken, vanish] of [['0800', 409, 0], ['0830', 412, 0], ['0845', 409, 1]]) {
      const P = release(g, { made: `2026-12-14T${made.slice(0, 2)}:${made.slice(2)}:00Z`, log, signer, image: manifestOf(2) });
      const nameP = `20261214T${made}00Z-${P.c12}`;
      st.putsLeft = 2;
      const was = String(blobs.get('/bb-releases/room/latest'));
      await assert.rejects(REL.putRelease({ out: P.out, trust, to: url }), new RegExp(`the storage did not take ${nameP}/archive\\.tar \\(403 AuthorizationPermissionMismatch\\)$`));
      assert.deepEqual([blobs.has(`/bb-releases/room/${nameP}/release.json`), String(blobs.get('/bb-releases/room/latest'))], [false, was]);
      st.putsLeft = Infinity; st.taken = taken;
      from = seen.length;
      await assert.rejects(REL.putRelease({ out: signedAgain(P, { log, signer, trust }), trust, to: url }), new RegExp(`^Refused: ${url}/${nameP} is there already, with other files \\(release\\.sig\\)$`));
      assert.deepEqual(ofKind('PUT', from), [`/bb-releases/room/${nameP}/release.sig`], 'refused at the first file, nothing written');
      st.vanish = vanish;
      from = seen.length;
      assert.equal(await REL.putRelease({ out: P.out, trust, to: url }), nameP);
      assert.equal(st.vanish, 0);
      assert.deepEqual(ofKind('PUT', from), [at(nameP)[0], ...(vanish ? [at(nameP)[0]] : []), ...at(nameP).slice(1), '/bb-releases/room/latest']);
      assert.deepEqual(ofKind('GET', from), ['release.json', 'release.sig', 'entry.json'].map((f) => `/bb-releases/room/${nameP}/${f}`), 'is it whole, then the two there read back');
      assert.ok(sameAs(nameP, P.out));
      assert.equal(String(blobs.get('/bb-releases/room/latest')), `${nameP}\n`);
    }
    st.taken = 409;
    // a «no» of the storage to a read is not asked again either: refused, with what it said
    st.readDeny = true;
    from = seen.length;
    await assert.rejects(REL.putRelease({ out: A.out, trust, to: url }), new RegExp(`the storage did not say what ${name}/release\\.json holds \\(403 AuthorizationPermissionMismatch\\)$`));
    assert.deepEqual([ofKind('GET', from), ofKind('PUT', from)], [[`/bb-releases/room/${name}/release.json`], []]);
    st.readDeny = false;
    assert.ok(seen.filter((x) => x.method === 'PUT').every((x) => (x.p === '/bb-releases/room/latest' ? x.fresh === undefined : x.fresh === '*')), 'a release\'s files only where there are none; `latest` over the one before');
    blobs.set('/bb-releases/room/latest', Buffer.from(`${name}\n`));

    const port = await freePort(); const plog = keepLog(path.join(dir, 'product.jsonl')); fs.writeFileSync(plog, '');
    const env = { ...process.env, PORT: String(port), PRODUCT_LOG: plog, DESK_ROOM_KEY_FD: '3' };
    delete env.BBROOM_IMAGE;
    const fromS = seen.length;   // (what the supervisor asks, not the puts' reads back)
    s = S.supervise({ source: S.sourceOf(url), trust, keep: path.join(dir, 'keep'), runs: path.join(dir, 'runs'), frame: null, env, every: 150, ready: 20000, stop: 5000, pause: 200, say: (l) => lines.push(l) });
    await until(() => lines.includes(`the room runs release ${A.c12}`), `A runs; said: ${lines.join(' | ')}`);
    const [a] = events(plog).filter((e) => e.started);
    assert.equal(a.image, hex(manifestOf(1)), 'the product is told which image\'s manifest was checked');
    assert.equal(a.key, 'none', 'no frame: no descriptor named to the product');
    assert.equal(fs.readFileSync(path.join(dir, 'keep', 'releases', A.id, 'image', 'manifest.json'), 'utf8'), String(manifestOf(1)));
    // (three looks after it runs, however long a look takes on a busy machine)
    const latestGets = () => seen.filter((x) => x.method === 'GET' && x.p === '/bb-releases/room/latest').length;
    const looked = latestGets();
    await until(() => latestGets() >= looked + 3, 'three looks more');
    const gets = seen.slice(fromS).filter((x) => x.method === 'GET');
    assert.equal(gets.filter((x) => x.p.endsWith('/archive.tar')).length, 1, 'the archive is fetched once, not at every look');
    assert.ok(gets.filter((x) => x.p === '/bb-releases/room/latest').length >= 3, 'the source is looked at again and again');
    assert.ok(gets.every((x) => tokens.includes(x.auth.replace(/^Bearer /, '')) && x.version === '2021-08-06'));
    assert.equal(new Set(gets.map((x) => x.auth)).size, 1, 'the identity\'s token is kept, not asked for at every look');
    assert.ok(gets.some((x) => x.p === `/bb-releases/room/${name}/image/manifest.json`));

    // a release in the container that does not hold: refused, and its archive is not fetched again at every look
    const E = release(g, { made: '2026-12-14T11:00:00Z', log, signer: ec() });
    for (const f of ['release.json', 'release.sig', 'entry.json', 'archive.tar']) blobs.set(`/bb-releases/room/bad/${f}`, fs.readFileSync(path.join(E.out, f)));
    blobs.set('/bb-releases/room/latest', Buffer.from('bad\n'));
    await until(() => lines.includes('REFUSED: the source\'s latest: release.sig: not the release key\'s signature of release.json'), `E refused; said: ${lines.join(' | ')}`);
    await pause(800);
    assert.equal(seen.filter((x) => x.method === 'GET' && x.p === '/bb-releases/room/bad/archive.tar').length, 1);
    assert.equal(lines.filter((l) => /REFUSED/.test(l)).length, 1, 'said once');
    // a blob larger than a release's file may be: refused by what the storage says of it, and by what came
    blobs.set('/bb-releases/room/huge', Buffer.alloc(2048));
    await assert.rejects(S.sourceOf(url).get('huge', 1024), (e) => e instanceof R.ReleaseError && /huge: more than 1024 bytes/.test(e.message));
    assert.equal((await S.sourceOf(url).get('huge', 2048)).length, 2048);
    assert.equal(await S.sourceOf(url).get('none-such', 2048), null);
    await assert.rejects(S.sourceOf(url).get('unsaid', 1024), (e) => e instanceof R.ReleaseError && /unsaid: more than 1024 bytes/.test(e.message), 'no length said: what came is counted');
    await assert.rejects(S.sourceOf(url).get('oversaid', 1024), (e) => e instanceof R.ReleaseError && /oversaid: more than 1024 bytes/.test(e.message), 'a length said over the limit: refused before it is read');
    // the state disk does not take what came (here: the kept folder may not be written; a full disk says ENOSPC): said,
    // tried again at the next look, and the room's release runs on meanwhile (root writes anyway: not checked as root)
    const C = release(g, { made: '2026-12-14T12:00:00Z', log, signer });
    for (const f of ['release.json', 'release.sig', 'entry.json', 'archive.tar']) blobs.set(`/bb-releases/room/c/${f}`, fs.readFileSync(path.join(C.out, f)));
    let now = A;
    if (process.getuid && process.getuid() !== 0) {
      fs.chmodSync(path.join(dir, 'keep'), 0o555);
      blobs.set('/bb-releases/room/latest', Buffer.from('c\n'));
      try {
        await until(() => lines.includes('the release was not fetched: EACCES'), `said; ${lines.join(' | ')}`);
        assert.deepEqual(await health(port), { ok: true, release: A.commit });
      } finally { fs.chmodSync(path.join(dir, 'keep'), 0o755); }
      await until(() => lines.includes(`the room runs release ${C.c12}`), `C taken at a later look; ${lines.join(' | ')}`);
      now = C;
    }
    // the storage does not answer: said once, and the room's release runs on
    st.getFail = true;
    await until(() => lines.includes('the source did not answer: latest: the storage answered 500'), `said; ${lines.join(' | ')}`);
    await pause(500);
    // (said once, not at every look; a look that had read `latest` just before may also say the file after it did not come)
    assert.equal(lines.filter((l) => l === 'the source did not answer: latest: the storage answered 500').length, 1);
    assert.deepEqual(await health(port), { ok: true, release: now.commit });
    const runs = events(plog).filter((e) => e.started);
    assert.deepEqual(runs.map((e) => e.release), now === A ? [A.commit] : [A.commit, C.commit]);
    await s.stop();
    assert.ok(events(plog).some((e) => e.stopped && e.pid === runs.at(-1).pid));
  } finally {
    // (whatever happened above: the servers close and the environment is as it was, so a failure ends the file)
    imds.close(); storage.close();
    for (const [k, v] of Object.entries(env0)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
    if (s) await s.stop().catch(() => null);
  }
});

test('the supervisor\'s command line, its source and release.js put into a folder: what is bad use, and a put again', async () => {
  const dir = tmpdir('room-serve-use-');
  const log = fakeLog(); const signer = ec();
  const trustJ = { repo: REPO, release_key: pem(signer.publicKey), log: log.trust };
  fs.writeFileSync(path.join(dir, 'trust.json'), JSON.stringify(trustJ));
  const trust = R.trustOf(trustJ);
  const base = ['--source', path.join(dir, 's'), '--trust', path.join(dir, 'trust.json'), '--keep', path.join(dir, 'k'), '--runs', path.join(dir, 'r')];
  const bad = (argv, re) => assert.throws(() => S.parse(argv), (e) => e instanceof S.BadUse && re.test(e.message), String(re));
  assert.equal(S.parse(base).every, 60000);
  bad(base.slice(2), /--source is needed/);
  bad([...base.slice(0, 4), '--keep', 'k', ...base.slice(6)], /--keep: an absolute path/);
  bad([...base, '--every', '0'], /--every: seconds, 0\.1 to 86400/);
  bad([...base, '--ready', 'soon'], /--ready: seconds/);
  bad([...base, '--every', '1', '--every', '2'], /--every twice/);
  bad([...base, '--nope', '1'], /--nope: not a flag of this/);
  bad([...base.slice(0, 2), '--trust', path.join(dir, 's'), ...base.slice(4)], /--trust: .* is not a trust\.json/);
  for (const [spec, re] of [['relative/dir', /a folder \(an absolute path\)/], ['http://example.com/c', /https only/], ['https://a.blob.core.windows.net/c?sv=2021&sig=x', /no user, password, query or fragment/], ['https://u:p@a.blob.core.windows.net/c', /no user/]]) {
    assert.throws(() => S.sourceOf(spec), (e) => e instanceof S.BadUse && re.test(e.message), spec);
  }
  for (const [n, ok] of [['20261214T100000Z-0123456789ab', true], ['latest', true], ['../keep', false], ['.hidden', false], ['a/b', false], ['', false], ['x'.repeat(129), false]]) assert.equal(S.NAME.test(n), ok, n);
  fs.mkdirSync(path.join(dir, 'big')); fs.writeFileSync(path.join(dir, 'big', 'f'), 'x'.repeat(11));
  await assert.rejects(S.sourceOf(path.join(dir, 'big')).get('f', 10), (e) => e instanceof R.ReleaseError && /f: more than 10 bytes/.test(e.message));
  assert.equal(String(await S.sourceOf(path.join(dir, 'big')).get('f', 11)), 'x'.repeat(11));
  assert.equal(await S.sourceOf(path.join(dir, 'big')).get('none', 11), null);
  assert.equal(S.MAX['archive.tar'], 1 << 30); assert.equal(S.MAX['release.json'], 64 << 10);
  assert.equal(S.readFrame(undefined), null); assert.equal(S.readFrame(''), null);
  assert.throws(() => S.readFrame('4'), /the launcher's pipe is descriptor 3/);
  assert.throws(() => S.readLast(path.join(dir, 'trust.json')), /is not the record of the release run before/);
  assert.equal(S.readLast(path.join(dir, 'none.json')), null);

  // put into a folder: the release whole, then latest; again: the same files, nothing else; a release with other files
  // under the same name (signed again: another signature) is refused, and latest stays
  const g = repo();
  const A = release(g, { made: '2026-12-14T10:00:00Z', log, signer });
  const to = path.join(dir, 'src');
  const name = await REL.putRelease({ out: A.out, trust, to });
  assert.equal(await REL.putRelease({ out: A.out, trust, to }), name);
  assert.deepEqual(fs.readdirSync(to).sort(), [name, 'latest']);
  const again = signedAgain(A, { log, signer, trust });
  await assert.rejects(REL.putRelease({ out: again, trust, to }), /is there already, with other files/);
  assert.equal(fs.readFileSync(path.join(to, 'latest'), 'utf8'), `${name}\n`);
  // the same files, no more and no fewer: a release put with its image, put again without it, and one put without an
  // image, put again with one: refused, and `latest` stays
  const I = release(g, { made: '2026-12-14T09:00:00Z', log, signer, image: manifestOf(4) });
  const nameI = await REL.putRelease({ out: I.out, trust, to });
  const bare = tmpdir('room-serve-bare-'); fs.cpSync(I.out, bare, { recursive: true }); fs.rmSync(path.join(bare, 'image'), { recursive: true });
  await assert.rejects(REL.putRelease({ out: bare, trust, to }), /is there already, with other files/);
  const dressed = tmpdir('room-serve-dressed-'); fs.cpSync(A.out, dressed, { recursive: true }); fs.cpSync(path.join(I.out, 'image'), path.join(dressed, 'image'), { recursive: true });
  await assert.rejects(REL.putRelease({ out: dressed, trust, to }), /is there already, with other files/);
  assert.equal(fs.readFileSync(path.join(to, 'latest'), 'utf8'), `${nameI}\n`);
  await assert.rejects(REL.putRelease({ out: A.out, trust, to: 'relative' }), /--to: a folder \(an absolute path\)/);
  await assert.rejects(REL.putRelease({ out: A.out, trust, to: 'http://example.com/c' }), /--to: https only/);
  await assert.rejects(REL.putRelease({ out: path.join(dir, 'nothing'), trust, to }), /is not a release's folder/);
  // what is put is readable by anybody (it is what the log holds and the code), whatever the umask
  assert.deepEqual([fs.statSync(path.join(to, name)).mode & 0o777, fs.statSync(path.join(to, name, 'archive.tar')).mode & 0o777, fs.statSync(path.join(to, 'latest')).mode & 0o777], [0o755, 0o644, 0o644]);
});

test('the supervisor with nothing before: a first release that never answers is stopped and refused for good, and the room waits for a newer one; a product that will not stop is killed', async () => {
  const dir = tmpdir('room-serve-first-');
  const log = fakeLog(); const signer = ec();
  const trust = R.trustOf({ repo: REPO, release_key: pem(signer.publicKey), log: log.trust });
  const src = path.join(dir, 'source');
  const port = await freePort(); const plog = keepLog(path.join(dir, 'product.jsonl')); fs.writeFileSync(plog, '');
  const env = { ...process.env, PORT: String(port), PRODUCT_LOG: plog };
  for (const k of ['DESK_ROOM_KEY_FD', 'BBROOM_IMAGE']) delete env[k];
  const lines = [];
  const g = repo();
  const A = release(g, { mode: 'silent', made: '2026-12-14T10:00:00Z', log, signer });
  await REL.putRelease({ out: A.out, trust, to: src });
  // (a kept folder there already keeps its modes: the room's user may write one it does not own, and not change it)
  fs.mkdirSync(path.join(dir, 'keep'), { mode: 0o700 }); fs.chmodSync(path.join(dir, 'keep'), 0o700);
  const s = S.supervise({ source: S.sourceOf(src), trust, keep: path.join(dir, 'keep'), runs: path.join(dir, 'runs'), frame: null, env, every: 150, ready: 5000, stop: 3000, pause: 200, say: (l) => lines.push(l) });
  assert.equal(fs.statSync(path.join(dir, 'keep')).mode & 0o777, 0o700);
  assert.equal(fs.statSync(path.join(dir, 'keep', 'releases')).mode & 0o777, 0o755, 'one it made is 755 whatever the umask');
  try {
    await until(() => lines.includes(`REFUSED: release ${A.c12} did not start: never tried again`), `A refused; said: ${lines.join(' | ')}`);
    assert.ok(lines.includes(`the product of ${A.c12} did not answer in 5 s`));
    assert.ok(events(plog).some((e) => e.stopped), 'the product that did not answer was stopped');
    assert.ok(!fs.existsSync(path.join(dir, 'keep', 'current')) && !fs.existsSync(path.join(dir, 'keep', 'last.json')), 'nothing is the room\'s release');
    await pause(600);
    assert.equal(events(plog).filter((e) => e.started).length, 1, 'not tried again');
    const B = release(g, { made: '2026-12-14T11:00:00Z', log, signer });
    await REL.putRelease({ out: B.out, trust, to: src });
    await until(() => lines.includes(`the room runs release ${B.c12}`), `B runs; said: ${lines.join(' | ')}`);
    assert.ok(lines.includes(`release ${B.commit} made 2026-12-14T11:00:00Z holds: in the log at ${R.verifyRelease(R.readRelease(B.out), trust).logIndex}; the room moves to it from none`));
    assert.deepEqual(await health(port), { ok: true, release: B.commit });
  } finally { await s.stop().catch(() => null); }
  // a product that does not stop on SIGTERM is killed after --stop
  const hold = repo();
  fs.writeFileSync(path.join(hold, 'server.js'), SERVER.replace("process.on('SIGTERM', () => { note({ stopped: true }); process.exit(0); });", "process.on('SIGTERM', () => { note({ held: true }); });"));
  const H = release(hold, { made: '2026-12-14T12:00:00Z', log, signer });
  const src2 = path.join(dir, 'source2');
  await REL.putRelease({ out: H.out, trust, to: src2 });
  lines.length = 0;
  const s2 = S.supervise({ source: S.sourceOf(src2), trust, keep: path.join(dir, 'keep2'), runs: path.join(dir, 'runs2'), frame: null, env, every: 150, ready: 20000, stop: 500, pause: 200, say: (l) => lines.push(l) });
  await until(() => lines.includes(`the room runs release ${H.c12}`), `H runs; said: ${lines.join(' | ')}`);
  const [h] = events(plog).filter((e) => e.started && e.release === H.commit);
  await s2.stop();
  assert.ok(lines.includes(`the product of ${H.c12} did not stop in 0.5 s: killed`), lines.join(' | '));
  assert.ok(events(plog).some((e) => e.held && e.pid === h.pid));
  assert.throws(() => process.kill(h.pid, 0), /ESRCH/, 'the product is gone');

  // what the product started: in its group it ends with the product (a move, a stop, and before the next start when the
  // product ended by itself); apart (a job, detached) it runs on, as a job's unit of its own does on today's production server
  const alive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };
  const kids = repo();
  const K1 = release(kids, { mode: 'kids', made: '2026-12-14T13:00:00Z', log, signer });
  const src3 = path.join(dir, 'source3');
  await REL.putRelease({ out: K1.out, trust, to: src3 });
  lines.length = 0;
  const s3 = S.supervise({ source: S.sourceOf(src3), trust, keep: path.join(dir, 'keep3'), runs: path.join(dir, 'runs3'), frame: null, env, every: 150, ready: 20000, stop: 3000, pause: 300, say: (l) => lines.push(l) });
  try {
    await until(() => lines.includes(`the room runs release ${K1.c12}`), `K1 runs; said: ${lines.join(' | ')}`);
    const k1 = (await until(() => events(plog).find((e) => e.kids && e.release === K1.commit), 'K1 said its kids')).kids;
    assert.ok(alive(k1.inGroup) && alive(k1.apart));
    const K2 = release(kids, { mode: 'kids-crash', made: '2026-12-14T14:00:00Z', log, signer });
    await REL.putRelease({ out: K2.out, trust, to: src3 });
    await until(() => lines.includes(`the room runs release ${K2.c12}`), `K2 runs; said: ${lines.join(' | ')}`);
    assert.ok(!alive(k1.inGroup), 'what ran in the group of the release the room left ended with it');
    assert.ok(alive(k1.apart), 'a job apart runs on');
    const k2 = (await until(() => events(plog).find((e) => e.kids && e.release === K2.commit), 'K2 said its kids')).kids;
    await until(() => lines.some((l) => l.startsWith(`the product of ${K2.c12} ended (exit 1); it starts again in`)), `K2 ended; said: ${lines.join(' | ')}`);
    await until(() => events(plog).filter((e) => e.started && e.release === K2.commit).length >= 2, 'K2 starts again');
    assert.ok(!alive(k2.inGroup), 'ended before the next start');
    assert.ok(alive(k2.apart));
    assert.ok(!lines.some((l) => /killed/.test(l)), `nothing had to be killed: ${lines.join(' | ')}`);
  } finally { await s3.stop().catch(() => null); }
  for (const e of events(plog)) if (e.kids) for (const pid of [e.kids.inGroup, e.kids.apart]) if (alive(pid)) process.kill(pid, 'SIGKILL');
});

test('the state disk does not take what the supervisor writes: said once and tried again, and the room\'s release runs on; whatever ends the supervisor, the product stops first', async () => {
  const dir = tmpdir('room-serve-disk-');
  const log = fakeLog(); const signer = ec();
  const trust = R.trustOf({ repo: REPO, release_key: pem(signer.publicKey), log: log.trust });
  const g = repo();
  const src = path.join(dir, 'src'); const keep = path.join(dir, 'keep'); const runs = path.join(dir, 'runs');
  const A = release(g, { made: '2026-12-14T10:00:00Z', log, signer });
  await REL.putRelease({ out: A.out, trust, to: src });
  // (`current` a folder: no file is renamed over it)
  fs.mkdirSync(path.join(keep, 'current', 'x'), { recursive: true });
  const port = await freePort(); const plog = keepLog(path.join(dir, 'product.jsonl')); fs.writeFileSync(plog, '');
  const env = { ...process.env, PORT: String(port), PRODUCT_LOG: plog };
  delete env.BBROOM_IMAGE; delete env.DESK_ROOM_KEY_FD;
  // (the folder as the source, counting its looks; `failing`, once set, is what every read of it throws)
  // (cutShort: the source breaks off in the middle of an archive)
  const real = S.sourceOf(src); let looks = 0; let failing = null; let cutShort = false; const fetched = [];
  const source = {
    name: real.name,
    get: async (rel, max) => {
      if (failing) throw failing;
      if (rel === 'latest') looks++;
      if (rel.endsWith('/archive.tar')) { fetched.push({ rel, at: Date.now() }); if (cutShort) throw new S.Unfetched(`${rel}: cut short`); }
      return real.get(rel, max);
    },
  };
  const pausesOf = (rel) => { const at = fetched.filter((x) => x.rel === rel).map((x) => x.at); return at.slice(1).map((t, i) => t - at[i]); };
  const lookMore = async (n) => { const from = looks; await until(() => looks >= from + n, `${n} looks more`); };
  const lines = [];
  const said = (re) => lines.filter((l) => re.test(l));
  let s = null;
  try {
    s = S.supervise({ source, trust, keep, runs, frame: null, env, every: 150, ready: 20000, stop: 5000, pause: 200, say: (l) => lines.push(l) });
    await until(() => lines.includes(`the room runs release ${A.c12}`), () => `A runs; said: ${lines.join(' | ')}`);
    assert.deepEqual(await health(port), { ok: true, release: A.commit });
    assert.ok(!fs.existsSync(path.join(keep, 'last.json')), 'not recorded');
    await lookMore(3);
    assert.deepEqual(said(/state disk/), [`the state disk did not take the record of release ${A.c12}: EISDIR; tried again at the next look`], 'said once');
    assert.deepEqual(fs.readdirSync(keep).filter((f) => /\.new$/.test(f)), [], 'a record the disk did not take is not left');
    // the disk takes it again: recorded at the next look, current first and then last.json
    fs.rmSync(path.join(keep, 'current'), { recursive: true });
    await until(() => lines.includes(`the record of release ${A.c12} is on the state disk`), () => `recorded; said: ${lines.join(' | ')}`);
    assert.equal(fs.readFileSync(path.join(keep, 'current'), 'utf8'), `${A.id}\n`);
    assert.deepEqual(S.readLast(path.join(keep, 'last.json')), { made: A.made, commit: A.commit, log_index: R.verifyRelease(R.readRelease(A.out), trust).logIndex });
    await lookMore(2);
    assert.equal(said(/is on the state disk/).length, 1);
    assert.deepEqual(fs.readdirSync(keep).filter((f) => /\.new$/.test(f)), [], 'no record cut short is left');

    // a release that does not start, with refused.json a folder: said, the refusal holds while this runs, back to A
    const B = release(g, { mode: 'crash', made: '2026-12-14T11:00:00Z', log, signer });
    fs.mkdirSync(path.join(keep, 'refused.json', 'x'), { recursive: true });
    const nameB = await REL.putRelease({ out: B.out, trust, to: src });
    await until(() => lines.includes(`REFUSED: release ${B.c12} did not start: never tried again; back to ${A.c12}`), () => `B refused; said: ${lines.join(' | ')}`);
    assert.deepEqual(said(/refused\.json/), [`the state disk did not take ${path.join(keep, 'refused.json')}: EISDIR`]);
    await until(() => lines.includes(`the source's latest (${nameB}) did not start before: not tried again`), () => `not again; said: ${lines.join(' | ')}`);
    await until(async () => { const h = await health(port); return h && h.release === A.commit; }, 'A answers again');
    assert.equal(events(plog).filter((e) => e.started && e.release === B.commit).length, 1, 'B started once');
    fs.rmSync(path.join(keep, 'refused.json'), { recursive: true });

    // a release the state disk does not keep (its releases folder may not be written; a full disk says ENOSPC): said
    // once, fetched again after a pause that doubles from --every, the room's release runs on (root writes anyway: not
    // checked as root)
    let now = A;
    if (process.getuid && process.getuid() !== 0) {
      const C = release(g, { made: '2026-12-14T12:00:00Z', log, signer });
      fs.chmodSync(path.join(keep, 'releases'), 0o555);
      try {
        const nameC = await REL.putRelease({ out: C.out, trust, to: src });
        await until(() => lines.includes('the release was not kept: EACCES'), () => `not kept; said: ${lines.join(' | ')}`);
        await until(() => pausesOf(`${nameC}/archive.tar`).length >= 3, 'fetched 4 times');
        const gaps = pausesOf(`${nameC}/archive.tar`).slice(0, 3);
        assert.ok(gaps.every((g, i) => g >= 150 * 2 ** i), `a pause of 150, 300, 600 ms at least between the fetches: ${gaps.join(', ')}`);
        await lookMore(3);
        assert.equal(said(/not kept/).length, 1, 'said once');
        assert.deepEqual(said(new RegExp(`^release ${C.commit} .* holds`)), [], 'not said to hold before it is kept');
        assert.deepEqual(fs.readdirSync(keep).filter((f) => /^incoming-/.test(f)), [], 'nothing fetched is left');
        assert.deepEqual(await health(port), { ok: true, release: A.commit });
      } finally { fs.chmodSync(path.join(keep, 'releases'), 0o755); }
      await until(() => lines.includes(`the room runs release ${C.c12}`), () => `C taken at a later look; said: ${lines.join(' | ')}`);
      assert.deepEqual(fs.readdirSync(path.join(keep, 'releases')), [C.id], 'only the room\'s release is kept');
      now = C;
    }

    // a fetch cut short (the source breaks off in the archive): said once, fetched again after a pause that doubles,
    // and the release is taken once the source gives it whole
    const D = release(g, { made: '2026-12-14T13:00:00Z', log, signer });
    cutShort = true;
    const nameD = await REL.putRelease({ out: D.out, trust, to: src });
    await until(() => pausesOf(`${nameD}/archive.tar`).length >= 3, 'fetched 4 times');
    const gapsD = pausesOf(`${nameD}/archive.tar`).slice(0, 3);
    assert.ok(gapsD.every((g, i) => g >= 150 * 2 ** i), `a pause of 150, 300, 600 ms at least between the fetches: ${gapsD.join(', ')}`);
    assert.deepEqual(said(/cut short/), [`the source did not answer: ${nameD}/archive.tar: cut short`]);
    assert.deepEqual(fs.readdirSync(keep).filter((f) => /^incoming-/.test(f)), [], 'nothing fetched is left');
    assert.deepEqual(await health(port), { ok: true, release: now.commit });
    cutShort = false;
    await until(() => lines.includes(`the room runs release ${D.c12}`), () => `D taken; said: ${lines.join(' | ')}`);
    now = D;

    // releases fetched that do not hold, one after another (signed by another key): each refused, and the next fetch
    // waits a pause that doubles, so a source that makes them cannot have one fetched at every look
    const stranger = ec();
    const fetchedOf = (nm) => fetched.filter((x) => x.rel === `${nm}/archive.tar`);
    const setLatest = (nm) => { const t = path.join(src, '.latest.test.new'); fs.writeFileSync(t, `${nm}\n`); fs.renameSync(t, path.join(src, 'latest')); };
    let lastBad = null;
    for (const made of ['14:00', '14:10', '14:20']) {
      const X = release(g, { made: `2026-12-14T${made}:00Z`, log, signer: stranger });
      const nameX = `20261214T${made.replace(':', '')}00Z-${X.c12}`;
      fs.mkdirSync(path.join(src, nameX));
      for (const f of ['release.json', 'release.sig', 'entry.json', 'archive.tar']) fs.copyFileSync(path.join(X.out, f), path.join(src, nameX, f));
      setLatest(nameX);
      await until(() => fetchedOf(nameX).length === 1, `${nameX} fetched`);
      lastBad = nameX;
    }
    await until(() => said(/^REFUSED: the source's latest: release\.sig: not the release key's signature/).length >= 1, 'refused');
    const F = release(g, { made: '2026-12-14T14:30:00Z', log, signer });
    const nameF = await REL.putRelease({ out: F.out, trust, to: src });
    await until(() => lines.includes(`the room runs release ${F.c12}`), () => `F taken; said: ${lines.join(' | ')}`);
    const held3 = fetchedOf(nameF)[0].at - fetchedOf(lastBad)[0].at;
    assert.ok(held3 >= 600, `the fetch after three that did not hold waits 600 ms at least: ${held3}`);
    assert.deepEqual(fetchedOf(lastBad).length, 1, 'a release that did not hold is not fetched again');
    now = F;

    // whatever ends the supervisor (here a bad use, from its source), the product stops first
    const pid = events(plog).filter((e) => e.started && e.release === now.commit).at(-1).pid;
    failing = new S.BadUse('made-up');
    await assert.rejects(s.done, (e) => e instanceof S.BadUse && e.message === 'made-up');
    assert.ok(events(plog).some((e) => e.stopped && e.pid === pid), 'the product stopped');
    assert.equal(await health(port), null, 'nothing answers');
    s = null;

    // a start whose record catches up (last.json older than the kept release) on a disk that does not take it all
    // (releases/ may not be listed): said, the kept release runs, and the record is written at a later look
    if (process.getuid && process.getuid() !== 0) {
      failing = null;
      fs.writeFileSync(path.join(keep, 'last.json'), `${JSON.stringify({ made: A.made, commit: A.commit, log_index: R.verifyRelease(R.readRelease(A.out), trust).logIndex })}\n`);
      fs.chmodSync(path.join(keep, 'releases'), 0o300);
      const lines2 = [];
      try {
        s = S.supervise({ source, trust, keep, runs, frame: null, env, every: 150, ready: 20000, stop: 5000, pause: 200, say: (l) => lines2.push(l) });
        await until(() => lines2.includes(`the product of ${now.c12} answers`), () => `the kept release runs; said: ${lines2.join(' | ')}`);
        assert.ok(lines2.includes(`the state disk did not take the record of release ${now.c12}: EACCES; tried again at the next look`), lines2.join(' | '));
        assert.ok(!lines2.some((l) => /the record of the release run is the kept release's again/.test(l)), 'not said to be caught up');
      } finally { fs.chmodSync(path.join(keep, 'releases'), 0o755); }
      await until(() => lines2.includes(`the record of release ${now.c12} is on the state disk`), () => `recorded; said: ${lines2.join(' | ')}`);
      assert.deepEqual(S.readLast(path.join(keep, 'last.json')), { made: now.made, commit: now.commit, log_index: R.verifyRelease(R.readRelease(now.out), trust).logIndex });
      await s.stop();
      s = null;
    }
  } finally {
    if (s) await s.stop().catch(() => null);
  }
});
