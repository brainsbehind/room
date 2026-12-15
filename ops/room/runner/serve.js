'use strict';
// The room's supervisor (ops/room, step 5 «Запечатана кімната»; README.md «The room runs the product: the
// supervisor»): the program the launcher hands the room's key to when the room runs the product (room.json «next»).
// The launcher attests and has the key released once a boot, and the product is released several times a day. So this
// holds the launcher's frame (descriptor 3, lib/datakeys.js roomKeyFrame) for as long as it runs, never reading the key
// in it, and gives each start of the product a pipe of its own with that frame, as the launcher gave it. It:
//   - starts the release it ran before (kept on the state disk), checked again as the runner checks it;
//   - looks at the source every --every seconds for a newer release, fetches it, and takes it only when it holds
//     (runner.js verifyRelease: the release key's signature, the public log's entry, the archive, its image, and not
//     older than the release run before);
//   - switches: the product stops (SIGTERM), the new release starts from a new folder, and it becomes the room's
//     release once it answers /api/health. A release that does not get there in --ready seconds is stopped, kept in
//     refused.json and never tried again; the release before starts again;
//   - starts the product again when it ends by itself, after a pause that grows (--pause, doubled up to 5 minutes).
// The source is not trusted: it can hold a release back, never make the room run one that does not hold or an older
// one. A release it gives that does not hold is not fetched again for an hour.
//
//   node serve.js --source <dir | https://<account>.blob.core.windows.net/<container>[/<folder>]> --trust <trust.json>
//                 --keep <dir> --runs <dir> [--every <s>] [--ready <s>] [--stop <s>] [--pause <s>]
//
// The source (release.js put): a folder of each release (release.json, release.sig, archive.tar, entry.json, and image/
// when it carries one) and `latest`, the name of the newest folder, written after it. A blob container is read with the
// machine's identity (Storage Blob Data Reader on that container: the product's code is not public, decision 48).
// --keep, on the state disk so that a start finds it: last.json (the runner's record of the release run),
// releases/<id>/ (that release's folder as checked; the product shows it, BBROOM_RELEASE_DIR), current (its id),
// refused.json. --runs, in memory: a new folder for each start of the product (runner.js unpack).
// The product gets the supervisor's environment (the launcher's: DESK_DATA_MASTER, DESK_ROOM_KEY_FD, room.json «env»),
// with BBROOM_RELEASE, BBROOM_RELEASE_DIR and BBROOM_IMAGE of the release it runs; it answers on PORT (9361).
// Exit: 0 stopped (SIGTERM or SIGINT; the product is stopped first), 3 bad use: an option, the trust, a --keep or --runs
// this user may not write, a last.json that is not a record of a release, a frame on descriptor 3 that did not come
// whole. A release that does not hold, or a
// product that fails, never ends it: the room keeps what it runs and goes on looking.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const R = require('./runner');

class BadUse extends Error {
  constructor(message) { super(message); this.name = 'BadUse'; }
}
/** A source that did not answer now (the network, the service): tried again at the next look, nothing refused. */
class Unfetched extends Error {
  constructor(message) { super(message); this.name = 'Unfetched'; }
}
const say = (s) => process.stdout.write(`bbroom-serve: ${s}\n`);
const sha256hex = (b) => crypto.createHash('sha256').update(b).digest('hex');
const pause = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); });
const TIME = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/;
const NAME = /^[0-9A-Za-z][0-9A-Za-z._-]{0,127}$/;
const MAGIC = Buffer.from('BBROOMK1', 'latin1');
// (what a release's files may weigh: a source cannot fill the room's memory or disk)
const MAX = { 'release.json': 64 << 10, 'release.sig': 64 << 10, 'entry.json': 1 << 20, 'archive.tar': 1 << 30, 'image/manifest.json': 1 << 20, 'image/manifest.sig': 64 << 10, 'image/entry.json': 1 << 20, latest: 1 << 10 };
const REFUSED_FOR = 3600000;   // (a release that does not hold is not fetched again for an hour)
const PAUSE_MAX = 300000;      // (the pause before the product starts again grows to five minutes at most)
const STEADY = 600000;         // (a product that ran this long and ended starts again after the first pause)

// ── the launcher's frame ────────────────────────────────────────────────────────────────────────────────────
/**
 * The frame the launcher wrote into descriptor 3, read whole once and kept: its bytes, never parsed beyond its
 * mark and size (the key in it is the product's to read). null when the launcher named no descriptor (a test, a
 * staging room with no key).
 */
function readFrame(fdName) {
  if (fdName === undefined || fdName === '') return null;
  if (fdName !== '3') throw new BadUse(`DESK_ROOM_KEY_FD is ${JSON.stringify(String(fdName).slice(0, 8))}: the launcher's pipe is descriptor 3`);
  let st;
  try { st = fs.fstatSync(3); } catch { throw new BadUse('DESK_ROOM_KEY_FD: descriptor 3 is not open'); }
  if (!st.isFIFO() && !st.isSocket()) throw new BadUse('DESK_ROOM_KEY_FD: descriptor 3 is not the launcher\'s pipe (the room\'s key never comes from a file)');
  const parts = []; let size = 0; let waits = 0;
  try {
    for (;;) {
      const b = Buffer.alloc(16384);
      let n;
      try { n = fs.readSync(3, b, 0, b.length, null); } catch (e) {
        if (e.code === 'EAGAIN' && waits++ < 500) { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10); continue; }
        throw new BadUse(`DESK_ROOM_KEY_FD: the launcher's frame did not come whole (${e.code || 'read failed'})`);
      }
      if (!n) break;
      size += n; parts.push(b.subarray(0, n));
      if (size > 65536) throw new BadUse('DESK_ROOM_KEY_FD: more than a frame came');
    }
  } finally { try { fs.closeSync(3); } catch { /* closed */ } }
  const frame = Buffer.concat(parts);
  for (const p of parts) p.fill(0);
  // (the mark, the kid's length and a kid, the key's length and at least the smallest key the product takes)
  if (frame.length < MAGIC.length + 2 + 1 + 4 + 64 || !frame.subarray(0, MAGIC.length).equals(MAGIC)) { frame.fill(0); throw new BadUse('DESK_ROOM_KEY_FD: what came is not a frame of a released key'); }
  return frame;
}

// ── the source ──────────────────────────────────────────────────────────────────────────────────────────────
// (plain http only to this machine itself: a test's made-up storage or identity; anything else is https)
const LOOPBACK = /^http:\/\/(127\.0\.0\.1|\[::1\])(:\d+)?\//;
function httpsOrLoopback(u, what) {
  let url;
  try { url = new URL(u); } catch { throw new BadUse(`${what}: ${String(u).slice(0, 120)} is not an address`); }
  if (url.protocol !== 'https:' && !LOOPBACK.test(url.href)) throw new BadUse(`${what}: https only (${url.protocol})`);
  if (url.username || url.password || url.hash || url.search) throw new BadUse(`${what}: an address with no user, password, query or fragment`);
  return url;
}
const why = (e) => (e && e.cause ? e.cause.code || e.cause.message || e.name : (e && (e.code || e.name)) || 'failed');

/** A token of the machine's identity for Azure Storage, kept until five minutes before it ends. */
function storageToken() {
  let held = null;
  return async () => {
    if (held && held.until > Date.now()) return held.token;
    // (BBROOM_IMDS: a test's made-up identity on this machine; the machine's own is at the one address Azure gives it)
    const base = process.env.BBROOM_IMDS ? httpsOrLoopback(process.env.BBROOM_IMDS, 'BBROOM_IMDS').href.replace(/\/$/, '') : 'http://169.254.169.254';
    if (process.env.BBROOM_IMDS && !LOOPBACK.test(`${base}/`)) throw new BadUse('BBROOM_IMDS: only a made-up identity on this machine');
    let res; let j = null;
    try {
      res = await fetch(`${base}/metadata/identity/oauth2/token?api-version=2018-02-01&resource=${encodeURIComponent('https://storage.azure.com/')}`, { headers: { Metadata: 'true' }, redirect: 'error', signal: AbortSignal.timeout(10000) });
      try { j = JSON.parse(await res.text()); } catch { j = null; }
    } catch (e) { throw new Unfetched(`the machine's identity gave no token (${why(e)})`); }
    if (res.status !== 200 || !j || typeof j.access_token !== 'string') throw new Unfetched(`the machine's identity gave no token (${res.status})`);
    const ends = Number(j.expires_on) * 1000;
    held = { token: j.access_token, until: Number.isFinite(ends) ? ends - 300000 : Date.now() + 600000 };
    return held.token;
  };
}

/** Where releases come from. -> { name, get(rel, max) -> bytes or null (none there) } */
function sourceOf(spec) {
  if (/^[a-z]+:/i.test(spec)) {
    const base = httpsOrLoopback(spec, '--source').href.replace(/\/$/, '');
    const token = storageToken();
    return {
      name: base,
      async get(rel, max) {
        const t = await token();
        let res;
        try {
          res = await fetch(`${base}/${rel}`, { headers: { Authorization: `Bearer ${t}`, 'x-ms-version': '2021-08-06', 'x-ms-date': new Date().toUTCString() }, redirect: 'error', signal: AbortSignal.timeout(rel.endsWith('.tar') ? 600000 : 30000) });
        } catch (e) { throw new Unfetched(`${rel}: ${why(e)}`); }
        if (res.status === 404) { await res.arrayBuffer().catch(() => null); return null; }
        if (res.status !== 200) { await res.arrayBuffer().catch(() => null); throw new Unfetched(`${rel}: the storage answered ${res.status}`); }
        const told = Number(res.headers.get('content-length'));
        if (Number.isFinite(told) && told > max) { await res.body.cancel().catch(() => null); throw new R.ReleaseError(`${rel}: more than ${max} bytes`); }
        let b;
        try { b = Buffer.from(await res.arrayBuffer()); } catch (e) { throw new Unfetched(`${rel}: ${why(e)}`); }
        if (b.length > max) throw new R.ReleaseError(`${rel}: more than ${max} bytes`);
        return b;
      },
    };
  }
  if (!path.isAbsolute(spec)) throw new BadUse('--source: a folder (an absolute path) or an https address of a blob container');
  return {
    name: spec,
    async get(rel, max) {
      const f = path.join(spec, rel);
      let st;
      try { st = fs.statSync(f); } catch (e) { if (e.code === 'ENOENT') return null; throw new Unfetched(`${rel}: ${e.code}`); }
      if (!st.isFile()) throw new R.ReleaseError(`${rel}: not a file`);
      if (st.size > max) throw new R.ReleaseError(`${rel}: more than ${max} bytes`);
      try { return fs.readFileSync(f); } catch (e) { throw new Unfetched(`${rel}: ${e.code}`); }
    },
  };
}

// ── what the room keeps ─────────────────────────────────────────────────────────────────────────────────────
/** A file on the disk before anything names it: written, 644, flushed (a power cut leaves it whole or not there). */
function putFile(f, data) {
  const fd = fs.openSync(f, 'w', 0o644);
  try { fs.writeFileSync(fd, data); fs.fchmodSync(fd, 0o644); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}
/** A folder's names on the disk: a rename into it stays after a power cut. */
function syncFolder(d) {
  let fd = null;
  try { fd = fs.openSync(d, 'r'); fs.fsyncSync(fd); } catch { /* a folder this system will not flush: the rename stands as written */ } finally { if (fd !== null) fs.closeSync(fd); }
}
/** A file written whole or not at all: a new name, flushed, renamed over the old, and the folder flushed (without the
 * flush, a power cut just after the first record could leave an empty one, and the room would stop for it; the pre-PR
 * review). */
function writeWhole(file, text) {
  const tmp = `${file}.${process.pid}.new`;
  try { putFile(tmp, text); fs.renameSync(tmp, file); } catch (e) { rm(tmp); throw e; }
  syncFolder(path.dirname(file));
}
function readLast(file) {
  if (!fs.existsSync(file)) return null;
  let last = null;
  try { last = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { last = null; }
  // (the room's own record of the release it ran: anything else there is not a reason to run an older one)
  if (!last || typeof last.made !== 'string' || !TIME.test(last.made) || typeof last.commit !== 'string') throw new BadUse(`${file} is not the record of the release run before`);
  return last;
}
const rm = (d) => { try { fs.rmSync(d, { recursive: true, force: true }); } catch { /* gone, or never made */ } };
/** A folder made fresh: the release's files 644 in folders 755, whatever the umask. One there already keeps its owner's
 * modes: the room's user may write a folder it does not own, and may not change its modes (the pre-PR review). */
function folder(d) { if (fs.existsSync(d)) return; fs.mkdirSync(d, { recursive: true, mode: 0o755 }); fs.chmodSync(d, 0o755); }

// ── the supervisor ──────────────────────────────────────────────────────────────────────────────────────────
/**
 * Runs until stop() (SIGTERM). `o`: { source (sourceOf), trust (runner.js trustOf), keep, runs, frame, every, ready,
 * stop, pause (ms), env, port, say }. -> { done: Promise, stop() }
 */
function supervise(o) {
  const tell = o.say || say;
  const env0 = o.env || process.env;
  const port = Number(env0.PORT || 9361);
  // (folders this user may write, or bad use: a read-only state disk is a wrong mount, and exit 3 keeps the launcher
  // from having the key released again every half a minute for nothing; the pre-PR review)
  for (const [d, what] of [[o.keep, '--keep'], [path.join(o.keep, 'releases'), '--keep'], [o.runs, '--runs']]) {
    try { folder(d); fs.accessSync(d, fs.constants.W_OK); } catch (e) { throw new BadUse(`${what}: ${d} is not a folder this user may write (${e.code || e.message})`); }
  }
  const lastFile = path.join(o.keep, 'last.json');
  const currentFile = path.join(o.keep, 'current');
  const refusedFile = path.join(o.keep, 'refused.json');
  let last = readLast(lastFile);
  // (releases that did not start, for good: their ids; a release that did not hold, for an hour, in memory)
  let refusedForGood = [];
  try { refusedForGood = JSON.parse(fs.readFileSync(refusedFile, 'utf8')).filter((x) => x && typeof x.id === 'string'); } catch { refusedForGood = []; }
  const refusedNow = new Map();
  const said = new Map();
  const once = (key, line) => { if (said.get(key) === line) return; said.set(key, line); tell(line); };
  // (a run's folder from before this start is nobody's: the product that ran from it has ended with the room)
  for (const f of fs.readdirSync(o.runs)) if (/^run-/.test(f)) rm(path.join(o.runs, f));
  // (and a record cut short by a stop before its rename: the record before it stands)
  for (const f of fs.readdirSync(o.keep)) if (/^incoming-/.test(f) || /^(?:current|last\.json|refused\.json)\.[0-9]+\.new$/.test(f)) rm(path.join(o.keep, f));

  let stopping = false; let wake = () => {};
  let cur = null;   // { id, dir, v }: the room's release
  let prod = null;  // { child, runDir, startedAt, exited, ended }
  let leftover = null;  // a product that ended by itself, whose group may still hold what it started
  let runs = 0; let fails = 0; let restartAt = 0;
  let unrecorded = false;   // the room's release runs, and the state disk has not taken its record yet
  // (a fetch cut short, a release fetched that does not hold, or one the state disk did not take (a full one): the next
  // fetch waits a pause that grows from --every to an hour, so up to a GiB is not fetched again every minute for
  // nothing, nor a new release that does not hold every minute from a source that makes them; the pre-PR review)
  let fetchFails = 0; let fetchAfter = 0;
  const fetchHeld = () => { fetchFails += 1; fetchAfter = Date.now() + Math.min(REFUSED_FOR, o.every * 2 ** (fetchFails - 1)); };

  // (the product runs in a process group of its own, and is stopped as systemd stops a service: SIGTERM to the whole
  // group, SIGKILL to what is left after --stop seconds. So nothing it started runs on with the code of a release the
  // room left. What it starts in a group of its own (a long job of the product) it stops itself, as on
  // today's production server, where such a job is a unit of its own that a restart of the product does not end)
  const group = (p, sig) => { if (!p || !p.child || !p.child.pid) return false; try { process.kill(-p.child.pid, sig); return true; } catch { return false; } };
  /** What is left of a product's group: SIGTERM, then SIGKILL after --stop. -> whether anything had to be killed */
  async function endGroup(p) {
    if (!group(p, 'SIGTERM')) return false;
    const until = Date.now() + o.stop;
    while (Date.now() < until && group(p, 0)) await pause(50);
    return group(p, 0) && group(p, 'SIGKILL');
  }

  /** The release the room ran before, checked again; null when there is none or it no longer holds. */
  function kept() {
    let id;
    try { id = fs.readFileSync(currentFile, 'utf8').trim(); } catch { return null; }
    if (!/^[0-9a-f]{64}$/.test(id)) { tell(`REFUSED: ${currentFile} names no release`); return null; }
    const dir = path.join(o.keep, 'releases', id);
    try {
      const v = R.verifyRelease(R.readRelease(dir), o.trust, last);
      if (v.statementSha256 !== id) throw new R.ReleaseError(`${dir}: its release.json is not the release named ${id.slice(0, 16)}`);
      return { id, dir, v };
    } catch (e) {
      if (!(e instanceof R.ReleaseError)) throw e;
      tell(`REFUSED: the release kept from before: ${e.message}`);
      return null;
    }
  }

  function startProduct(rel) {
    const runDir = path.join(o.runs, `run-${++runs}-${rel.v.commit.slice(0, 12)}`);
    // (BBROOM_IMAGE: the SHA-256 of the image's manifest checked here, so the product shows that one only; none when the
    // release carries no image, whatever this process was given)
    const env = { ...env0, BBROOM_RELEASE: rel.v.commit, BBROOM_RELEASE_DIR: rel.dir };
    delete env.BBROOM_IMAGE;
    if (rel.v.image) env.BBROOM_IMAGE = rel.v.image.sha256;
    const stdio = ['ignore', 'inherit', 'inherit'];
    if (o.frame) stdio.push('pipe'); else delete env.DESK_ROOM_KEY_FD;
    // (waiting: while its start is waited for, an end is the waiter's to answer, not a restart's)
    const p = { runDir, startedAt: Date.now(), ended: null, rel, waiting: true };
    p.exited = new Promise((resolve) => {
      try { R.unpack(rel.v.archive, runDir); } catch (e) { p.ended = { code: null, error: `its folder was not made: ${String(e.code || e.message).slice(0, 120)}` }; resolve(p.ended); return; }
      let child;
      try { child = spawn(process.execPath, [path.join(runDir, o.trust.entry)], { cwd: runDir, stdio, env, detached: true }); } catch (e) { p.ended = { code: null, error: e.code || e.message }; resolve(p.ended); return; }
      p.child = child;
      // (the frame into this start's own pipe, then its end: the product reads it whole once, as from the launcher)
      if (o.frame) { child.stdio[3].on('error', () => {}); child.stdio[3].end(o.frame); }
      child.on('error', (e) => { if (!p.ended) { p.ended = { code: null, error: e.code || e.message }; resolve(p.ended); } });
      child.on('exit', (code, signal) => { if (!p.ended) { p.ended = { code, signal }; resolve(p.ended); } });
    });
    p.exited.then(() => {
      if (prod !== p) return;
      prod = null;
      rm(runDir);
      leftover = p;
      if (stopping || p.stopped || p.waiting) return;
      fails = Date.now() - p.startedAt > STEADY ? 1 : fails + 1;
      restartAt = Date.now() + Math.min(PAUSE_MAX, o.pause * 2 ** (fails - 1));
      tell(`the product of ${rel.v.commit.slice(0, 12)} ended (${endOf(p.ended)}); it starts again in ${Math.round((restartAt - Date.now()) / 1000)} s`);
      wake();
    });
    tell(`running ${o.trust.entry} of ${rel.v.commit.slice(0, 12)} (made ${rel.v.made})`);
    return p;
  }
  const endOf = (e) => (e.error ? `did not start: ${e.error}` : e.signal ? `signal ${e.signal}` : `exit ${e.code}`);

  /** Did the product answer /api/health with ok in --ready seconds (and not end first)? */
  async function ready(p) {
    const until = Date.now() + o.ready;
    while (Date.now() < until && !p.ended && !stopping) {
      try {
        const r = await fetch(`http://127.0.0.1:${port}/api/health`, { redirect: 'error', signal: AbortSignal.timeout(5000) });
        const j = await r.json().catch(() => null);
        if (r.status === 200 && j && j.ok === true) return !p.ended;
      } catch { /* not listening yet */ }
      await Promise.race([pause(500), p.exited]);
    }
    return false;
  }

  async function stopProduct(p) {
    if (!p) return;
    p.stopped = true;
    if (group(p, 'SIGTERM') || (!p.ended && p.child)) {
      if (!p.ended) p.child.kill('SIGTERM');
      const until = Date.now() + o.stop;
      while (Date.now() < until && (!p.ended || group(p, 0))) await (p.ended ? pause(50) : Promise.race([pause(50), p.exited]));
      if (!p.ended || group(p, 0)) {
        tell(`the product of ${p.rel.v.commit.slice(0, 12)} did not stop in ${o.stop / 1000} s: killed`);
        group(p, 'SIGKILL'); if (!p.ended) p.child.kill('SIGKILL');
      }
    }
    await p.exited;
    if (prod === p) prod = null;
    if (leftover === p) leftover = null;
    rm(p.runDir);
  }

  /** One start of a release until it answers; -> true, or false with nothing left running. */
  async function startAndWait(rel) {
    // (what a product that ended by itself left in its group ends before the next one starts)
    if (leftover) { const l = leftover; leftover = null; if (await endGroup(l)) tell(`what the product of ${l.rel.v.commit.slice(0, 12)} left running did not stop in ${o.stop / 1000} s: killed`); }
    const p = startProduct(rel);
    prod = p;
    if (await ready(p)) { p.waiting = false; tell(`the product of ${rel.v.commit.slice(0, 12)} answers`); return true; }
    if (!stopping) tell(`the product of ${rel.v.commit.slice(0, 12)} did not answer in ${o.ready / 1000} s${p.ended ? ` (${endOf(p.ended)})` : ''}`);
    await stopProduct(p);
    return false;
  }

  /** A release of the source newer than the room's, fetched and checked; null when there is none (or it does not hold). */
  async function look() {
    let id = null; let fetching = false;
    try {
      const nameBytes = await o.source.get('latest', MAX.latest);
      if (!nameBytes) { once('look', `the source (${o.source.name}) holds no release yet`); return null; }
      const name = nameBytes.toString('utf8').trim();
      if (!NAME.test(name)) throw new R.ReleaseError(`latest: ${JSON.stringify(name.slice(0, 40))} is not the name of a release's folder`);
      const st = await o.source.get(`${name}/release.json`, MAX['release.json']);
      if (!st) throw new R.ReleaseError(`${name}/release.json: not there`);
      id = sha256hex(st);
      if (cur && cur.id === id) { once('look', `the source's latest is the release the room runs (${cur.v.commit.slice(0, 12)})`); return null; }
      const gone = refusedForGood.find((x) => x.id === id);
      if (gone) { once('look', `the source's latest (${name}) did not start before: not tried again`); return null; }
      if ((refusedNow.get(id) || 0) > Date.now()) return null;
      const s = R.statementOf(st, o.trust);
      // (the release run before, again, only when the room runs nothing: its kept copy no longer held)
      if (last && (s.made < last.made || (s.made === last.made && (s.commit !== last.commit || cur)))) { once('look', `the source's latest (${name}, made ${s.made}) is not newer than the room's release (made ${last.made})`); return null; }
      if (Date.now() < fetchAfter) return null;
      // (fetched into a folder of its own on the state disk, checked whole, before anything stops)
      const into = path.join(o.keep, `incoming-${process.pid}-${Date.now()}`);
      fetching = true;
      folder(into);
      try {
        putFile(path.join(into, 'release.json'), st);
        for (const f of ['release.sig', 'entry.json', 'archive.tar']) {
          const b = await o.source.get(`${name}/${f}`, MAX[f]);
          if (!b) throw new R.ReleaseError(`${name}/${f}: not there`);
          putFile(path.join(into, f), b);
        }
        const m = await o.source.get(`${name}/image/manifest.json`, MAX['image/manifest.json']);
        if (m) {
          folder(path.join(into, 'image'));
          putFile(path.join(into, 'image', 'manifest.json'), m);
          for (const f of ['image/manifest.sig', 'image/entry.json']) {
            const b = await o.source.get(`${name}/${f}`, MAX[f]);
            if (!b) throw new R.ReleaseError(`${name}/${f}: not there`);
            putFile(path.join(into, f), b);
          }
        }
        const v = R.verifyRelease(R.readRelease(into), o.trust, last);
        // (its folders flushed too: the release named as the room's after a switch is on the disk whole)
        if (m) syncFolder(path.join(into, 'image'));
        syncFolder(into);
        return { id, dir: into, v };
      } catch (e) { rm(into); throw e; }
    } catch (e) {
      if (fetching && !(e instanceof BadUse)) fetchHeld();
      if (e instanceof Unfetched) { once('look', `the source did not answer: ${e.message}`); return null; }
      // (the state disk did not take what came, a full disk say: tried again after the pause, the room's release runs on)
      if (e instanceof BadUse) throw e;
      if (!(e instanceof R.ReleaseError)) { once('look', `the release was not fetched: ${String((e && (e.code || e.message)) || e).slice(0, 160)}`); return null; }
      if (id) refusedNow.set(id, Date.now() + REFUSED_FOR);
      once('look', `REFUSED: the source's latest: ${e.message}`);
      return null;
    }
  }

  /**
   * The room's release on the state disk: named first (`current`), then recorded as run (`last.json`), so a start
   * between the two still runs it; then the other releases go. A disk that does not take it (a full one) is said once
   * and tried again at each look, and the release runs on meanwhile: exit 1 would have the launcher release the key
   * again and again for nothing (the pre-PR review).
   */
  function record() {
    try {
      writeWhole(currentFile, `${cur.id}\n`);
      writeWhole(lastFile, `${JSON.stringify({ made: cur.v.made, commit: cur.v.commit, log_index: cur.v.logIndex })}\n`);
      for (const f of fs.readdirSync(path.join(o.keep, 'releases'))) if (f !== cur.id) rm(path.join(o.keep, 'releases', f));
    } catch (e) {
      unrecorded = true;
      once('record', `the state disk did not take the record of release ${cur.v.commit.slice(0, 12)}: ${e.code || e.message}; tried again at the next look`);
      return false;
    }
    if (unrecorded) tell(`the record of release ${cur.v.commit.slice(0, 12)} is on the state disk`);
    unrecorded = false; said.delete('record');
    return true;
  }

  async function switchTo(nx) {
    const old = cur;
    const dir = path.join(o.keep, 'releases', nx.id);
    rm(dir);
    // (a state disk that does not take it: said once, fetched again at the next look; the room's release runs on)
    try { fs.renameSync(nx.dir, dir); } catch (e) { rm(nx.dir); fetchHeld(); once('look', `the release was not kept: ${e.code || e.message}`); return; }
    fetchFails = 0;
    syncFolder(path.join(o.keep, 'releases'));
    tell(`release ${nx.v.commit} made ${nx.v.made} holds: in the log at ${nx.v.logIndex}${nx.v.image ? `, its image PCR 4 ${nx.v.image.pcr4}` : ''}; the room moves to it from ${old ? old.v.commit.slice(0, 12) : 'none'}`);
    const rel = { ...nx, dir };
    if (prod) await stopProduct(prod);
    if (stopping) { rm(dir); return; }
    if (await startAndWait(rel)) {
      last = { made: nx.v.made, commit: nx.v.commit };
      cur = rel; fails = 0;
      record();
      tell(`the room runs release ${nx.v.commit.slice(0, 12)}`);
      return;
    }
    if (stopping) { rm(dir); return; }
    refusedForGood = [...refusedForGood.filter((x) => x.id !== nx.id), { id: nx.id, commit: nx.v.commit, made: nx.v.made, at: new Date().toISOString() }].slice(-100);
    // (a state disk that does not take it: said; the refusal holds in memory while this runs)
    try { writeWhole(refusedFile, `${JSON.stringify(refusedForGood)}\n`); } catch (e) { tell(`the state disk did not take ${refusedFile}: ${e.code || e.message}`); }
    rm(dir);
    tell(`REFUSED: release ${nx.v.commit.slice(0, 12)} did not start: never tried again${old ? `; back to ${old.v.commit.slice(0, 12)}` : ''}`);
    if (old && !(await startAndWait(old)) && !stopping) { fails += 1; restartAt = Date.now() + Math.min(PAUSE_MAX, o.pause * 2 ** (fails - 1)); }
  }

  async function loop() {
    // (whatever ends it, the product stops first: nothing of the room's release runs on without its supervisor)
    try { await run(); } finally { await stopProduct(prod); if (leftover) await endGroup(leftover); }
  }
  async function run() {
    cur = kept();
    // (the record of the release run catches up with the release kept: a stop between naming it and recording it left
    // the record of the one before, and a release of the source made between the two would pass for a newer one; the
    // pre-PR review)
    if (cur && (!last || last.made !== cur.v.made || last.commit !== cur.v.commit)) {
      last = { made: cur.v.made, commit: cur.v.commit };
      if (record()) tell(`the record of the release run is the kept release's again (made ${cur.v.made})`);
    }
    if (cur) {
      tell(`the room's release: ${cur.v.commit} made ${cur.v.made}, in the log at ${cur.v.logIndex}`);
      if (!(await startAndWait(cur)) && !stopping) { fails = 1; restartAt = Date.now() + o.pause; }
    }
    let nextLook = 0;
    while (!stopping) {
      if (Date.now() >= nextLook) {
        if (unrecorded && cur) record();
        const nx = await look();
        nextLook = Date.now() + o.every;
        if (nx && !stopping) await switchTo(nx);
      }
      if (!stopping && cur && !prod && Date.now() >= restartAt) {
        if (!(await startAndWait(cur)) && !stopping) { fails += 1; restartAt = Date.now() + Math.min(PAUSE_MAX, o.pause * 2 ** (fails - 1)); }
      }
      if (stopping) break;
      const until = Math.min(nextLook, cur && !prod ? restartAt : Infinity);
      await new Promise((resolve) => { const h = setTimeout(resolve, Math.max(0, until - Date.now())); wake = () => { clearTimeout(h); resolve(); }; });
    }
  }

  const done = loop();
  return {
    done,
    stop() { stopping = true; wake(); if (prod && prod.child && !prod.ended) group(prod, 'SIGTERM'); return done; },
  };
}

// ── the command line ────────────────────────────────────────────────────────────────────────────────────────
function parse(argv) {
  const FLAGS = { '--source': 'source', '--trust': 'trust', '--keep': 'keep', '--runs': 'runs', '--every': 'every', '--ready': 'ready', '--stop': 'stop', '--pause': 'pause' };
  const o = {};
  for (let i = 0; i < argv.length; i++) {
    const k = FLAGS[argv[i]];
    if (!k) throw new BadUse(`${String(argv[i]).slice(0, 40)}: not a flag of this`);
    if (k in o) throw new BadUse(`${argv[i]} twice`);
    if (i + 1 >= argv.length || argv[i + 1] === '' || argv[i + 1].startsWith('--')) throw new BadUse(`${argv[i]}: no value`);
    o[k] = argv[++i];
  }
  for (const k of ['source', 'trust', 'keep', 'runs']) if (!o[k]) throw new BadUse(`--${k} is needed`);
  for (const k of ['keep', 'runs']) if (!path.isAbsolute(o[k])) throw new BadUse(`--${k}: an absolute path`);
  const secs = (k, dflt, min, max) => {
    if (o[k] === undefined) return dflt * 1000;
    const n = Number(o[k]);
    if (!Number.isFinite(n) || n < min || n > max) throw new BadUse(`--${k}: seconds, ${min} to ${max}`);
    return Math.round(n * 1000);
  };
  let trust;
  try { trust = R.trustOf(JSON.parse(fs.readFileSync(o.trust, 'utf8'))); } catch (e) { throw new BadUse(`--trust: ${e instanceof R.ReleaseError ? e.message : `${o.trust} is not a trust.json`}`); }
  return { source: sourceOf(o.source), trust, keep: o.keep, runs: o.runs, every: secs('every', 60, 0.1, 86400), ready: secs('ready', 300, 1, 3600), stop: secs('stop', 60, 0.1, 600), pause: secs('pause', 5, 0.1, 300) };
}

function main(argv) {
  let o; let frame;
  try {
    o = parse(argv);
    frame = readFrame(process.env.DESK_ROOM_KEY_FD);
    const s = supervise({ ...o, frame, env: process.env });
    for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => { s.stop(); });
    return s.done.then(() => { if (frame) frame.fill(0); say('stopped'); return 0; }, (e) => {
      if (frame) frame.fill(0);
      if (e instanceof BadUse) { process.stderr.write(`bbroom-serve: ${e.message}\n`); return 3; }
      process.stderr.write(`bbroom-serve: ${e && e.stack ? e.stack : e}\n`);
      return 1;
    });
  } catch (e) {
    if (frame) frame.fill(0);
    if (e instanceof BadUse) { process.stderr.write(`bbroom-serve: ${e.message}\n`); return Promise.resolve(3); }
    throw e;
  }
}

module.exports = { supervise, sourceOf, readFrame, readLast, parse, BadUse, Unfetched, MAX, NAME };

if (require.main === module) main(process.argv.slice(2)).then((code) => { process.exitCode = code; process.exit(); });
