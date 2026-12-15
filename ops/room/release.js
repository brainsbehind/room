'use strict';
// The room's releases, made (ops/room, step 5 «Запечатана кімната»; README.md «A release»; the decisions of
// 12.12.2026: 40, the public Rekor, and 42, every image's manifest published). The runner
// (runner/runner.js) takes a release only when the release key signed it and the transparency log holds it; this makes
// the four files it takes, and puts an image's manifest into the same log the same way, so anybody can hold the PCR 4
// a room attests against what its image was made of.
//
//   node release.js make    --git <repo> --commit <commit> --repo <owner>/<name> --out <new dir> [--made <UTC time>]
//   node release.js sign    --out <dir> --trust <trust.json> --key <key> [--token-file <file>]
//   node release.js log     --out <dir> --trust <trust.json> --rekor <url> [--dry-run]
//   node release.js check   --out <dir> --trust <trust.json> [--last <file>]
//   node release.js release --git <repo> --commit <commit> --out <new dir> --trust <trust.json> --key <key> --rekor <url>
//                           [--image <dir>] [--made <UTC time>] [--token-file <file>] [--dry-run]
//                                                                                   (make, sign, log, check)
//   node release.js image   --manifest <manifest-prod.json> --out <new dir> --trust <trust.json> --key <key>
//                           --rekor <url> [--token-file <file>] [--dry-run]                 (an image's manifest)
//   node release.js trust   --repo <owner>/<name> --release-key <pem> --log-key <pem> --log-name <name>
//   node release.js put     --out <dir> --trust <trust.json> --to <dir | https://<account>.blob.core.windows.net/<container>[/<folder>]>
//                           [--token-file <file>]                          (a release that holds, into the room's source)
//
// A release's folder: release.json (canonical), release.sig, archive.tar, entry.json, as the runner reads them. An
// image's folder: manifest.json (the build's manifest, its bytes as they are), manifest.sig, entry.json. With --image
// (an image's folder that holds) the release carries it in image/, for the room's page to show beside the report
// (lib/roomreport.js); the runner takes no release whose image/ does not hold.
//
// The key (--key), the release key the room's trust.json names, by one of:
//   https://<vault>.vault.azure.net/keys/<name>/<version>   a Key Vault key (EC P-256, its id as Azure gives it, with its
//                                                          version): it signs in the vault and never leaves it. The
//                                                          token is the machine's identity's (IMDS), or a bearer token
//                                                          in --token-file (az account get-access-token --resource
//                                                          https://vault.azure.net --query accessToken -o tsv)
//   file:<path>                                            a PEM private key (a staging room's, a test's)
// A key file or a token file that others than its owner may read is refused. Neither is ever printed.
// Before a signature is written it is checked against the release key of trust.json: a key the room does not trust
// signs nothing that would go to the public log.
//
// The log (--rekor): Rekor v1's API (https://rekor.sigstore.dev, decision 40). An entry is a hashedrekord of the
// statement's SHA-256 with the signature and the release key's public half, nothing else: the statement itself, the
// archive and the manifest are not sent. What the log holds is public and stays: --dry-run says what would be sent and
// sends nothing. The log's answer is checked as the runner checks it (the log's promise, an inclusion proof up to a
// checkpoint the log signed, this very statement, signature and key) before entry.json is written; an answer that does
// not hold is kept beside it as entry.refused.json, to see why.
//
// The room's source (put; runner/serve.js reads it): a folder of each release, named <made>-<commit's first 12>, with
// the release's files (image/ too; release.json last), and `latest`, the name of the newest, written after the folder is
// whole; put again, the name must hold the same files, no more and no fewer. A blob
// container takes them with the machine's identity (Storage Blob Data Contributor on it), or a token in --token-file
// (az account get-access-token --resource https://storage.azure.com/). Only a release that holds goes there.
//
// Exit: 0 done (check: it holds), 2 it does not hold or a service said no, 3 bad use.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
const R = require('./runner/runner');

class Refused extends Error {
  constructor(message) { super(message); this.name = 'Refused'; }
}
class BadUse extends Error {
  constructor(message) { super(message); this.name = 'BadUse'; }
}
const refuse = (m) => { throw new Refused(m); };
const sha256 = (b) => crypto.createHash('sha256').update(b).digest();
const say = (s) => process.stdout.write(`bbroom-release: ${s}\n`);
const TIME = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/;
const API = 'api-version=7.4';

// ── what the room trusts, and a key that others may not read ────────────────────────────────────────────────
function readTrust(file) {
  let t;
  try { t = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { throw new BadUse(`--trust: ${file} is not a trust.json`); }
  try { return R.trustOf(t); } catch (e) { if (e instanceof R.ReleaseError) throw new BadUse(`--trust: ${e.message}`); throw e; }
}
/** A file only its owner may read (a key, a token): its text. */
function ownersOnly(file, what) {
  let st;
  try { st = fs.statSync(file); } catch { throw new BadUse(`${what}: ${file} cannot be read`); }
  if (!st.isFile()) throw new BadUse(`${what}: ${file} is not a file`);
  if (st.mode & 0o077) throw new BadUse(`${what}: ${file} may be read by others than its owner (mode ${(st.mode & 0o777).toString(8)}): chmod 600 first`);
  return fs.readFileSync(file, 'utf8');
}
const spki = (k) => k.export({ type: 'spki', format: 'der' });
const pemOf = (k) => k.export({ type: 'spki', format: 'pem' });
/** A file of the folder, readable by anybody (it is public) whatever the umask of whoever runs this. */
const put = (file, data) => { fs.writeFileSync(file, data); fs.chmodSync(file, 0o644); };

// ── HTTP: the vault, the machine's identity, the log ───────────────────────────────────────────────────────
// (plain http only to this machine itself: a test's made-up vault or log; anything else is https)
const LOOPBACK = /^http:\/\/(127\.0\.0\.1|\[::1\])(:\d+)?\//;
function httpsOrLoopback(u, what) {
  let url;
  try { url = new URL(u); } catch { throw new BadUse(`${what}: ${String(u).slice(0, 120)} is not an address`); }
  if (url.protocol !== 'https:' && !LOOPBACK.test(url.href)) throw new BadUse(`${what}: https only (${url.protocol})`);
  if (url.username || url.password || url.hash) throw new BadUse(`${what}: an address with no user, password or fragment`);
  return url;
}
async function http(method, url, { headers = {}, body, timeout = 30000 } = {}) {
  const res = await fetch(url, { method, headers: body === undefined ? headers : { 'content-type': 'application/json', ...headers }, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'error', signal: AbortSignal.timeout(timeout) });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { json = null; }
  return { status: res.status, json, text, location: res.headers.get('location') };
}
// (a service's own words, short, never a header: a token is never in what is said)
const said = (r) => String((r.json && (r.json.message || (r.json.error && r.json.error.message))) || r.text || '').replace(/\s+/g, ' ').slice(0, 200);
const retryMs = () => { const n = Number(process.env.BBROOM_RETRY_MS); return Number.isFinite(n) && n >= 0 ? n : 2000; };
const pause = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); });

/** A token for Key Vault: --token-file, or the machine's identity (IMDS). */
const vaultToken = (tokenFile) => azureToken('https://vault.azure.net', tokenFile);
/** A token for an Azure service (`resource`): --token-file, or the machine's identity (IMDS). */
async function azureToken(resource, tokenFile) {
  if (tokenFile) {
    const t = ownersOnly(tokenFile, '--token-file').trim();
    if (!/^[A-Za-z0-9._~+/=-]{20,8192}$/.test(t)) throw new BadUse('--token-file: not a bearer token');
    return t;
  }
  // (BBROOM_IMDS: a test's made-up identity on this machine; the machine's own is at the one address Azure gives it)
  const base = process.env.BBROOM_IMDS ? httpsOrLoopback(process.env.BBROOM_IMDS, 'BBROOM_IMDS').href.replace(/\/$/, '') : 'http://169.254.169.254';
  if (process.env.BBROOM_IMDS && !LOOPBACK.test(`${base}/`)) throw new BadUse('BBROOM_IMDS: only a made-up identity on this machine');
  let r;
  try { r = await http('GET', `${base}/metadata/identity/oauth2/token?api-version=2018-02-01&resource=${encodeURIComponent(resource)}`, { headers: { Metadata: 'true' }, timeout: 10000 }); } catch (e) { return refuse(`the machine's identity gave no token (${e.cause ? e.cause.code || e.cause.message || e.name : e.name}): no --token-file and no identity here`); }
  if (r.status !== 200 || !r.json || typeof r.json.access_token !== 'string') refuse(`the machine's identity gave no token (${r.status})`);
  return r.json.access_token;
}

/** An ECDSA signature as the vault gives it (r and s, 32 bytes each) -> DER, as the runner and Rekor take it. */
function derOfRaw(raw) {
  if (!Buffer.isBuffer(raw) || raw.length !== 64) refuse('the vault\'s signature is not an ES256 one (64 bytes)');
  const int = (b) => {
    let i = 0; while (i < b.length - 1 && b[i] === 0) i++;
    let v = b.subarray(i);
    if (v[0] & 0x80) v = Buffer.concat([Buffer.from([0]), v]);
    return Buffer.concat([Buffer.from([0x02, v.length]), v]);
  };
  const body = Buffer.concat([int(raw.subarray(0, 32)), int(raw.subarray(32))]);
  return Buffer.concat([Buffer.from([0x30, body.length]), body]);
}

/** --key, read (before anything is made or asked): { file } or { kid, name } */
function keyOf(spec) {
  if (typeof spec !== 'string' || !spec) throw new BadUse('--key: a Key Vault key id or file:<pem>');
  if (spec.startsWith('file:')) { ownersOnly(spec.slice(5), '--key'); return { file: spec.slice(5) }; }
  const url = httpsOrLoopback(spec, '--key');
  const m = url.pathname.match(/^\/keys\/([A-Za-z0-9-]{1,127})\/([0-9a-f]{32})$/);
  if (!m || url.search || (url.protocol === 'https:' && !/^[a-z0-9-]{3,24}\.vault\.azure\.net$/.test(url.hostname))) throw new BadUse('--key: a Key Vault key id with its version, https://<vault>.vault.azure.net/keys/<name>/<version>');
  return { kid: `${url.origin}${url.pathname}`, name: `${m[1]}/${m[2]}` };
}

/** The signer --key names. -> { publicKey, sign(bytes) -> DER, name } */
async function signerOf(spec, tokenFile) {
  const k = keyOf(spec);
  if (k.file) {
    const text = ownersOnly(k.file, '--key');
    let key;
    try { key = crypto.createPrivateKey(text); } catch { throw new BadUse('--key: the file holds no private key'); }
    if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails.namedCurve !== 'prime256v1') throw new BadUse('--key: not an ECDSA P-256 key');
    return { name: 'a key file', publicKey: crypto.createPublicKey(key), sign: async (bytes) => crypto.sign('sha256', bytes, { key, dsaEncoding: 'der' }) };
  }
  const { kid } = k;
  const token = await vaultToken(tokenFile);
  const auth = { authorization: `Bearer ${token}` };
  // (the vault not answering is said as that, never with what was sent)
  const vault = async (method, url, body) => { try { return await http(method, url, { headers: auth, body }); } catch (e) { return refuse(`the vault did not answer (${e.cause ? e.cause.code || e.cause.message || e.name : e.name})`); } };
  const got = await vault('GET', `${kid}?${API}`);
  if (got.status !== 200 || !got.json || !got.json.key) refuse(`the vault did not give the key (${got.status}: ${said(got)})`);
  const jwk = got.json.key;
  if (jwk.kid !== kid) refuse('the vault gave another key than the one named');
  if (!['EC', 'EC-HSM'].includes(jwk.kty) || jwk.crv !== 'P-256') refuse(`the vault's key is not an EC P-256 one (${String(jwk.kty)} ${String(jwk.crv)})`);
  let publicKey;
  try { publicKey = crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }, format: 'jwk' }); } catch { return refuse('the vault\'s key is not a public key'); }
  return {
    name: k.name,
    publicKey,
    sign: async (bytes) => {
      const r = await vault('POST', `${kid}/sign?${API}`, { alg: 'ES256', value: sha256(bytes).toString('base64url') });
      if (r.status !== 200 || !r.json || typeof r.json.value !== 'string') refuse(`the vault did not sign (${r.status}: ${said(r)})`);
      if (r.json.kid !== kid) refuse('the vault signed with another key than the one named');
      return derOfRaw(Buffer.from(r.json.value, 'base64url'));
    },
  };
}

/** Signs `bytes` with --key; the signature is the release key's (trust.json), or nothing is written. -> DER */
async function signWith(bytes, trust, keySpec, tokenFile) {
  const signer = await signerOf(keySpec, tokenFile);
  if (!spki(signer.publicKey).equals(spki(trust.releaseKey))) refuse(`--key (${signer.name}) is not the release key trust.json names: what it signs the room would refuse`);
  const sig = await signer.sign(bytes);
  if (!crypto.verify('sha256', bytes, { key: trust.releaseKey, dsaEncoding: 'der' }, sig)) refuse('the signature made is not the release key\'s');
  return sig;
}

// ── the log ─────────────────────────────────────────────────────────────────────────────────────────────
/** The entry that goes to the log: a hashedrekord of these bytes' SHA-256, this signature, the release key. */
const hashedrekord = (bytes, sig, trust) => ({
  apiVersion: '0.0.1',
  kind: 'hashedrekord',
  spec: { data: { hash: { algorithm: 'sha256', value: sha256(bytes).toString('hex') } }, signature: { content: sig.toString('base64'), publicKey: { content: Buffer.from(pemOf(trust.releaseKey)).toString('base64') } } },
});

/** One request to the log, again while it is down or busy (Rekor v1 now and then answers 5xx). */
async function toLog(method, url, body) {
  const tries = 6;
  let last = '';
  for (let i = 0; i < tries; i++) {
    if (i) await pause(retryMs() * 2 ** (i - 1));
    let r;
    try { r = await http(method, url, { body }); } catch (e) { last = e.cause ? e.cause.code || e.cause.message || e.name : e.name; continue; }
    if (r.status === 429 || r.status >= 500) { last = `${r.status}: ${said(r)}`; continue; }
    return r;
  }
  return refuse(`the log did not answer after ${tries} tries (${last})`);
}

/** Puts these bytes' entry into the log at `rekor` and gets it back with its inclusion proof. -> Rekor's answer */
async function putInLog(rekor, bytes, sig, trust) {
  const base = httpsOrLoopback(rekor, '--rekor').href.replace(/\/$/, '');
  const entries = `${base}/api/v1/log/entries`;
  let r = await toLog('POST', entries, hashedrekord(bytes, sig, trust));
  if (r.status === 409) {
    // the log holds this very entry already (a release logged before, its run stopped after): the log's own record
    const named = !r.location && r.json && typeof r.json.message === 'string' && r.json.message.match(/UUID ([0-9a-f]{64,80})\b/);
    const loc = r.location ? new URL(r.location, `${base}/`) : named ? new URL(`${base}/api/v1/log/entries/${named[1]}`) : null;
    if (!loc || loc.origin !== new URL(base).origin || !/^\/api\/v1\/log\/entries\/[0-9a-f]{64,80}$/.test(loc.pathname)) refuse(`the log holds this entry already and did not say where (${said(r)})`);
    r = await toLog('GET', loc.href);
  }
  if (![200, 201].includes(r.status) || !r.json || typeof r.json !== 'object') refuse(`the log did not take the entry (${r.status}: ${said(r)})`);
  let answer = r.json;
  const keys = Object.keys(answer);
  if (keys.length !== 1 || !/^[0-9a-f]{64,80}$/.test(keys[0])) refuse('the log\'s answer is not one entry');
  // (Rekor's answer before the tree took the entry has no inclusion proof yet: asked again until it has)
  for (let i = 0; !(answer[keys[0]].verification && answer[keys[0]].verification.inclusionProof); i++) {
    if (i === 5) refuse('the log took the entry but gave no inclusion proof of it');
    await pause(retryMs() * 2 ** i);
    const again = await toLog('GET', `${entries}/${keys[0]}`);
    if (again.status !== 200 || !again.json || !again.json[keys[0]]) refuse(`the log did not give its entry back (${again.status}: ${said(again)})`);
    answer = { [keys[0]]: again.json[keys[0]] };
  }
  return answer;
}

/** Puts `bytes` (signed: sig) into the log and writes entry.json into `out` once it holds; or says why not. */
async function logInto(out, rekor, bytes, sig, trust, dryRun) {
  if (dryRun) {
    say(`dry run: nothing sent; to ${httpsOrLoopback(rekor, '--rekor').origin} would go:`);
    process.stdout.write(`${JSON.stringify(hashedrekord(bytes, sig, trust))}\n`);
    return null;
  }
  const answer = await putInLog(rekor, bytes, sig, trust);
  let at;
  try { at = R.entryOf(answer, bytes, sig, trust); } catch (e) {
    if (!(e instanceof R.ReleaseError)) throw e;
    put(path.join(out, 'entry.refused.json'), `${JSON.stringify(answer)}\n`);
    return refuse(`the log's answer does not hold (${e.message}); kept as entry.refused.json`);
  }
  put(path.join(out, 'entry.json'), `${JSON.stringify(answer)}\n`);
  say(`in the log at ${at.logIndex} (a tree of ${at.treeSize}), at ${new Date(at.integratedTime * 1000).toISOString().replace('.000Z', 'Z')}`);
  return at;
}

// ── a release, made ─────────────────────────────────────────────────────────────────────────────────────
function newFolder(out) {
  if (!out) throw new BadUse('--out: a new folder');
  if (fs.existsSync(out) && (!fs.statSync(out).isDirectory() || fs.readdirSync(out).length)) throw new BadUse(`--out: ${out} is there already and not empty: a new folder for each`);
  fs.mkdirSync(out, { recursive: true, mode: 0o755 });
  fs.chmodSync(out, 0o755);
}

/** release.json and archive.tar of `commit` of the repository at `git`. -> the statement's bytes */
function make({ git, commit, repo, out, made }) {
  if (!git || !commit) throw new BadUse('make: --git <repo> --commit <commit>');
  if (typeof repo !== 'string' || !/^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/.test(repo)) throw new BadUse('--repo: <owner>/<name>');
  const when = made || new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  if (!TIME.test(when) || Number.isNaN(Date.parse(when))) throw new BadUse('--made: a UTC time, 2026-12-14T10:00:00Z');
  if (/^-/.test(commit)) throw new BadUse('--commit: a commit');
  let id;
  try { id = execFileSync('git', ['-C', git, 'rev-parse', '--verify', '--quiet', `${commit}^{commit}`], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim(); } catch { throw new BadUse(`--commit: ${commit} is not a commit of ${git}`); }
  if (!/^([0-9a-f]{40}|[0-9a-f]{64})$/.test(id)) throw new BadUse(`--commit: ${commit} is not a commit of ${git}`);
  // (git archive of a commit names it in the archive's own header: the runner holds the two together)
  const archive = execFileSync('git', ['-C', git, 'archive', '--format=tar', id], { maxBuffer: 2 ** 31 - 1, stdio: ['ignore', 'pipe', 'pipe'] });
  let arch;
  try { arch = R.archiveOf(archive, id); } catch (e) { if (e instanceof R.ReleaseError) refuse(`the runner would refuse this archive: ${e.message}`); throw e; }
  const statement = Buffer.from(R.canonical({ archive_sha256: sha256(archive).toString('hex'), commit: id, kind: R.KIND, made: when, repo }), 'utf8');
  newFolder(out);
  put(path.join(out, 'archive.tar'), archive);
  put(path.join(out, 'release.json'), statement);
  say(`made ${out}: ${repo} ${id} made ${when}, archive ${sha256(archive).toString('hex').slice(0, 16)}, ${arch.files.length} files`);
  return statement;
}

const readOut = (out, name) => { try { return fs.readFileSync(path.join(out, name)); } catch { throw new BadUse(`--out: no ${name} in ${out}`); } };

async function sign({ out, trust, key, tokenFile }) {
  const statement = readOut(out, 'release.json');
  // (the release key signs only what the room may run: anybody may put a signature of ours into the public log)
  unlogged(statement, readOut(out, 'archive.tar'), trust);
  const sig = await signWith(statement, trust, key, tokenFile);
  put(path.join(out, 'release.sig'), `${sig.toString('base64')}\n`);
  say(`signed release.json (${sha256(statement).toString('hex').slice(0, 16)}) with the release key`);
  return sig;
}

/** --out holds a release (release.json) or an image's manifest (manifest.json): what it is, and its signature. */
function signedIn(out) {
  const isRelease = fs.existsSync(path.join(out, 'release.json'));
  const name = isRelease ? 'release.json' : 'manifest.json';
  const bytes = readOut(out, name);
  const text = readOut(out, isRelease ? 'release.sig' : 'manifest.sig').toString('utf8').trim();
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(text)) refuse(`${isRelease ? 'release' : 'manifest'}.sig: not base64`);
  return { isRelease, name, bytes, sig: Buffer.from(text, 'base64') };
}

/** A release as the runner checks it, all but its entry in the log: its statement, its archive and the first file. */
function unlogged(statement, archive, trust) {
  const st = R.statementOf(statement, trust);
  if (!sha256(archive).equals(Buffer.from(st.archive_sha256, 'hex'))) refuse('archive.tar: not the archive release.json names');
  const arch = R.archiveOf(archive, st.commit);
  if (!arch.files.some((f) => f.path === trust.entry)) refuse(`archive.tar: no ${trust.entry}, the file the room starts`);
  return st;
}

async function log({ out, trust, rekor, dryRun }) {
  if (!rekor) throw new BadUse('log: --rekor <url>');
  const s = signedIn(out);
  if (!crypto.verify('sha256', s.bytes, { key: trust.releaseKey, dsaEncoding: 'der' }, s.sig)) refuse(`${s.name}: its signature is not the release key's: not sent`);
  // (what goes to the public log stays there: only a release the runner would take but for its entry, or a prod image's
  // manifest, is sent)
  if (s.isRelease) unlogged(s.bytes, readOut(out, 'archive.tar'), trust);
  else imageManifest(s.bytes);
  return logInto(out, rekor, s.bytes, s.sig, trust, dryRun);
}

function check({ out, trust, last }) {
  const s = signedIn(out);
  let entry;
  try { entry = JSON.parse(readOut(out, 'entry.json').toString('utf8')); } catch (e) { if (e instanceof BadUse) throw e; return refuse('entry.json: not JSON'); }
  if (!s.isRelease) {
    const m = imageManifest(s.bytes);
    if (!crypto.verify('sha256', s.bytes, { key: trust.releaseKey, dsaEncoding: 'der' }, s.sig)) refuse('manifest.sig: not the release key\'s signature of manifest.json');
    const at = R.entryOf(entry, s.bytes, s.sig, trust);
    say(`image ${String(m.image || '?').slice(0, 60)} PCR 4 ${m.pcr4_b64}: signed by the release key, in the log at ${at.logIndex} (a tree of ${at.treeSize})`);
    return at;
  }
  let prev = null;
  if (last) {
    try { prev = JSON.parse(fs.readFileSync(last, 'utf8')); } catch { prev = null; }
    if (!prev || typeof prev.made !== 'string' || !TIME.test(prev.made) || typeof prev.commit !== 'string') throw new BadUse(`--last: ${last} is not the record of a release`);
  }
  // (as the runner reads the folder: image/ too, when the release carries one)
  const r = R.verifyRelease({ ...R.readRelease(out), entry }, trust, prev);
  say(`release ${r.commit} made ${r.made}: holds: signed by the release key, in the log at ${r.logIndex} (a tree of ${r.treeSize}), archive ${r.archiveSha256.slice(0, 16)}, ${r.archive.files.length} files`);
  // (the image it carries, when it carries one: as an image's own folder is checked)
  if (fs.existsSync(path.join(out, 'image'))) check({ out: path.join(out, 'image'), trust });
  return r;
}

// ── an image's manifest (decision 42) ───────────────────────────────────────────────────────────────────
/** The manifest of a prod image (ops/room/build.sh), as policy.py takes it and the runner checks it. -> the manifest */
function imageManifest(bytes) {
  try { return R.imageManifestOf(bytes); } catch (e) { if (e instanceof R.ReleaseError) refuse(e.message); throw e; }
}

async function image({ manifest, out, trust, key, tokenFile, rekor, dryRun }) {
  if (!manifest || !rekor) throw new BadUse('image: --manifest <manifest-prod.json> --rekor <url>');
  let bytes;
  try { bytes = fs.readFileSync(manifest); } catch { throw new BadUse(`--manifest: ${manifest} cannot be read`); }
  const m = imageManifest(bytes);
  const sig = await signWith(bytes, trust, key, tokenFile);
  newFolder(out);
  put(path.join(out, 'manifest.json'), bytes);
  put(path.join(out, 'manifest.sig'), `${sig.toString('base64')}\n`);
  say(`signed the manifest of ${String(m.image || '?').slice(0, 60)} (PCR 4 ${m.pcr4_b64}) with the release key`);
  const at = await logInto(out, rekor, bytes, sig, trust, dryRun);
  if (at) check({ out, trust });
  return at;
}

// ── the room's source (runner/serve.js) ─────────────────────────────────────────────────────────────────
const SOURCE_FILES = ['release.json', 'release.sig', 'entry.json', 'archive.tar'];
const IMAGE_FILES = ['image/manifest.json', 'image/manifest.sig', 'image/entry.json'];
/** The release in `out`, checked, into the room's source: its folder whole, then `latest`. -> the folder's name */
async function putRelease({ out, trust, to, tokenFile }) {
  if (!to) throw new BadUse('put: --to <folder | https address of a blob container>');
  // (where it goes, read before anything is checked or sent)
  const blob = /^[a-z]+:/i.test(to);
  const url = blob ? httpsOrLoopback(to, '--to') : null;
  if (url && url.search) throw new BadUse('--to: an address with no query');
  if (!blob && !path.isAbsolute(to)) throw new BadUse('--to: a folder (an absolute path) or an https address of a blob container');
  if (!fs.existsSync(path.join(out, 'release.json'))) throw new BadUse(`--out: ${out} is not a release's folder`);
  const r = check({ out, trust });
  const name = `${r.made.replace(/[-:]/g, '')}-${r.commit.slice(0, 12)}`;
  const files = [...SOURCE_FILES, ...(fs.existsSync(path.join(out, 'image')) ? IMAGE_FILES : [])];
  // (the files a release of the other kind has: an image's, when this one carries none. Put again, the name holds the
  // same files, no more and no fewer, or the put is refused: an image left there from another put would be taken with
  // the release; the pre-PR review)
  const absent = IMAGE_FILES.filter((f) => !files.includes(f));
  if (blob) {
    const base = url.href.replace(/\/$/, '');
    const token = await azureToken('https://storage.azure.com/', tokenFile);
    const asked = () => ({ Authorization: `Bearer ${token}`, 'x-ms-version': '2021-08-06', 'x-ms-date': new Date().toUTCString() });
    const why = (e) => (e.cause ? e.cause.code || e.cause.message || e.name : e.name);
    const busy = (status) => status >= 500 || status === 429;
    /** What the storage holds under a name: its bytes, or null; asked again while it is busy or does not answer. */
    const there = async (rel) => {
      let last = '';
      for (let i = 0; i < 4; i++) {
        if (i) await pause(retryMs() * 2 ** (i - 1));
        let res; let body;
        try {
          res = await fetch(`${base}/${rel}`, { headers: asked(), redirect: 'error', signal: AbortSignal.timeout(600000) });
          body = Buffer.from(await res.arrayBuffer());
        } catch (e) { last = why(e); continue; }
        if (res.status === 200) return body;
        if (res.status === 404) return null;
        last = `${res.status} ${body.toString('utf8').replace(/\s+/g, ' ').slice(0, 160)}`;
        if (!busy(res.status)) break;
      }
      return refuse(`the storage did not say what ${rel} holds (${last})`);
    };
    const other = (f) => refuse(`${base}/${name} is there already, with other files (${f})`);
    // (fresh: a release's file is written only where there is none (If-None-Match: *); one there already is read back
    // and must be the same, as in a folder: a put again after one cut short, or after an answer that never came, goes
    // on; a release with other files under the same name is refused, and `latest` stays; the pre-PR review)
    const putBlob = async (rel, bytes, fresh) => {
      let last = '';
      for (let i = 0; i < 4; i++) {
        if (i) await pause(retryMs() * 2 ** (i - 1));
        let res;
        try {
          res = await fetch(`${base}/${rel}`, { method: 'PUT', headers: { ...asked(), 'x-ms-blob-type': 'BlockBlob', 'content-type': 'application/octet-stream', ...(fresh ? { 'If-None-Match': '*' } : {}) }, body: bytes, redirect: 'error', signal: AbortSignal.timeout(600000) });
        } catch (e) { last = why(e); continue; }
        const text = await res.text().catch(() => '');
        if (res.status === 201) return;
        last = `${res.status} ${text.replace(/\s+/g, ' ').slice(0, 160)}`;
        if (fresh && (res.status === 409 || res.status === 412)) {
          const b = await there(rel);
          if (b && b.equals(bytes)) return;
          if (b) other(rel.slice(name.length + 1));
          continue;   // (gone again meanwhile: written again)
        }
        if (!busy(res.status)) break;
      }
      refuse(`the storage did not take ${rel} (${last})`);
    };
    // (release.json is written last, so a name that holds it is whole: put again, its files are read and must be the
    // same, and nothing is written but `latest`. A name without it is a put cut short: the files there already must be
    // the same, the rest are written)
    const whole = await there(`${name}/release.json`);
    for (const f of absent) if (await there(`${name}/${f}`)) other(f);
    for (const f of [...files.filter((x) => x !== 'release.json'), 'release.json']) {
      const bytes = fs.readFileSync(path.join(out, f));
      if (!whole) { await putBlob(`${name}/${f}`, bytes, true); continue; }
      const b = await there(`${name}/${f}`);
      if (!b || !b.equals(bytes)) other(f);
    }
    await putBlob('latest', Buffer.from(`${name}\n`), false);
  } else {
    fs.mkdirSync(to, { recursive: true });
    const dest = path.join(to, name);
    if (fs.existsSync(dest)) {
      // (put again, after a put cut short before `latest`: the same files, or nothing)
      for (const f of files) {
        let there = null; try { there = fs.readFileSync(path.join(dest, f)); } catch { there = null; }
        if (!there || !there.equals(fs.readFileSync(path.join(out, f)))) refuse(`${dest} is there already, with other files`);
      }
      for (const f of absent) if (fs.existsSync(path.join(dest, f))) refuse(`${dest} is there already, with other files`);
    } else {
      const tmp = path.join(to, `.${name}.${process.pid}.new`);
      fs.rmSync(tmp, { recursive: true, force: true });
      for (const f of files) {
        const d = path.dirname(path.join(tmp, f));
        fs.mkdirSync(d, { recursive: true, mode: 0o755 }); fs.chmodSync(d, 0o755);
        put(path.join(tmp, f), fs.readFileSync(path.join(out, f)));
      }
      fs.renameSync(tmp, dest);
    }
    const lt = path.join(to, `.latest.${process.pid}.new`);
    put(lt, `${name}\n`);
    fs.renameSync(lt, path.join(to, 'latest'));
  }
  say(`put release ${r.commit.slice(0, 12)} made ${r.made} into the source as ${name}`);
  return name;
}

// ── trust.json ──────────────────────────────────────────────────────────────────────────────────────────
function trustJson({ repo, releaseKey, logKey, logName }) {
  if (!repo || !releaseKey || !logKey || !logName) throw new BadUse('trust: --repo <owner>/<name> --release-key <pem> --log-key <pem> --log-name <name>');
  const read = (f, what) => { try { return fs.readFileSync(f, 'utf8'); } catch { throw new BadUse(`${what}: ${f} cannot be read`); } };
  const pemKey = (text, what) => { try { return pemOf(crypto.createPublicKey(text)); } catch { throw new BadUse(`${what}: not a public key`); } };
  const t = { repo, release_key: pemKey(read(releaseKey, '--release-key'), '--release-key'), log: { name: logName, key: pemKey(read(logKey, '--log-key'), '--log-key') } };
  let made;
  try { made = R.trustOf(t); } catch (e) { if (e instanceof R.ReleaseError) throw new BadUse(e.message); throw e; }
  process.stdout.write(`${JSON.stringify(t, null, 2)}\n`);
  // (to hold against Sigstore's own trusted root, where the log's id is its key's SHA-256)
  process.stderr.write(`bbroom-release: the log's id ${made.log.id.toString('hex')}; the release key's SHA-256 ${sha256(spki(made.releaseKey)).toString('hex')}\n`);
  return t;
}

// ── the command line ────────────────────────────────────────────────────────────────────────────────────
const FLAGS = { '--image': 'image', '--git': 'git', '--commit': 'commit', '--repo': 'repo', '--out': 'out', '--made': 'made', '--trust': 'trust', '--key': 'key', '--token-file': 'tokenFile', '--rekor': 'rekor', '--last': 'last', '--manifest': 'manifest', '--release-key': 'releaseKey', '--log-key': 'logKey', '--log-name': 'logName', '--to': 'to' };
function parse(argv) {
  const [cmd, ...rest] = argv;
  const o = {};
  for (let i = 0; i < rest.length; i++) {
    if (rest[i] === '--dry-run') { o.dryRun = true; continue; }
    const k = FLAGS[rest[i]];
    if (!k) throw new BadUse(`${String(rest[i]).slice(0, 40)}: not a flag of this`);
    if (k in o) throw new BadUse(`${rest[i]} twice`);
    if (i + 1 >= rest.length || rest[i + 1] === '' || rest[i + 1].startsWith('--')) throw new BadUse(`${rest[i]}: no value`);
    o[k] = rest[++i];
  }
  return { cmd, o };
}

async function main(argv) {
  const { cmd, o } = parse(argv);
  const trust = () => { if (!o.trust) throw new BadUse(`${cmd}: --trust <trust.json>`); return readTrust(o.trust); };
  const need = (...ks) => {
    for (const k of ks) if (!o[k]) throw new BadUse(`${cmd}: --${k.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)} is needed`);
    // (the key and the log read before anything is made, signed or sent)
    if (ks.includes('key')) keyOf(o.key);
    if (o.tokenFile) ownersOnly(o.tokenFile, '--token-file');
    if (ks.includes('rekor')) httpsOrLoopback(o.rekor, '--rekor');
  };
  if (o.image && cmd !== 'release') throw new BadUse(`${cmd}: --image goes with release only`);
  switch (cmd) {
    case 'make': need('git', 'commit', 'repo', 'out'); make(o); return 0;
    case 'sign': need('out', 'key'); await sign({ ...o, trust: trust() }); return 0;
    case 'log': need('out', 'rekor'); await log({ ...o, trust: trust() }); return 0;
    case 'check': need('out'); check({ ...o, trust: trust() }); return 0;
    case 'release': {
      need('git', 'commit', 'out', 'key', 'rekor');
      if (o.repo) throw new BadUse('release: the repository is the one trust.json names; no --repo');
      const t = trust();
      // (the image's folder checked before anything is made: a release carries only one that holds)
      if (o.image) {
        if (!fs.existsSync(path.join(o.image, 'manifest.json'))) throw new BadUse(`--image: ${o.image} is not an image's folder (manifest.json, manifest.sig, entry.json)`);
        check({ out: o.image, trust: t });
      }
      make({ ...o, repo: t.repo });
      if (o.image) {
        const into = path.join(o.out, 'image');
        fs.mkdirSync(into, { mode: 0o755 }); fs.chmodSync(into, 0o755);
        for (const f of ['manifest.json', 'manifest.sig', 'entry.json']) put(path.join(into, f), fs.readFileSync(path.join(o.image, f)));
      }
      await sign({ ...o, trust: t });
      const at = await log({ ...o, trust: t });
      if (at) check({ ...o, trust: t });
      return 0;
    }
    case 'image': need('manifest', 'out', 'key', 'rekor'); await image({ ...o, trust: trust() }); return 0;
    case 'trust': trustJson(o); return 0;
    case 'put': need('out', 'to'); await putRelease({ ...o, trust: trust() }); return 0;
    default: throw new BadUse('a command: make, sign, log, check, release, image, trust or put');
  }
}

module.exports = { make, sign, log, check, image, trustJson, putRelease, derOfRaw, hashedrekord, putInLog, signWith, imageManifest, unlogged, main, Refused, BadUse };

if (require.main === module) {
  main(process.argv.slice(2)).then((code) => { process.exitCode = code; }, (e) => {
    if (e instanceof BadUse) { process.stderr.write(`bbroom-release: ${e.message}\n`); process.exitCode = 3; return; }
    if (e instanceof Refused || e instanceof R.ReleaseError) { say(`REFUSED: ${e.message}`); process.exitCode = 2; return; }
    process.stderr.write(`bbroom-release: ${e && e.stack ? e.stack : e}\n`);
    process.exitCode = 2;
  });
}
