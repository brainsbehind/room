'use strict';
// A made-up transparency log in the shape of Rekor v1 (rekor.sigstore.dev), written from RFC 6962 (MTH and PATH) and
// Rekor's own answers, for the room's tests (ops/room, step 5 «Запечатана кімната»). Nothing here reaches the public log.
//   fakeLog()        the log itself: add a body, give Rekor's answer for an entry (its promise, an inclusion proof and
//                    a checkpoint signed by the log's made-up key), and the trust that names it
//   fakeRekor(log)   the log behind a server on 127.0.0.1 that answers as Rekor v1 does:
//                      POST /api/v1/log/entries         201 {"<uuid>": entry} for a hashedrekord 0.0.1; 409 and
//                                                       Location for one it holds already; 400 for anything else
//                      GET  /api/v1/log/entries/<uuid>  the entry with the tree as it is now
//                      GET  /api/v1/log/publicKey       the log's key (PEM)
//                    `fail` (a number): the first so many requests get 503, as Rekor v1 now and then does;
//                    `noProof`: a new entry comes back without its inclusion proof (Rekor's v1 answer before the tree
//                    took it); `wrong`: a new entry comes back as another entry of the log; `location`: what a 409 says
//                    is where the entry is (null: nothing, as the API allows). Every request is in `seen`.
const http = require('node:http');
const crypto = require('node:crypto');

const sha = (b) => crypto.createHash('sha256').update(b).digest();
const ec = () => crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const pem = (k) => k.export({ type: 'spki', format: 'pem' });
const der = (k) => k.export({ type: 'spki', format: 'der' });
const H = (...b) => sha(Buffer.concat(b));

/** JSON with its keys sorted and no spaces (as the runner's canonical(): what an entry's promise is made over). */
function canonical(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`;
}

/** The root of a tree of these leaves (RFC 6962 2.1, MTH). */
function mth(leaves) {
  if (leaves.length === 0) return sha(Buffer.alloc(0));
  if (leaves.length === 1) return H(Buffer.from([0]), leaves[0]);
  let k = 1; while (k * 2 < leaves.length) k *= 2;
  return H(Buffer.from([1]), mth(leaves.slice(0, k)), mth(leaves.slice(k)));
}
/** The inclusion proof of leaf m (RFC 6962 2.1.1, PATH). */
function proofPath(m, leaves) {
  if (leaves.length <= 1) return [];
  let k = 1; while (k * 2 < leaves.length) k *= 2;
  return m < k ? [...proofPath(m, leaves.slice(0, k)), mth(leaves.slice(k))] : [...proofPath(m - k, leaves.slice(k)), mth(leaves.slice(0, k))];
}

function fakeLog({ origin = 'rekor.example.test - 4242', key = ec(), noise = 5 } = {}) {
  const logID = sha(der(key.publicKey)).toString('hex');
  const leaves = []; const bodies = [];
  const add = (body) => { bodies.push(body); leaves.push(body); return leaves.length - 1; };
  for (let i = 0; i < noise; i++) add(Buffer.from(JSON.stringify({ apiVersion: '0.0.1', kind: 'hashedrekord', spec: { noise: i } })));
  const checkpoint = (size, root, { signer = key.privateKey, name = origin.split(' ')[0], hint = Buffer.from(logID, 'hex').subarray(0, 4), o = origin } = {}) => {
    const body = `${o}\n${size}\n${root.toString('base64')}\n`;
    const sig = crypto.sign('sha256', Buffer.from(body), { key: signer, dsaEncoding: 'der' });
    return `${body}\n— ${name} ${Buffer.concat([hint, sig]).toString('base64')}\n`;
  };
  const uuid = (index) => H(Buffer.from([0]), bodies[index]).toString('hex');
  /** Rekor's answer for the entry at `index` (as GET /api/v1/log/entries/<uuid> gives it), with the tree as it is now. */
  const entry = (index, time = 1796900000, { proof = true } = {}) => {
    const size = leaves.length;
    const body = bodies[index].toString('base64');
    const e = { body, integratedTime: time, logID, logIndex: 1000000 + index };
    const set = crypto.sign('sha256', Buffer.from(canonical(e)), { key: key.privateKey, dsaEncoding: 'der' });
    const root = mth(leaves);
    const verification = { signedEntryTimestamp: set.toString('base64') };
    if (proof) verification.inclusionProof = { logIndex: index, treeSize: size, rootHash: root.toString('hex'), hashes: proofPath(index, leaves).map((h) => h.toString('hex')), checkpoint: checkpoint(size, root) };
    return { [uuid(index)]: { ...e, verification } };
  };
  const find = (body) => bodies.findIndex((b) => b.equals(body));
  return { origin, key, logID, add, entry, checkpoint, leaves, bodies, uuid, find, trust: { origin, key: pem(key.publicKey) } };
}

/** The log behind a server on 127.0.0.1, answering as Rekor v1 does. -> { url, seen, close() } */
async function fakeRekor(log = fakeLog(), opts = {}) {
  const seen = [];
  let failing = opts.fail || 0;
  const send = (res, code, body, headers = {}) => { res.writeHead(code, { 'content-type': typeof body === 'string' ? 'text/plain' : 'application/json', ...headers }); res.end(typeof body === 'string' ? body : JSON.stringify(body)); };
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks);
      seen.push({ method: req.method, url: req.url, body: raw.toString('utf8'), headers: req.headers });
      if (failing > 0) { failing--; return send(res, 503, { code: 503, message: 'made-up outage' }); }
      if (req.method === 'GET' && req.url === '/api/v1/log/publicKey') return send(res, 200, pem(log.key.publicKey));
      const got = req.url.match(/^\/api\/v1\/log\/entries\/([0-9a-f]{64,80})$/);
      if (req.method === 'GET' && got) {
        const i = log.bodies.findIndex((_, n) => log.uuid(n) === got[1].slice(-64));
        return i < 0 ? send(res, 404, { code: 404, message: 'not found' }) : send(res, 200, log.entry(i));
      }
      if (req.method !== 'POST' || req.url !== '/api/v1/log/entries') return send(res, 404, { code: 404, message: 'no such path' });
      let e;
      try { e = JSON.parse(raw.toString('utf8')); } catch { return send(res, 400, { code: 400, message: 'not JSON' }); }
      const s = (e && e.spec) || {};
      const ok = e && e.kind === 'hashedrekord' && e.apiVersion === '0.0.1' && s.data && s.data.hash && s.data.hash.algorithm === 'sha256' && /^[0-9a-f]{64}$/.test(s.data.hash.value || '')
        && s.signature && typeof s.signature.content === 'string' && s.signature.publicKey && typeof s.signature.publicKey.content === 'string' && Object.keys(e).length === 3;
      if (!ok || opts.reject) return send(res, 400, { code: 400, message: 'unmarshalling entry: not a hashedrekord 0.0.1' });
      // (Rekor keeps the entry in its own canonical form)
      const body = Buffer.from(canonical(e));
      const had = log.find(body);
      if (had >= 0) {
        const where = opts.location === undefined ? { location: `/api/v1/log/entries/${log.uuid(had)}` } : opts.location === null ? {} : { location: opts.location };
        return send(res, 409, { code: 409, message: `an equivalent entry already exists in the transparency log with UUID ${log.uuid(had)}` }, where);
      }
      const index = log.add(body);
      log.add(Buffer.from(`a later entry of somebody else, ${index}`));
      if (opts.wrong) return send(res, 201, log.entry(0));
      return send(res, 201, log.entry(index, 1796900000, { proof: !opts.noProof }), { location: `/api/v1/log/entries/${log.uuid(index)}` });
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { url: `http://127.0.0.1:${server.address().port}`, seen, log, close: () => new Promise((resolve) => server.close(resolve)) };
}

module.exports = { fakeLog, fakeRekor, mth, proofPath, canonical, ec, pem, der, sha };
