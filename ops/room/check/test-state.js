'use strict';
// A made-up state for checking a room (ops/room, step 5): projects with a data key and a sealed file each, the key
// wrapped by a local master of a service key made here and thrown away, then a copy added under the room's key with its
// public half alone (rewrap, as outside the room). Only the room opens these keys. Nothing of a real project.
//   node ops/room/check/test-state.js <dir> skr:<vault>/<key>/<version> <public half: PEM or JWK file> [<projects>]
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { createDataKeys, localMaster, masterFrom } = require('../../../lib/datakeys');

(async () => {
  const [dir, spec, pub, count = '2'] = process.argv.slice(2);
  if (!dir || !/^skr:/.test(spec || '') || !pub) { console.error('usage: test-state.js <dir> skr:<vault>/<key>/<version> <public half file> [<projects>]'); process.exitCode = 2; return; }
  const local = localMaster(crypto.randomBytes(32));
  const room = masterFrom({ spec, roomKeyFd: '', roomPublicFile: pub });
  for (let i = 0; i < Number(count); i++) {
    const wid = `w-${crypto.randomBytes(6).toString('hex')}`;
    fs.mkdirSync(path.join(dir, 'ws', wid, 'notes'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'ws', wid, 'workspace.json'), JSON.stringify({ id: wid, name: `Made-up project ${i + 1}` }));
    const dk = createDataKeys({ home: dir, master: local });
    const k = await dk.ensure(wid);
    fs.writeFileSync(path.join(dir, 'ws', wid, 'notes', 'made-up.txt'), await dk.seal(wid, 'notes/made-up.txt', Buffer.from(`A made-up note of project ${i + 1}.`)), { mode: 0o600 });
    const r = await createDataKeys({ home: dir, master: room, others: [local] }).rewrap(wid);
    if (!r.made) throw new Error(`${wid}: no copy under the room's key`);
    console.log(`${wid}\tcheck ${crypto.createHash('sha256').update(k).digest('hex').slice(0, 8)}\troom half ${room.fp()}`);
  }
})().catch((e) => { console.error(String(e.message || e)); process.exitCode = 2; });
