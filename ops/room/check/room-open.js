'use strict';
// The room's first program in this stage (ops/room, step 5 «Запечатана кімната»): the launcher hands it the room's key
// through descriptor 3 (DESK_ROOM_KEY_FD) and it opens, with lib/datakeys.js as the product does, every project's data
// key in the state (DESK_HOME) and every sealed file of the project. It says on the console what opened: counts and each
// key's check (the first 8 hex of its SHA-256, written in the project's key file anyway), never a key or a file.
// A copy added outside (rewrap, with the public half alone) bears no mark of the room, and the product does not open it
// until the room takes it (lib/datakeys.js, the room's mark): this check opens it all the same, read only (it makes no
// key, seals nothing, writes nothing), and says per project whether the room's mark is on its copy.
// Exit: 0 all opened, 2 something did not, 3 no room key here. In the production room the runner takes its place.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { createDataKeys, masterFrom, isSealedData } = require(process.env.BBROOM_DATAKEYS || '/usr/lib/bbroom/app/lib/datakeys.js');

const say = (s) => process.stdout.write(`bbroom-open: ${s}\n`);
const WID = /^w-[0-9a-f]{6,20}$/;

function files(dir) {
  const out = [];
  const walk = (d, rel) => {
    let names; try { names = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of names.sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) walk(path.join(d, e.name), r);
      else if (e.isFile() && r !== 'datakey.json') out.push(r);
    }
  };
  walk(dir, '');
  return out;
}

(async () => {
  let m;
  try { m = masterFrom(); } catch (e) { say(`no room key: ${e.message}`); process.exitCode = 3; return; }
  if (!m || m.kind !== 'skr' || !m.opens) { say(`no room key here (${m ? `${m.kind}, opens ${m.opens}` : 'no master'})`); process.exitCode = 3; return; }
  say(`master ${m.kid}, public half ${m.fp()}, held in this process only`);
  const home = process.env.DESK_HOME || '';
  let wids = [];
  try { wids = fs.readdirSync(path.join(home, 'ws')).filter((w) => WID.test(w)).sort(); } catch { say(`no state at ${home || '(none)'}`); process.exitCode = 2; return; }
  const dk = createDataKeys({ home, master: m, unmarked: true });
  const sum = { opened: 0, none: 0, bad: 0, files: 0, badFiles: 0, marked: 0 };
  for (const wid of wids) {
    try {
      const k = await dk.key(wid);
      if (!k) { sum.none++; say(`${wid}: no key`); continue; }
      sum.opened++;
      let n = 0; let bad = 0;
      for (const name of files(path.join(home, 'ws', wid))) {
        const buf = fs.readFileSync(path.join(home, 'ws', wid, name));
        if (!isSealedData(buf)) continue;
        try { await dk.open(wid, name, buf); n++; } catch { bad++; }
      }
      sum.files += n; sum.badFiles += bad;
      const mk = dk.marked(wid); if (mk) sum.marked++;
      say(`${wid}: key opened (check ${crypto.createHash('sha256').update(k).digest('hex').slice(0, 8)}), ${mk ? 'the room\'s mark on it' : 'no mark of the room (added outside: taken once confirmed)'}, sealed files ${n} opened${bad ? `, ${bad} DO NOT OPEN` : ''}`);
    } catch (e) { sum.bad++; say(`${wid}: KEY DOES NOT OPEN (${String(e.message || e).slice(0, 160)})`); }
  }
  say(`keys: ${sum.opened} opened (${sum.marked} with the room's mark), ${sum.none} without a key, ${sum.bad} did not open; sealed files: ${sum.files} opened, ${sum.badFiles} did not`);
  process.exitCode = sum.bad || sum.badFiles ? 2 : 0;
})();
