'use strict';
// Scratch folders for tests. Every folder made here is removed when the test process exits, passed or failed:
// `node --test` runs each file in a process of its own, so a run of the suite leaves nothing behind in the temp dir.
// A folder still in use by a test (a server's home, a git origin) stays until the very end of its file.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const made = new Set();
function removeAll() {
  for (const dir of made) {
    try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3 }); } catch (e) { process.stderr.write(`test/tmp.js: ${dir} not removed: ${e.message}\n`); }
  }
  made.clear();
}
process.on('exit', removeAll);
// A run stopped halfway (Ctrl-C, a timeout, the terminal closed) ends the process by the signal, and 'exit' never comes:
// the folders are removed here, then the signal ends the process as it would have. When the test listens to the signal
// itself (a server's graceful stop), the process is left to that listener. First of all listeners: node:test's own reports
// the stop to a runner that may be gone already, and the failed write ends the process before a later listener is heard.
// SIGKILL can't be caught: those folders stay.
for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
  process.prependOnceListener(sig, () => {
    removeAll();
    if (process.listenerCount(sig) === 0) process.kill(process.pid, sig);
  });
}

// tmpdir('desk-x-') → a new empty folder <os temp>/desk-x-XXXXXX, removed when the process exits.
function tmpdir(prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  made.add(dir);
  return dir;
}

module.exports = { tmpdir };
