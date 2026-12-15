'use strict';
// «Яка програма працює з вашими даними» (step 5 «Запечатана кімната», item 5 of its design; 11.12.2026): what the
// product says of the program that works with the data, to anybody. GET /api/room/attestation gives it as JSON (for a
// program that checks it), GET /room (and GET /api/room, its first address) as a page, in Ukrainian or in English.
//
// In the room it gives what the room itself holds, as it holds it, so that anybody can check it elsewhere:
//   · the release the runner checked and runs (ops/room/runner/runner.js): its commit (BBROOM_RELEASE) and, from its
//     folder (BBROOM_RELEASE_DIR), the statement (release.json), the release key's signature of it (release.sig) and the
//     transparency log's entry of it (entry.json);
//   · the manifest of the room's image the release carries (its folder's image/: manifest.json, manifest.sig, entry.json,
//     put there by ops/room/release.js --image; decision 42 of 12.12.2026), shown only as the log's record of it, and
//     whether its PCR 4 is the one the report says;
//   · the attestation report the launcher asked our attestation provider for when the room started
//     (ops/room/rootfs/usr/lib/bbroom/launch, BBROOM_ATTESTATION: a file holding the provider's token, made with a nonce of
//     its own, never the token the vault was asked with).
// Nothing of it is verified here and nothing is said to be: the page says how to check each. What the room does not hold
// is said missing, never filled in. Outside the room it says that the product does not run in a sealed room yet, and
// nothing else of a room: no report, no release.
//
// The page is written here in both languages: anybody reads it, where the interface's dictionary does not run (like
// lib/mailtext.js, tools/i18n.js skips this file).
const fs = require('node:fs');
const crypto = require('node:crypto');
const path = require('node:path');
const { inRoom } = require('./datakeys');

const LIMIT = 64 * 1024;
const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const b64uJson = (s) => JSON.parse(Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
const iso = (sec) => (Number.isSafeInteger(sec) && sec > 0 ? new Date(sec * 1000).toISOString() : null);
const str = (v, n = 200) => (typeof v === 'string' && v ? v.slice(0, n) : null);

/** A small file of the room (a release's, the report): its bytes, or null when it is not there, not a file or too big. */
function smallBytes(file) {
  try {
    const st = fs.statSync(file);
    if (!st.isFile() || st.size > LIMIT) return null;
    return fs.readFileSync(file);
  } catch { return null; }
}
/** The same, as text. */
function small(file) {
  const b = smallBytes(file);
  return b === null ? null : b.toString('utf8');
}

/** A log entry as the room holds it (Rekor's answer {"<uuid>": {…}}, or the entry itself) -> { uuid, e, rec }: rec is
 * the record it holds (a hashedrekord's body), or null. */
function entryIn(file) {
  let e = null;
  try { e = JSON.parse(small(file) || 'null'); } catch { e = null; }
  let uuid = null;
  if (e && typeof e === 'object' && !('body' in e) && Object.keys(e).length === 1) { uuid = Object.keys(e)[0]; e = Object.values(e)[0]; }
  let rec = null;
  try { rec = e && typeof e.body === 'string' ? JSON.parse(Buffer.from(e.body, 'base64').toString('utf8')) : null; } catch { rec = null; }
  return { uuid, e, rec };
}
/** Whether a record is a hashedrekord of this text's (or these bytes') SHA-256. */
function recordOfText(rec, text) {
  const spec = (rec && rec.spec) || {};
  return !!(rec && rec.kind === 'hashedrekord' && spec.data && spec.data.hash && spec.data.hash.algorithm === 'sha256'
    && spec.data.hash.value === crypto.createHash('sha256').update(text).digest('hex'));
}
const logOf = (e, uuid) => ({ index: e.logIndex, time: iso(e.integratedTime), id: /^[0-9a-f]{64}$/.test(e.logID || '') ? e.logID : null, uuid: uuid && /^[0-9a-f]{16,80}$/.test(uuid) ? uuid : null });

/** The release the runner runs: what its folder holds, the commit the runner named checked against the statement. */
function releaseOf(env, missing) {
  const commit = String(env.BBROOM_RELEASE || '').trim();
  // (a commit id as the runner takes it: SHA-1, or SHA-256 of a repository made so)
  if (!/^([0-9a-f]{40}|[0-9a-f]{64})$/.test(commit)) { missing.push('release'); return null; }
  const out = { commit };
  const dir = String(env.BBROOM_RELEASE_DIR || '').trim();
  const statement = dir ? small(path.join(dir, 'release.json')) : null;
  let j = null;
  try { j = statement ? JSON.parse(statement) : null; } catch { j = null; }
  // (a statement of another commit is not this release's: it is not shown as if it were)
  if (!j || typeof j !== 'object' || j.commit !== commit) { missing.push('release statement'); return out; }
  Object.assign(out, { statement: statement.trim(), repo: str(j.repo), made: str(j.made, 40), archive_sha256: /^[0-9a-f]{64}$/.test(j.archive_sha256 || '') ? j.archive_sha256 : null });
  const sig = small(path.join(dir, 'release.sig'));
  if (sig && /^[A-Za-z0-9+/=\s]{16,4000}$/.test(sig)) out.signature = sig.trim(); else missing.push('release signature');
  // (Rekor's answer is {"<uuid>": {…}} or the entry itself)
  const { uuid, e, rec } = entryIn(path.join(dir, 'entry.json'));
  // (the entry and the signature are this statement's only when the entry is a record of this very statement's SHA-256
  // with this very signature, as the runner checked them: a folder written over after the runner's check is not
  // shown as if it were the release that runs)
  const spec = (rec && rec.spec) || {};
  const ofThis = recordOfText(rec, statement);
  if (out.signature && !(ofThis && spec.signature && spec.signature.content === out.signature)) { delete out.signature; missing.push('release signature'); }
  if (e && typeof e === 'object' && ofThis && Number.isSafeInteger(e.logIndex) && e.logIndex >= 0) {
    out.log = logOf(e, uuid);
    out.entry = e;
  } else missing.push('log entry');
  return out;
}

/** The manifest of the room's image the release's folder carries (image/), shown only when it is the one the runner
 * checked (BBROOM_IMAGE, its SHA-256: the runner takes no release whose image/ does not hold) and the log holds it with
 * its signature: another manifest put there after, or one that is not the log's record, is only a claim, and is said
 * missing. Whether its PCR 4 is the report's is said as it is (two values side by side, compared, not verified). */
function imageOf(env, attestation, missing) {
  const dir = String(env.BBROOM_RELEASE_DIR || '').trim();
  const img = dir ? path.join(dir, 'image') : null;
  const bytes = img ? smallBytes(path.join(img, 'manifest.json')) : null;
  const checked = String(env.BBROOM_IMAGE || '').trim();
  const text = bytes && /^[0-9a-f]{64}$/.test(checked) && crypto.createHash('sha256').update(bytes).digest('hex') === checked ? bytes.toString('utf8') : null;
  let m = null;
  try { m = text ? JSON.parse(text) : null; } catch { m = null; }
  const sig = img ? (small(path.join(img, 'manifest.sig')) || '').trim() : '';
  const { uuid, e, rec } = img ? entryIn(path.join(img, 'entry.json')) : {};
  const spec = (rec && rec.spec) || {};
  // (its PCR 4 the same in base64 and in hex, as the runner took it: a manifest that says two is said missing)
  const pcr4 = m && typeof m.pcr4_b64 === 'string' && /^[A-Za-z0-9+/]{43}=$/.test(m.pcr4_b64)
    && String(m.pcr4_hex || '').toLowerCase() === Buffer.from(m.pcr4_b64, 'base64').toString('hex') ? m.pcr4_b64 : null;
  if (!m || typeof m !== 'object' || Array.isArray(m) || !pcr4 || !/^[A-Za-z0-9+/=]{16,4000}$/.test(sig) || !recordOfText(rec, bytes)
    || !spec.signature || spec.signature.content !== sig || !Number.isSafeInteger(e.logIndex) || e.logIndex < 0) { missing.push('image manifest'); return null; }
  const hex = m.pcr4_hex.toLowerCase();
  const reported = attestation && attestation.pcr4;
  return {
    image: str(m.image, 120),
    variant: str(m.variant, 20),
    pcr4,
    // (the report's PCR 4 as Azure gives it, base64; hex too, as either may be read)
    same_pcr4: reported ? reported === pcr4 || reported.toLowerCase() === hex : null,
    manifest: text.trim(),
    signature: sig,
    log: logOf(e, uuid),
    entry: e,
  };
}

/** The attestation report: the provider's token as the launcher wrote it, and what it says (read, never verified here). */
function attestationOf(env, missing) {
  const file = String(env.BBROOM_ATTESTATION || '').trim();
  const token = file ? (small(file) || '').trim() : '';
  const parts = token.split('.');
  let claims = null;
  if (parts.length === 3 && parts.every((p) => /^[A-Za-z0-9_-]+$/.test(p))) { try { claims = b64uJson(parts[1]); } catch { claims = null; } }
  if (!claims || typeof claims !== 'object') { missing.push('attestation report'); return null; }
  const tee = claims['x-ms-isolation-tee'] && typeof claims['x-ms-isolation-tee'] === 'object' ? claims['x-ms-isolation-tee'] : {};
  const pcrs = claims['x-ms-azurevm-attested-pcr-values'] && typeof claims['x-ms-azurevm-attested-pcr-values'] === 'object' ? claims['x-ms-azurevm-attested-pcr-values'] : {};
  return {
    token,
    issuer: str(claims.iss),
    issued: iso(claims.iat),
    expires: iso(claims.exp),
    type: str(tee['x-ms-attestation-type'], 40),
    compliance: str(tee['x-ms-compliance-status'], 60),
    secureboot: typeof claims.secureboot === 'boolean' ? claims.secureboot : null,
    pcr4: str(pcrs.pcr4, 130),
  };
}

/**
 * roomReport({ env, clock }) -> { v: 1, room: false, at } outside the room; in it { v: 1, room: true, at, release,
 * image, attestation, missing: [what the room does not hold] }.
 */
function roomReport({ env = process.env, clock = () => new Date() } = {}) {
  const at = clock().toISOString();
  if (!inRoom(env)) return { v: 1, room: false, at };
  const missing = [];
  const release = releaseOf(env, missing);
  const late = [];
  const attestation = attestationOf(env, late);
  const image = imageOf(env, attestation, missing);
  return { v: 1, room: true, at, release, image, attestation, missing: [...missing, ...late] };
}

/** The page's language: ?lang=uk|en, else the browser's first choice of the two, else English. */
function langOf(query, accept) {
  const q = String(query || '').toLowerCase();
  if (q === 'uk' || q === 'en') return q;
  const a = String(accept || '').toLowerCase();
  const uk = a.search(/\b(uk|ru)\b/); const en = a.search(/\ben\b/);
  return uk >= 0 && (en < 0 || uk < en) ? 'uk' : 'en';
}

const ROOM_CODE = 'https://github.com/brainsbehind/room';

const WORDS = {
  uk: {
    title: 'Яка програма працює з вашими даними',
    sub: 'Що сервер каже про програму, яка працює з даними ваших проєктів, і як це перевірити самому.',
    outLead: 'Зараз Brains Behind працює на звичайному сервері, а не в запечатаній кімнаті. Тому тут немає звіту про атестацію і немає релізу з публічного журналу: показати їх було б неправдою.',
    outToday: 'Сьогодні сервіс читає дані проєктів, поки з ними працює. До root на сервері веде окремий вхід нашого оператора і, через Microsoft Azure, власника нашого акаунта Azure: тож технічно ми можемо дістатися до даних на сервері. Як ми бережемо їх зараз і чого ще не обіцяємо:',
    security: 'Безпека й дані',
    outNext: 'Ми будуємо запечатану кімнату: конфіденційну віртуальну машину, якій ключ до даних видається лише тоді, коли атестація показує наш образ, і де працює лише реліз, підписаний нашим ключем і записаний у публічний журнал. Коли продукт працюватиме там, ця сторінка показуватиме звіт про атестацію і реліз, а кожен зможе перевірити їх сам.',
    machine: 'Те саме для програми:',
    inLead: 'Сервер каже, що працює в запечатаній кімнаті. Не вірте на слово: нижче звіт про атестацію і реліз, які кімната тримає, і як перевірити кожне. Сервер їх не перевіряє за вас.',
    release: 'Реліз, який працює',
    commit: 'Коміт', repo: 'Репозиторій', made: 'Зроблено', archive: 'SHA-256 архіву', log: 'Запис у журналі', logTime: 'Час у журналі', logId: 'ID журналу',
    statement: 'Заява релізу і підпис', entry: 'Запис журналу як він є',
    report: 'Звіт про атестацію',
    issuer: 'Хто видав', issued: 'Видано', expires: 'Діє до', type: 'Тип', compliance: 'Відповідність', secureboot: 'Secure Boot', pcr4: 'PCR 4 (образ)',
    token: 'Токен як він є',
    yes: 'так', no: 'ні', none: 'немає',
    missing: 'Чого кімната не тримає',
    image: 'Образ кімнати', imageName: 'Образ', manifestPcr4: 'PCR 4 з маніфесту', samePcr4: 'Той самий PCR 4, що у звіті', manifest: 'Маніфест образу і підпис',
    miss: { release: 'реліз (коміт)', 'release statement': 'заява релізу', 'release signature': 'підпис релізу', 'log entry': 'запис у журналі', 'image manifest': 'маніфест образу', 'attestation report': 'звіт про атестацію' },
    check: 'Як перевірити',
    check1: 'Підпис токена: ключами того, хто його видав (адреса видавця з /certs). Тип має бути sevsnpvm, відповідність azure-compliant-cvm.',
    check2: 'PCR 4: це вимір образу кімнати, якому видається ключ до даних. Ключ не видається образу з іншим PCR 4.',
    check3: 'Реліз: підпис заяви ключем релізів і запис цієї заяви в журналі за номером вище; SHA-256 архіву названо в заяві.',
    check4: 'Образ: підпис маніфесту ключем релізів і його запис у журналі; PCR 4 маніфесту має бути тим, що у звіті. Зберіть образ самі з github.com/brainsbehind/room, з коміту, чий SOURCE називає source_commit маніфесту (ops/room/build.sh з BBROOM_COMMIT, рівним йому): маніфест вийде той самий, байт у байт.',
    code: 'Код кімнати відкритий, тож і нам не треба вірити на слово: зберіть образ самі й прочитайте, що працює з ключем.',
    asked: 'Відповідь зібрано',
  },
  en: {
    title: 'Which program works with your data',
    sub: 'What the server says about the program that works with your projects\' data, and how to check it yourself.',
    outLead: 'Brains Behind runs on an ordinary server today, not in a sealed room. So there is no attestation report here and no release from a public log: showing one would be untrue.',
    outToday: 'Today the service reads your projects\' data while it works with it. Root on the server is reached only through a separate login our operator uses and, through Microsoft Azure, by the owner of our Azure account: so technically we can reach the data on the server. How we protect it now, and what we do not promise yet:',
    security: 'Security and data',
    outNext: 'We are building a sealed room: a confidential virtual machine that gets the key to the data only when its attestation shows our image, and that runs only a release signed with our key and written into a public log. When the product runs there, this page will show the attestation report and the release, and anybody will be able to check them.',
    machine: 'The same for a program:',
    inLead: 'The server says it runs in a sealed room. Do not take its word for it: below are the attestation report and the release the room holds, and how to check each. The server does not check them for you.',
    release: 'The release that runs',
    commit: 'Commit', repo: 'Repository', made: 'Made', archive: 'Archive SHA-256', log: 'Log entry', logTime: 'Time in the log', logId: 'Log ID',
    statement: 'The release statement and its signature', entry: 'The log entry as it is',
    report: 'The attestation report',
    issuer: 'Issued by', issued: 'Issued', expires: 'Expires', type: 'Type', compliance: 'Compliance', secureboot: 'Secure Boot', pcr4: 'PCR 4 (the image)',
    token: 'The token as it is',
    yes: 'yes', no: 'no', none: 'none',
    missing: 'What the room does not hold',
    image: 'The room\'s image', imageName: 'Image', manifestPcr4: 'PCR 4 in the manifest', samePcr4: 'The same PCR 4 as in the report', manifest: 'The image manifest and its signature',
    miss: { release: 'the release (its commit)', 'release statement': 'the release statement', 'release signature': 'the release signature', 'log entry': 'the log entry', 'image manifest': 'the image manifest', 'attestation report': 'the attestation report' },
    check: 'How to check',
    check1: 'The token\'s signature: with the keys of its issuer (the issuer\'s address with /certs). The type must be sevsnpvm, the compliance azure-compliant-cvm.',
    check2: 'PCR 4: the measurement of the room\'s image that the key to the data is released to. The key is not released to an image with another PCR 4.',
    check3: 'The release: the statement\'s signature by the release key, and the entry of that statement in the log at the index above; the statement names the archive\'s SHA-256.',
    check4: 'The image: the manifest\'s signature by the release key and its entry in the log; the manifest\'s PCR 4 must be the one in the report. Build the image yourself from github.com/brainsbehind/room, at the commit whose SOURCE names the manifest\'s source_commit (ops/room/build.sh with BBROOM_COMMIT set to it): the manifest comes out the same, byte for byte.',
    code: 'The room\'s code is public, so you need not take our word for it either: build the image yourself and read what handles the key.',
    asked: 'Answered at',
  },
};

/** The page of the report, in one language: plain HTML, no script; every value of the room escaped. */
function roomPage(report, lang = 'en') {
  const w = WORDS[lang === 'uk' ? 'uk' : 'en'];
  const row = (k, v) => `<li><b>${esc(k)}.</b> ${v == null || v === '' ? esc(w.none) : `<code>${esc(v)}</code>`}</li>`;
  const pre = (summary, text) => `<details><summary>${esc(summary)}</summary><pre>${esc(text)}</pre></details>`;
  const body = [];
  if (!report.room) {
    body.push(`<p class="lead">${esc(w.outLead)}</p>`);
    body.push(`<p>${esc(w.outToday)} <a href="/${lang === 'uk' ? 'security-uk.html' : 'security.html'}">${esc(w.security)}</a>.</p>`);
    body.push(`<p>${esc(w.outNext)}</p>`);
  } else {
    body.push(`<p class="lead">${esc(w.inLead)}</p>`);
    const r = report.release;
    body.push(`<h2>${esc(w.release)}</h2>`);
    if (r) {
      body.push(`<ul>${[row(w.commit, r.commit), row(w.repo, r.repo), row(w.made, r.made), row(w.archive, r.archive_sha256), row(w.log, r.log ? String(r.log.index) : null), row(w.logTime, r.log && r.log.time), row(w.logId, r.log && r.log.id)].join('')}</ul>`);
      if (r.statement) body.push(pre(w.statement, `${r.statement}\n\n${r.signature || ''}`));
      if (r.entry) body.push(pre(w.entry, JSON.stringify(r.entry, null, 1)));
    } else body.push(`<p>${esc(w.none)}</p>`);
    const im = report.image;
    body.push(`<h2>${esc(w.image)}</h2>`);
    if (im) {
      body.push(`<ul>${[row(w.imageName, im.image), row(w.manifestPcr4, im.pcr4), row(w.samePcr4, im.same_pcr4 == null ? null : im.same_pcr4 ? w.yes : w.no), row(w.log, String(im.log.index)), row(w.logTime, im.log.time), row(w.logId, im.log.id)].join('')}</ul>`);
      body.push(pre(w.manifest, `${im.manifest}\n\n${im.signature}`));
      body.push(pre(w.entry, JSON.stringify(im.entry, null, 1)));
    } else body.push(`<p>${esc(w.none)}</p>`);
    const a = report.attestation;
    body.push(`<h2>${esc(w.report)}</h2>`);
    if (a) {
      body.push(`<ul>${[row(w.issuer, a.issuer), row(w.issued, a.issued), row(w.expires, a.expires), row(w.type, a.type), row(w.compliance, a.compliance), row(w.secureboot, a.secureboot == null ? null : a.secureboot ? w.yes : w.no), row(w.pcr4, a.pcr4)].join('')}</ul>`);
      body.push(pre(w.token, a.token));
    } else body.push(`<p>${esc(w.none)}</p>`);
    if (report.missing && report.missing.length) body.push(`<h2>${esc(w.missing)}</h2><ul>${report.missing.map((m) => `<li>${esc(w.miss[m] || m)}</li>`).join('')}</ul>`);
    body.push(`<h2>${esc(w.check)}</h2><ul><li>${esc(w.check1)}</li><li>${esc(w.check2)}</li><li>${esc(w.check3)}</li><li>${esc(w.check4)}</li></ul>`);
  }
  // (the room's code, public: decision 48, 15.12.2026)
  body.push(`<p>${esc(w.code)} <a href="${ROOM_CODE}">github.com/brainsbehind/room</a>.</p>`);
  body.push(`<p>${esc(w.machine)} <a href="/api/room/attestation"><code>/api/room/attestation</code></a>. ${esc(w.asked)}: <code>${esc(report.at)}</code>.</p>`);
  const other = lang === 'uk' ? 'en' : 'uk';
  return `<!doctype html>
<html lang="${lang === 'uk' ? 'uk' : 'en'}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex">
<title>${esc(w.title)} · Brains Behind</title>
<link rel="icon" href="/mark.svg">
<link rel="stylesheet" href="/legal.css?v=3">
</head>
<body>
<main>
<header class="top">
<a class="brand" href="/"><img src="/logo.svg" alt="Brains Behind" width="177" height="33"></a>
<nav class="lang" aria-label="Language / Мова"><a href="/room?lang=uk" hreflang="uk" lang="uk"${lang === 'uk' ? ' aria-current="page"' : ''}>UA</a><a href="/room?lang=en" hreflang="en" lang="en"${other === 'uk' ? ' aria-current="page"' : ''}>EN</a></nav>
</header>
<h1>${esc(w.title)}</h1>
<p class="sub">${esc(w.sub)}</p>
${body.join('\n')}
</main>
</body>
</html>
`;
}

module.exports = { roomReport, roomPage, langOf, WORDS, ROOM_CODE };
