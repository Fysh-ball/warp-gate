// Hostile filenames, hostile MIME strings, zero bytes, embedded NULs, and a file that
// changes on disk after it was chosen.
//
// Names and MIME types are injected through the real drag-and-drop path (window 'drop'
// -> sendFiles -> session.sendFile), because a NUL or a newline cannot be put in a name
// on disk. Nothing in public/ is stubbed. Every literal below is a \u escape so the
// bytes in this file cannot be mangled by an editor.

import fs from 'node:fs';
import { fixtureDir } from './lib/fixtures.mjs';
import path from 'node:path';
import crypto from 'node:crypto';
import { check, summary } from '../lib/harness.mjs';
import { openPair, rows, digestReceived, chainHashBuffer, chainHashFile, logText } from './lib/pair.mjs';

const PORT = 3986;
const STUN = 3987;
const CDP = 9786;
const DIR = fixtureDir();

const MIB = 1024 * 1024;
const RTLO = '‮';
const NUL = '\u0000';

const CASES = [
  { key: 'empty', name: 'empty.bin', mime: 'application/octet-stream', bytes: 0 },
  { key: 'longname', name: `${'n'.repeat(320)}.txt`, mime: 'text/plain' },
  { key: 'rtl', name: `invoice${RTLO}gnp.exe`, mime: 'application/octet-stream' },
  { key: 'nul', name: `bad${NUL}name.txt`, mime: 'text/plain' },
  { key: 'newline', name: 'line1\nline2.txt', mime: 'text/plain' },
  { key: 'ctrl', name: 'abc.txt', mime: 'text/plain' },
  { key: 'traversal', name: '../../etc/passwd', mime: 'text/plain' },
  { key: 'backslash', name: '..\\..\\windows\\system32\\cmd.exe', mime: 'text/plain' },
  { key: 'emoji', name: '\u{1F680}\u{1F525}.png', mime: 'image/png' },
  { key: 'cjk', name: '文件测试.txt', mime: 'text/plain' },
  { key: 'leadingdot', name: '.hidden', mime: 'text/plain' },
  { key: 'noext', name: 'noextension', mime: 'text/plain' },
  { key: 'dot', name: '.', mime: 'text/plain' },
  { key: 'dotdot', name: '..', mime: 'text/plain' },
  { key: 'spaces', name: '   ', mime: 'text/plain' },
  { key: 'emptyname', name: '', mime: 'text/plain' },
  { key: 'surrogate', name: 'lone\uD800surrogate.txt', mime: 'text/plain' },
  { key: 'mime-traversal', name: 'mt.dat', mime: '../../x' },
  { key: 'mime-empty', name: 'me.dat', mime: '' },
  { key: 'mime-huge', name: 'mh.dat', mime: `x/${'y'.repeat(5000)}` },
  { key: 'mime-html', name: 'mhtml.dat', mime: 'text/html' },
  { key: 'mime-svg', name: 'msvg.dat', mime: 'image/svg+xml' },
  { key: 'mime-png-lie', name: 'pnglie.dat', mime: 'image/png' },
  { key: 'nul-content', name: 'nulcontent.bin', nulContent: true },
];

// C0/C1 controls, plus the bidi marks and overrides sanitizeFilename claims to remove.
const DANGEROUS = /[\u0000--‎‏‪-‮⁦-⁩]/;

const pair = await openPair({ port: PORT, stunPort: STUN, cdpPort: CDP });
const { a, b } = pair;

try {
  for (const c of CASES) {
    const size = c.bytes === 0 ? 0 : 4096;
    let payload;
    if (c.nulContent) {
      payload = Buffer.concat([
        Buffer.from('before'), Buffer.alloc(1),
        crypto.randomBytes(200), Buffer.alloc(1), Buffer.from('after'),
      ]);
    } else if (size === 0) {
      payload = Buffer.alloc(0);
    } else {
      payload = Buffer.concat([Buffer.from(`${c.key}:`), crypto.randomBytes(size)]);
    }
    const want = chainHashBuffer(payload);
    const before = (await rows(b)).length;

    const sent = await a.eval(`
      const bin = Uint8Array.from(atob(${JSON.stringify(payload.toString('base64'))}), ch => ch.charCodeAt(0));
      const f = new File([bin], ${JSON.stringify(c.name)}, { type: ${JSON.stringify(c.mime ?? '')} });
      const dt = new DataTransfer();
      dt.items.add(f);
      window.dispatchEvent(new DragEvent('dragenter', { dataTransfer: dt, bubbles: true }));
      window.dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
      const got = dt.files[0];
      return JSON.stringify({ name: got.name, type: got.type, size: got.size });
    `);
    const asSent = JSON.parse(sent);

    let settled;
    try {
      settled = await b.waitFor(`(() => {
        const rs = __wgRows();
        if (rs.length <= ${before}) return '';
        const r = rs[rs.length - 1];
        if (r.buttons.includes('Save')) return 'save';
        if (/Written to the location/.test(r.text)) return 'disk';
        if (/failed|refuse|could not/i.test(r.text)) return 'failed:' + r.text.slice(0, 160);
        return '';
      })()`, { timeout: 45000, label: `${c.key} settled` });
    } catch (err) {
      check(`[${c.key}] the transfer settles at all`, false, `${err.message}; sent as ${sent}`);
      continue;
    }

    const rs = await rows(b);
    const row = rs[rs.length - 1];
    if (settled !== 'save') {
      check(`[${c.key}] transfer completed`, false, `${settled} (sent as ${sent})`);
      continue;
    }
    const got = await digestReceived(b, row.id);
    check(`[${c.key}] content is byte-identical`, got === want, `want ${want} got ${got}; sent as ${sent}`);

    const shown = row.title.replace(/ \([^()]*\)$/, '');
    check(`[${c.key}] the displayed name has no control or bidi characters`,
      !DANGEROUS.test(shown),
      `title=${JSON.stringify(row.title)} from file.name ${JSON.stringify(asSent.name)}`);
    check(`[${c.key}] the displayed name is not a path`,
      !shown.includes('/') && !shown.includes('\\'), JSON.stringify(shown));
    check(`[${c.key}] the displayed name is not blank`, /\S/.test(shown), JSON.stringify(row.title));

    const inlined = Boolean(row.img);
    const expectInline = ['image/png', 'image/jpeg', 'image/gif', 'image/webp', 'image/avif']
      .includes(String(asSent.type).trim().toLowerCase());
    const detail = `type=${JSON.stringify(String(asSent.type).slice(0, 60))} inlined=${inlined} `
      + `text=${JSON.stringify(String(row.text ?? '').slice(0, 120))}`;

    if (!expectInline) {
      check(`[${c.key}] a type outside the allowlist is never inlined`, !inlined, detail);
    } else {
      // The allowlist decides whether inlining is ATTEMPTED, not whether it succeeds.
      // A file that merely claims to be a PNG (a ZIP renamed, or text sent as image/png)
      // used to leave a dead 0x0 <img> in the transcript AND consume one of the three
      // preview slots, evicting real images. It now removes the element and offers Save
      // instead, so both outcomes are correct here. What must never happen is a broken
      // image element, which is what `inlined === expectInline` used to demand.
      const fellBack = /did not open as an image/i.test(String(row.text ?? ''));
      check(`[${c.key}] an allowlisted type is inlined, or falls back to Save with a reason`,
        inlined || fellBack, detail);
    }
  }

  // ---------------------------------------------------------------- 320 char name detail
  const longRow = (await rows(b)).find((r) => /^n{50}/.test(r.title));
  const longShown = longRow ? longRow.title.replace(/ \([^()]*\)$/, '') : '';
  check('a 320 character name is truncated for display',
    Boolean(longRow) && longShown.length <= 120, `${longShown.length} chars`);
  check('the truncated name keeps its extension', longShown.endsWith('.txt'), longShown.slice(-20));

  // ---------------------------------------------------------------- file changes on disk
  //
  // Selected at 20 MiB, so the receiver is asked and the sender waits. The file is then
  // truncated on disk before Accept, so every later read is short. transfer.js:301 has to
  // catch that: a short read that both sides agree on is the one failure the byte-count
  // check cannot see.
  const shrink = path.join(DIR, 'shrinks.bin');
  fs.writeFileSync(shrink, crypto.randomBytes(20 * MIB));
  await a.setFileInput('#file-input', [shrink]);
  await b.waitFor("__wgRows().some(r => r.title.includes('shrinks.bin') && r.buttons.includes('Accept'))",
    { timeout: 60000, label: 'the 20 MiB file was offered' });
  fs.truncateSync(shrink, 3 * MIB);
  check('the source file really did shrink under the sender', fs.statSync(shrink).size === 3 * MIB);
  await b.eval(`
    const r = __wgRows().find(x => x.title.includes('shrinks.bin'));
    const el = document.getElementById(r.id);
    [...el.querySelectorAll('button')].find(x => x.textContent === 'Accept').click();
    return true;
  `);
  const shrinkOutcome = await b.waitFor(`(() => {
    const r = __wgRows().find(x => x.title.includes('shrinks.bin'));
    if (!r) return '';
    if (r.buttons.includes('Save')) return 'COMPLETED';
    if (/failed|could not|refuse/i.test(r.text)) return 'FAILED:' + r.text.slice(0, 200);
    return '';
  })()`, { timeout: 180000, label: 'the shrinking file settled' }).catch((e) => `TIMEOUT:${e.message}`);
  check('a file that shrinks after selection is REFUSED, never delivered short and called complete',
    String(shrinkOutcome).startsWith('FAILED'), String(shrinkOutcome).slice(0, 300));
  const senderLog = await logText(a);
  check('the sender says why the shrinking transfer stopped',
    /could not be read|read in full|expected/i.test(senderLog), senderLog.slice(-400));

  check('no page error was thrown during the weird-file run',
    a.pageErrors.length === 0 && b.pageErrors.length === 0,
    [...a.pageErrors, ...b.pageErrors].join(' | '));
} finally {
  await pair.close();
  fs.rmSync(DIR, { recursive: true, force: true });
}

process.exit(summary('stress/weird') ? 0 : 1);
