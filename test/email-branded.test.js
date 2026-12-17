import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { mailObjects, htmlIsBranded } from './helpers/mailObjects.js';
import { renderBrandedEmail, textBlocks, brandedFromText } from '../server/services/mail/brandedLayout.js';

// Every e-mail AppCrane writes uses the shared layout (server/services/mail/
// brandedLayout.js). A mail is any object literal in server/ or cli/ with a
// `subject` key and a `text` or `html` key; it must carry an `html` key built
// by renderBrandedEmail or brandedFromText (in the value, or in the definition
// of the variable or function of this file the value names), or pass on
// another mail's html (`m.html`), whose own literal is checked where it is
// built. A text-only mail, or one with hand-written HTML, fails here until it
// is converted or listed below with a reason.

const ROOT = fileURLToPath(new URL('..', import.meta.url));

const EXEMPT = [
  ['server/routes/serviceApi.js', null, 'POST /api/service/email: the app writes this mail, AppCrane only relays it and appends its attribution footer; framing it as AppCrane mail would pass app content off as the platform\'s'],
  ['server/services/emailService.js', 'sendEmail', 'the transport: passes on the html it was given to Graph or SMTP'],
  ['server/services/emailQueue.js', 'processRow', 'the queue worker sends a stored row as it was enqueued (checked at its own call site, or app mail above)'],
  ['server/services/emailService.js', 'diskLimitText', 'the subject and text half of diskLimitMail, which adds the branded html'],
  ['server/services/mailServerName.js', 'withServerName', 'stamps the server name into a mail on its way to the transport'],
];

function jsFiles(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules') continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...jsFiles(p));
    else if (/\.(c|m)?js$/.test(name)) out.push(p);
  }
  return out;
}

function scan() {
  const all = [];
  for (const f of [...jsFiles(join(ROOT, 'server')), ...jsFiles(join(ROOT, 'cli'))]) {
    const src = readFileSync(f, 'utf8');
    const file = relative(ROOT, f);
    for (const o of mailObjects(src)) all.push({ ...o, file, branded: htmlIsBranded(src, o.html) });
  }
  return all;
}

const exemptFor = (o) => EXEMPT.find(([file, fn]) => file === o.file && (fn == null || fn === o.fn));

test('every mail written in server/ and cli/ is rendered with the branded layout', () => {
  const mails = scan();
  assert.ok(mails.length > 40, `the scanner found only ${mails.length} mails: it no longer reads the sources`);
  const bad = mails.filter((o) => !o.branded && !exemptFor(o))
    .map((o) => `${o.file}:${o.line} (${o.fn || 'top level'}): ${o.html == null ? 'no html (text-only)' : `html not from renderBrandedEmail: ${o.html.slice(0, 60)}`}`);
  assert.deepEqual(bad, [], `unbranded mail:\n${bad.join('\n')}`);
});

test('every exemption still matches a mail', () => {
  const mails = scan();
  const stale = EXEMPT.filter(([file, fn]) => !mails.some((o) => o.file === file && (fn == null || fn === o.fn)));
  assert.deepEqual(stale, []);
});

test('the scanner catches a text-only mail and hand-written HTML', () => {
  const textOnly = "enqueueEmail({ to, subject: 'x', text: 'y', source: 's' });";
  const [a] = mailObjects(textOnly);
  assert.equal(a.html, null);
  const handHtml = "const html = `<div>${x}</div>`; enqueueEmail({ to, subject, text, html });";
  const [b] = mailObjects(handHtml);
  assert.equal(htmlIsBranded(handHtml, b.html), false);
  const branded = "const html = brandedFromText({ text, footer: 'f' }); enqueueEmail({ to, subject, text, html });";
  const [c] = mailObjects(branded);
  assert.equal(htmlIsBranded(branded, c.html), true);
  const viaFn = "function h(t) { return renderBrandedEmail({ bodyHtml: t, footer: 'f' }); }\nsend({ subject, text, html: h(text) });";
  const [d] = mailObjects(viaFn);
  assert.equal(htmlIsBranded(viaFn, d.html), true);
});

const plain = (html) => html.replace(/<br>|<\/(?:p|li|ul)>/g, ' ').replace(/<[^>]+>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"')
  .replace(/&#39;/g, "'").replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim();

test('textBlocks keeps a plain-text body word for word', () => {
  const text = 'Hi Ann,\n\nApp: Demo <x> (demo)\nEnvironment: production\nKeys revealed (2):\n  - A_KEY\n  - B & "C"\n\n'
    + 'A long line that is hard wrapped by the author at about seventy-five characters\nand continues here.\n\nSee https://example.test/app?slug=demo.\n';
  const html = textBlocks(text);
  assert.equal(plain(html), text.replace(/^\s*- /gm, '').replace(/\s+/g, ' ').trim());
  assert.match(html, /<ul /);
  assert.match(html, /<strong>App:<\/strong>/);
  assert.match(html, /<a href="https:\/\/example\.test\/app\?slug=demo"/);
  assert.doesNotMatch(html, /<x>/);
});

test('brandedFromText is the shared frame', () => {
  const html = brandedFromText({ text: 'Body.', preheader: 'Pre', cta: { label: 'Go', url: 'https://example.test' }, footer: 'Why.' });
  const frame = renderBrandedEmail({ preheader: 'Pre', bodyHtml: textBlocks('Body.'), cta: { label: 'Go', url: 'https://example.test' }, footer: 'Why.' });
  assert.equal(html, frame);
  assert.match(html, />App<\/span><span[^>]*>Crane</);
});
