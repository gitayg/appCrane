// The printable attestation report: one self-contained HTML page (inline CSS,
// no scripts, no external assets), light theme, laid out for the browser's
// "Save as PDF". Every value is escaped.

import { FRAMEWORKS } from './controlRefs.js';
import { STATUS_LABELS } from './wording.js';

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

// Status by shape as well as colour: circle ok, triangle attention, ring info, dashed square not measured.
const SHAPES = {
  ok: '<circle cx="6" cy="6" r="5" fill="#1a7f37"/>',
  attention: '<path d="M6 1 L11 11 L1 11 Z" fill="#b35900"/>',
  info: '<circle cx="6" cy="6" r="4.2" fill="none" stroke="#4b5563" stroke-width="1.6"/>',
  not_measured: '<rect x="1.5" y="1.5" width="9" height="9" fill="none" stroke="#6b7280" stroke-width="1.4" stroke-dasharray="2 1.5"/>',
};

const marker = (status) => `<span class="st st-${esc(status)}"><svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true">${SHAPES[status] || ''}</svg>${esc(STATUS_LABELS[status] || status)}</span>`;

const refs = (c) => [
  c.soc2.length && `<div><b>SOC 2</b> ${esc(c.soc2.join(', '))}</div>`,
  c.iso27001.length && `<div><b>ISO 27001</b> ${esc(c.iso27001.join(', '))}</div>`,
  c.nist171.length && `<div><b>800-171</b> ${esc(c.nist171.join(', '))}</div>`,
].filter(Boolean).join('');

const row = (i) => `<tr>
  <td>${esc(i.label)}<div class="src">${esc(i.source)}</div></td>
  <td>${i.value == null ? '<span class="dim">none</span>' : esc(i.value)}${i.detail ? `<div class="detail">${esc(i.detail)}</div>` : ''}</td>
  <td class="nowrap">${marker(i.status)}</td>
  <td class="refs">${refs(i.controls)}</td>
</tr>`;

const section = (s, n) => `<section>
<h2>${n}. ${esc(s.title)}</h2>
<table>
<thead><tr><th style="width:24%">Item</th><th>Measured value</th><th style="width:13%">Status</th><th style="width:18%">Control references</th></tr></thead>
<tbody>${s.items.map(row).join('\n')}</tbody>
</table>
</section>`;

const CSS = `
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; background: #fff; color: #111827; font: 13px/1.45 -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
main { max-width: 1040px; margin: 0 auto; padding: 32px 24px 48px; }
h1 { font-size: 22px; margin: 0 0 4px; }
h2 { font-size: 16px; margin: 28px 0 8px; }
.meta { color: #4b5563; margin: 0 0 16px; }
.meta span { margin-right: 16px; white-space: nowrap; }
.statement { font-size: 15px; font-weight: 600; margin: 12px 0 6px; }
.disclaimer { border: 1px solid #d1d5db; background: #f9fafb; padding: 10px 12px; margin: 0 0 16px; }
.summary { display: flex; flex-wrap: wrap; gap: 8px 24px; margin: 0 0 8px; }
table { width: 100%; border-collapse: collapse; table-layout: fixed; }
th, td { text-align: left; vertical-align: top; padding: 6px 8px; border-bottom: 1px solid #e5e7eb; overflow-wrap: anywhere; }
th { font-size: 11px; text-transform: uppercase; letter-spacing: .04em; color: #4b5563; border-bottom: 2px solid #d1d5db; }
.src, .detail { color: #4b5563; font-size: 11px; margin-top: 2px; }
.refs { font-size: 11px; color: #374151; }
.dim { color: #6b7280; }
.nowrap { white-space: nowrap; }
.st { display: inline-flex; align-items: center; gap: 6px; font-weight: 600; }
.st-ok { color: #1a7f37; } .st-attention { color: #b35900; } .st-info { color: #374151; } .st-not_measured { color: #6b7280; }
.sig { font: 11px/1.4 ui-monospace, Menlo, Consolas, monospace; overflow-wrap: anywhere; }
@media print {
  @page { size: A4; margin: 14mm; }
  main { max-width: none; padding: 0; }
  section { break-inside: auto; }
  tr, .disclaimer, .sig-block { break-inside: avoid; }
  thead { display: table-header-group; }
  h2 { break-after: avoid; }
}
@media (max-width: 640px) {
  main { padding: 16px; }
  th:nth-child(4), td:nth-child(4) { display: none; }
}`;

export function renderReportHtml(report) {
  const s = report.summary;
  const sig = report.signature || {};
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Attestation report ${esc(report.generated_at.slice(0, 10))}</title>
<style>${CSS}</style>
</head>
<body>
<main>
<h1>Attestation report</h1>
<p class="meta"><span>AppCrane ${esc(report.appcrane_version)}</span><span>Install ${esc(report.install_id)}</span><span>Generated ${esc(report.generated_at)}</span></p>
<p class="statement">${esc(report.statement)}</p>
<p class="disclaimer">${esc(report.disclaimer)}</p>
<div class="summary">
  <span>${s.total} items</span>
  ${['ok', 'attention', 'info', 'not_measured'].map((k) => `<span>${marker(k)} ${s[k]}</span>`).join('\n  ')}
</div>
<p class="dim">Control references: ${Object.values(FRAMEWORKS).map(esc).join('; ')}. Identifiers only; read each in its framework.</p>
${report.sections.map((sec, n) => section(sec, n + 1)).join('\n')}
<section class="sig-block">
<h2>Signature</h2>
<p>${esc(sig.algorithm)}, key ${esc(sig.key)}.</p>
<p>Canonical form: ${esc(sig.canonicalization)}.</p>
<p class="sig">content_sha256 ${esc(sig.content_sha256)}<br>signature ${esc(sig.value)}</p>
<p>${esc(sig.verify)} The signed JSON is the record; this page is a rendering of it.</p>
</section>
</main>
</body>
</html>
`;
}
