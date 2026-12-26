// Reads a plain SQL dump one statement at a time, without running any of it.
//
// The text is handled as latin1, one character per byte: SQL's own syntax is
// ASCII, so quotes and semicolons are found reliably and every other byte
// passes through unchanged. Comments are dropped. psql's own commands (lines
// starting with a backslash) are dropped too: this is a reader for data, and
// \! or \connect in a file somebody uploaded is never wanted.

import { StringDecoder } from 'string_decoder';

export const MAX_STATEMENT = 64 * 1024 * 1024;
const WORD = /[A-Za-z0-9_$\x80-\xff]/;
const COPY_RE = /^\s*COPY\s[\s\S]*\sFROM\s+STDIN\b/i;

export class SqlReadError extends Error {
  constructor(message) { super(message); this.code = 'SQL_UNREADABLE'; this.status = 400; }
}

/**
 * Yields { type: 'statement', text } and, for COPY ... FROM stdin,
 * { type: 'copy', text, rows } where rows is an async iterable of lines that
 * the caller must finish before asking for the next item.
 */
export async function* readSql(stream, { maxStatement = MAX_STATEMENT } = {}) {
  const dec = new StringDecoder('latin1');
  const it = stream[Symbol.asyncIterator]();
  let buf = '';
  let pos = 0;
  let ended = false;

  async function more() {
    if (ended) return false;
    const { value, done } = await it.next();
    if (done) { ended = true; return false; }
    if (pos > 0) { buf = buf.slice(pos); pos = 0; }
    buf += typeof value === 'string' ? value : dec.write(value);
    return true;
  }

  async function* copyRows() {
    // Rest of the COPY line, then one row per line up to "\.".
    for (;;) {
      const nl = buf.indexOf('\n', pos);
      if (nl >= 0) { pos = nl + 1; break; }
      if (!await more()) return;
    }
    for (;;) {
      const nl = buf.indexOf('\n', pos);
      if (nl < 0) {
        if (buf.length - pos > maxStatement) throw new SqlReadError('A row in the dump is too large to read.');
        if (await more()) continue;
        if (buf.slice(pos).replace(/\r$/, '') === '\\.') { pos = buf.length; return; }
        throw new SqlReadError('The dump ends in the middle of a table. Export it again.');
      }
      let line = buf.slice(pos, nl);
      pos = nl + 1;
      if (line.endsWith('\r')) line = line.slice(0, -1);
      if (line === '\\.') return;
      yield line;
    }
  }

  // Skips to the end of the current line.
  async function skipLine() {
    for (;;) {
      const nl = buf.indexOf('\n', pos);
      if (nl >= 0) { pos = nl; return; }
      pos = buf.length;
      if (!await more()) return;
    }
  }

  let out = '';
  let prev = '';
  let atomic = false;
  let caseDepth = 0;
  // White space outside quotes shrinks to one character. classify.js matches
  // with \s+ next to open-ended parts, and a megabyte of spaces would make
  // that quadratic. A newline stays one: 'a'\n'b' is a single string in SQL.
  let gap = '';
  const space = (c) => { if (c === '\n' || !gap) gap = c === '\n' ? c : ' '; prev = ' '; };
  const take = (n) => { const s = buf.slice(pos, pos + n); pos += n; if (gap) { out += gap; gap = ''; } out += s; prev = s[s.length - 1]; };

  for (;;) {
    // Enough lookahead for two-character tokens and a dollar tag.
    if (buf.length - pos < 70 && !ended) { await more(); continue; }
    if (pos >= buf.length) {
      if (ended) break;
      continue;
    }
    if (out.length > maxStatement) throw new SqlReadError('A statement in the dump is too large to read.');
    const c = buf[pos];
    const n = buf[pos + 1];

    if (/\s/.test(c)) { pos++; space(c); continue; }
    if (c === '-' && n === '-') { await skipLine(); space(' '); continue; }
    if (c === '/' && n === '*') {
      let depth = 1;
      pos += 2;
      while (depth) {
        if (buf.length - pos < 2 && !await more() && buf.length - pos < 2) throw new SqlReadError('The dump has a comment that never ends.');
        if (buf[pos] === '/' && buf[pos + 1] === '*') { depth++; pos += 2; } else if (buf[pos] === '*' && buf[pos + 1] === '/') { depth--; pos += 2; } else pos++;
      }
      space(' ');
      continue;
    }
    if (c === "'" || c === '"') {
      const escapes = c === "'" && /[eE]/.test(prev) && !WORD.test(out[out.length - 2] || ' ');
      take(1);
      for (;;) {
        if (pos >= buf.length && !await more()) throw new SqlReadError('The dump has a quoted text that never ends.');
        if (pos >= buf.length) continue;
        if (escapes && buf[pos] === '\\') {
          if (buf.length - pos < 2) { await more(); if (buf.length - pos < 2) throw new SqlReadError('The dump has a quoted text that never ends.'); }
          take(2);
          continue;
        }
        const re = escapes ? /['\\]/g : (c === "'" ? /'/g : /"/g);
        re.lastIndex = pos;
        const m = re.exec(buf);
        if (!m) { take(buf.length - pos); if (out.length > maxStatement) throw new SqlReadError('A statement in the dump is too large to read.'); continue; }
        if (m.index > pos) { take(m.index - pos); continue; }
        // A doubled quote stays inside, so that E'..''..\'..' keeps its escapes.
        if (buf.length - pos < 2) await more();
        if (buf[pos + 1] === c) { take(2); continue; }
        take(1);
        break;
      }
      continue;
    }
    if (c === '$' && !WORD.test(prev || ' ')) {
      const m = /^\$(?:[A-Za-z_\x80-\xff][A-Za-z0-9_\x80-\xff]*)?\$/.exec(buf.slice(pos, pos + 66));
      if (m) {
        const tag = m[0];
        take(tag.length);
        for (;;) {
          const at = buf.indexOf(tag, pos);
          if (at >= 0) { take(at - pos + tag.length); break; }
          const keep = Math.max(pos, buf.length - tag.length);
          if (keep > pos) take(keep - pos);
          if (out.length > maxStatement) throw new SqlReadError('A statement in the dump is too large to read.');
          if (!await more()) throw new SqlReadError('The dump has a function body that never ends.');
        }
        continue;
      }
    }
    if (c === '\\') { await skipLine(); space(' '); continue; }
    if (c === ';') {
      pos++;
      if (atomic) { gap = ''; out += ';'; prev = ';'; continue; }
      const text = out.trim();
      out = ''; prev = ''; gap = '';
      if (!text) continue;
      if (COPY_RE.test(text)) {
        const rows = copyRows();
        yield { type: 'copy', text, rows };
        for await (const _ of rows) { /* whatever the caller left unread */ }
      } else yield { type: 'statement', text };
      continue;
    }
    if (/[A-Za-z]/.test(c) && !WORD.test(prev || ' ')) {
      const word = /^[A-Za-z_]+/.exec(buf.slice(pos, pos + 64))[0];
      take(word.length);
      const w = word.toUpperCase();
      // CREATE FUNCTION ... BEGIN ATOMIC a; b; END
      if (w === 'ATOMIC' && /\bBEGIN\s+ATOMIC$/i.test(out.slice(-40)) && /^\s*CREATE\b/i.test(out)) { atomic = true; caseDepth = 0; } else if (atomic && w === 'CASE') caseDepth++;
      else if (atomic && w === 'END') { if (caseDepth) caseDepth--; else atomic = false; }
      continue;
    }
    take(1);
  }
  if (out.trim()) throw new SqlReadError('The dump ends in the middle of a statement. Export it again.');
}
