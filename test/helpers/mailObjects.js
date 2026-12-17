// Finds the e-mails written in a source file: every object literal with a
// `subject` key and a `text` or `html` key, its top-level keys, and the source
// of its `html` value. Used by test/email-branded.test.js. No parser is
// installed in this repo, so this masks comments and string contents (template
// `${}` expressions stay code) and matches braces on what is left.

const REGEX_PREV = new Set(['(', ',', '=', ':', '[', '!', '&', '|', '?', '{', '}', ';', '+', '-', '*', '%', '<', '>', '~', '^', '']);

export function mask(src) {
  const out = src.split('');
  const blank = (i) => { if (out[i] !== '\n') out[i] = ' '; };
  const stack = []; // template nesting: brace depth inside each ${ }
  let i = 0;
  let prev = '';
  const n = src.length;
  function skipString(q) {
    i++;
    while (i < n && src[i] !== q) {
      if (src[i] === '\\') { blank(i); i++; }
      blank(i); i++;
    }
    i++;
  }
  function skipTemplate() {
    // at a char inside a template literal; runs until the closing ` or a ${
    while (i < n) {
      if (src[i] === '\\') { blank(i); blank(i + 1); i += 2; continue; }
      if (src[i] === '`') { i++; return 'end'; }
      if (src[i] === '$' && src[i + 1] === '{') { i += 2; return 'expr'; }
      blank(i); i++;
    }
    return 'end';
  }
  while (i < n) {
    const c = src[i];
    if (c === '/' && src[i + 1] === '/') { while (i < n && src[i] !== '\n') { blank(i); i++; } continue; }
    if (c === '/' && src[i + 1] === '*') { while (i < n && !(src[i] === '*' && src[i + 1] === '/')) { blank(i); i++; } blank(i); blank(i + 1); i += 2; continue; }
    if (c === '"' || c === "'") { skipString(c); prev = 's'; continue; }
    if (c === '`') { i++; if (skipTemplate() === 'expr') stack.push(0); prev = 's'; continue; }
    if (c === '/' && (REGEX_PREV.has(prev) || /\b(return|typeof|case)$/.test(src.slice(Math.max(0, i - 8), i).trimEnd()))) {
      i++;
      let inClass = false;
      while (i < n && (src[i] !== '/' || inClass) && src[i] !== '\n') {
        if (src[i] === '\\') { blank(i); i++; } else if (src[i] === '[') inClass = true; else if (src[i] === ']') inClass = false;
        blank(i); i++;
      }
      i++;
      prev = 's';
      continue;
    }
    if (stack.length) {
      if (c === '{') stack[stack.length - 1]++;
      else if (c === '}') {
        if (stack[stack.length - 1] === 0) {
          stack.pop();
          i++;
          if (skipTemplate() === 'expr') stack.push(0);
          prev = 's';
          continue;
        }
        stack[stack.length - 1]--;
      }
    }
    if (!/\s/.test(c)) prev = /[\w$]/.test(c) ? 'w' : c;
    i++;
  }
  return out.join('');
}

const OPEN = { '(': ')', '[': ']', '{': '}' };

function matchClose(m, start) {
  const want = [OPEN[m[start]]];
  for (let i = start + 1; i < m.length; i++) {
    const c = m[i];
    if (OPEN[c]) want.push(OPEN[c]);
    else if (c === ')' || c === ']' || c === '}') {
      want.pop();
      if (!want.length) return i;
    }
  }
  return -1;
}

function splitTop(m, from, to) {
  const parts = [];
  let depth = 0;
  let s = from;
  for (let i = from; i < to; i++) {
    const c = m[i];
    if (OPEN[c]) depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
    else if (c === ',' && depth === 0) { parts.push([s, i]); s = i + 1; }
  }
  parts.push([s, to]);
  return parts;
}

/** Every mail-shaped object literal in `src`: { line, keys, spreads, html } (html: value source or null). */
export function mailObjects(src) {
  const m = mask(src);
  const found = [];
  for (let i = 0; i < m.length; i++) {
    if (m[i] !== '{') continue;
    const end = matchClose(m, i);
    if (end < 0) continue;
    const keys = new Map();
    const spreads = [];
    for (const [a, b] of splitTop(m, i + 1, end)) {
      const t = m.slice(a, b);
      const sp = t.match(/^\s*\.\.\.\s*([\s\S]*?)\s*$/);
      if (sp) { spreads.push(src.slice(a, b).trim().slice(3).trim()); continue; }
      const kv = t.match(/^\s*([A-Za-z_$][\w$]*)\s*(:)?/);
      if (!kv) continue;
      if (kv[2]) {
        const valStart = a + t.indexOf(':') + 1;
        keys.set(kv[1], src.slice(valStart, b).trim());
      } else if (/^\s*[A-Za-z_$][\w$]*\s*$/.test(t)) {
        keys.set(kv[1], kv[1]);
      }
    }
    const after = m.slice(end + 1).match(/^\s*(=[^=>]|\)\s*=>|\)\s*\{)/);
    if (after) continue; // a destructuring pattern or a parameter list, not an object
    if (keys.has('subject') && (keys.has('text') || keys.has('html'))) {
      const before = m.slice(0, i);
      const fns = [...before.matchAll(/\bfunction\s+([A-Za-z_$][\w$]*)\s*\(/g)];
      found.push({
        fn: fns.length ? fns[fns.length - 1][1] : null,
        line: src.slice(0, i).split('\n').length,
        keys: [...keys.keys()],
        spreads,
        html: keys.has('html') ? keys.get('html') : null,
      });
    }
  }
  return found;
}

/**
 * True when an `html` value is built by renderBrandedEmail: the call is in the
 * value, or the value names a variable or function of this file whose
 * definition makes the call.
 */
export function htmlIsBranded(src, value) {
  if (value == null) return false;
  if (/\b(?:renderBrandedEmail|brandedFromText)\s*\(/.test(value)) return true;
  // a mail object passed on (m.html): its own literal is checked where it is built
  if (/^[A-Za-z_$][\w$]*(?:\?\.|\.)html$/.test(value.trim())) return true;
  const name = value.match(/^\(?\s*([A-Za-z_$][\w$]*)/)?.[1];
  if (!name) return false;
  const m = mask(src);
  const defs = [
    new RegExp(`\\b(?:const|let|var)\\s+${name}\\s*=`, 'g'),
    new RegExp(`\\bfunction\\s+${name}\\s*\\(`, 'g'),
    new RegExp(`\\b(?:const|let|var)\\s+${name}\\s*=\\s*(?:async\\s*)?\\(`, 'g'),
  ];
  for (const re of defs) {
    for (const d of m.matchAll(re)) {
      // a function runs to the end of its body, a variable to the end of its statement
      let j;
      if (/function/.test(d[0])) {
        const open = m.indexOf('{', d.index + d[0].length);
        j = open < 0 ? m.length : matchClose(m, open) + 1;
      } else {
        let depth = 0;
        for (j = d.index + d[0].length; j < m.length; j++) {
          const c = m[j];
          if (OPEN[c]) depth++;
          else if (c === ')' || c === ']' || c === '}') { depth--; if (depth < 0) break; }
          else if (c === ';' && depth === 0) break;
        }
      }
      if (/\b(?:renderBrandedEmail|brandedFromText)\s*\(/.test(src.slice(d.index, j))) return true;
    }
  }
  return false;
}
