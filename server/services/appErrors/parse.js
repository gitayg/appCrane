// Finds errors in the lines an app wrote to stdout and stderr.
//
// The app writes these lines, and through it anyone who can make it log
// something, so every line is cut to LINE_MAX first and no expression here has
// two open-ended parts next to each other. A line counts as an error when it is
//   - an exception with its stack: JavaScript, Java and .NET ("    at ..." below
//     it), a Python traceback, a Go panic, a Ruby or PHP fatal error;
//   - a line that starts with SomethingError: or Exception:;
//   - a JSON log line with level error or above (pino numbers included);
//   - a log line whose level is ERROR, FATAL, CRITICAL or SEVERE in capitals,
//     level=error, or [error] and above in brackets, near its start;
//   - an access-log line whose answer was 5xx, when no exception was logged in
//     the same moment (it would be the same failure twice).

import { createHash } from 'crypto';
import { scrubOutput } from '../outputScrub.js';

export const LINE_MAX = 2000;
export const MESSAGE_MAX = 300;
export const SAMPLE_MAX = 4000;
const STACK_LINES = 40;

// eslint-disable-next-line no-control-regex
const ANSI = /\x1b\[[0-9;]{0,16}[A-Za-z]/g;
const FRAME = /^\s{1,16}at\s\S/;
const PY_FRAME = /^\s{1,8}File "([^"]{1,300})", line \d+, in (\S+)/;
const NAMED = /^(?:Uncaught |Unhandled |Error: )?[A-Za-z][\w.$]{0,120}(?:Error|Exception)(?: \[[\w-]{1,60}\])?: \S/;
const PLAIN = /^(?:Uncaught )?(?:Error|Exception): \S/;
const LEVEL = /(?:^|[\s[|"=(])(?:ERROR|FATAL|CRITICAL|SEVERE)(?:[\]\s:|,)]|$)/;
const LOGFMT = /\b(?:level|severity|lvl)=["']?(?:error|fatal|critical|panic|crit)\b/i;
const BRACKET = /\[(?:[\w-]{1,20}:)?(?:error|crit|critical|alert|emerg|fatal)\]/;
const RUBY = /^\S{1,300}:\d+:in .{1,300} \([A-Z][\w:]{0,80}\)$/;
const PHP = /PHP (?:Fatal|Parse|Recoverable fatal) error: /;
const GO = /^(?:panic|fatal error): \S/;
const HTTP_5XX = /"(GET|POST|PUT|PATCH|DELETE|HEAD) ([^\s"]{1,500}) HTTP\/[\d.]{1,4}" (5\d\d)\b/;
const NOT_ERROR = /^(?:Trace: |\(node:\d+\) )|(?:Deprecation|Experimental|\b)Warning: /;
const BAD_LEVELS = new Set(['error', 'err', 'fatal', 'critical', 'crit', 'alert', 'emerg', 'emergency', 'panic', 'severe']);

const clean = (s) => s.slice(0, LINE_MAX).replace(ANSI, '').replace(/\r$/, '');

function fromJson(raw) {
  if (raw[0] !== '{' || raw.length > 16_384) return undefined;
  let o;
  try { o = JSON.parse(raw); } catch { return undefined; }
  if (!o || typeof o !== 'object') return undefined;
  const level = o.level ?? o.severity ?? o.lvl ?? o['log.level'] ?? o.levelname;
  const bad = typeof level === 'number' ? level >= 50 && level <= 100 : BAD_LEVELS.has(String(level ?? '').toLowerCase());
  if (!bad) return null;
  const err = [o.err, o.error, o.exception, o.exc_info].find((e) => e) ?? null;
  const text = (v) => (typeof v === 'string' ? v : null);
  const stack = text(err?.stack) || text(o.stack) || text(o.stack_trace) || text(o.exc_info) || text(o.traceback) || '';
  const own = text(o.msg) || text(o.message) || text(o.event) || '';
  const inner = text(err?.message) || text(err) || '';
  const message = own && inner && !own.includes(inner) ? `${own}: ${inner}` : own || inner || 'Error without a message';
  return { kind: stack ? 'exception' : 'log', message, detail: stack };
}

/** The head line without the timestamp, level and logger decoration in front of it. */
function headline(line) {
  return line
    .replace(/^\[?\d{4}[-/]\d\d[-/]\d\d[T ]\d\d:\d\d:\d\d[.,\d]{0,12}(?:Z|[+-]\d\d:?\d\d)?\]?/, '')
    .replace(/^[\s:|-]{1,8}/, '')
    .replace(/^\[?(?:ERROR|FATAL|CRITICAL|SEVERE)\]?[\s:|-]{0,8}/, '')
    .trim() || line.trim();
}

/** What makes two occurrences the same error: the message without its numbers and ids, and where it was thrown. */
export function fingerprintOf(kind, message, frame = '') {
  const flat = (s) => String(s)
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, '#')
    .replace(/\b(?=[a-f]{0,40}\d)[0-9a-f]{8,64}\b/gi, '#')
    .replace(/\d+/g, '#');
  return createHash('sha256').update(`${kind}\n${flat(message)}\n${flat(frame)}`).digest('hex').slice(0, 32);
}

function entry(at, kind, message, lines, frame) {
  const msg = scrubOutput(message).replace(/\s+/g, ' ').trim().slice(0, MESSAGE_MAX) || 'Error without a message';
  return { at, kind, message: msg, sample: scrubOutput(lines.join('\n')).slice(0, SAMPLE_MAX), fingerprint: fingerprintOf(kind, msg, scrubOutput(frame || '')) };
}

const ownFrame = (frames) => (frames.find((f) => !/node_modules|node:internal|site-packages|\/usr\/(?:local\/)?lib\//.test(f)) || frames[0] || '').trim();

/** @param {{ts:number,text:string}[]} input one stream's lines, oldest first */
export function parseErrors(input) {
  const out = [];
  const L = input.map((l) => ({ ts: l.ts, raw: l.text, text: clean(l.text) }));
  for (let i = 0; i < L.length; i++) {
    const { ts, raw, text } = L[i];
    if (!text) continue;
    const json = fromJson(raw);
    if (json === null) continue;
    if (json) {
      const lines = json.detail ? json.detail.split('\n').slice(0, STACK_LINES).map((s) => s.slice(0, LINE_MAX)) : [];
      const frames = lines.filter((s) => FRAME.test(s) || PY_FRAME.test(s));
      out.push(entry(ts, json.kind, json.message, [json.message.slice(0, LINE_MAX), ...lines], ownFrame(frames)));
      continue;
    }
    if (text.startsWith('Traceback (most recent call last):')) {
      const lines = [text]; const frames = [];
      let j = i + 1; let last = '';
      for (; j < L.length; j++) {
        const t = L[j].text;
        if (/^\s/.test(t) || t === '') { if (PY_FRAME.test(t)) frames.push(t); lines.push(t); continue; }
        if (/^(?:During handling of|The above exception was|Traceback )/.test(t)) { lines.push(t); continue; }
        // The exception line; more follows only when another traceback is chained to it.
        last = t; lines.push(t);
        const next = L.slice(j + 1, j + 4).find((x) => x.text !== '');
        if (!next || !/^(?:During handling of|The above exception was)/.test(next.text)) { j++; break; }
      }
      const kept = lines.length > STACK_LINES ? [lines[0], '...', ...lines.slice(-(STACK_LINES - 2))] : lines;
      if (last) out.push(entry(ts, 'exception', last, kept, frames[frames.length - 1]));
      i = j - 1;
      continue;
    }
    if (!/^\s/.test(text) && L[i + 1] && FRAME.test(L[i + 1].text)) {
      const lines = [text]; const frames = [];
      let j = i + 1;
      for (; j < L.length; j++) {
        const t = L[j].text;
        if (FRAME.test(t)) frames.push(t);
        else if (!/^(?:\s|Caused by: |\}|$)/.test(t)) break;
        lines.push(t);
      }
      if (!NOT_ERROR.test(text)) out.push(entry(ts, 'exception', headline(text), lines.slice(0, STACK_LINES), ownFrame(frames)));
      i = j - 1;
      continue;
    }
    if (GO.test(text)) {
      const lines = [text];
      let j = i + 1;
      for (; j < L.length && j < i + 60; j++) {
        if (!/^(?:$|\s|goroutine |\[signal |created by |main\.|exit status |[\w./*()-]{1,200}\()/.test(L[j].text)) break;
        lines.push(L[j].text);
      }
      out.push(entry(ts, 'exception', text, lines.slice(0, STACK_LINES), lines.find((s) => /^\s.*\.go:\d+/.test(s) && !/\/usr\/local\/go\//.test(s))));
      i = j - 1;
      continue;
    }
    if (NOT_ERROR.test(text)) continue;
    const http = HTTP_5XX.exec(text);
    if (http) { out.push({ ...entry(ts, 'http', `${http[1]} ${http[2].split('?')[0]} answered ${http[3]}`, [text]), http: true }); continue; }
    const early = text.slice(0, 120);
    if (NAMED.test(text) || PLAIN.test(text) || RUBY.test(text) || PHP.test(text)) { out.push(entry(ts, 'exception', headline(text), [text])); continue; }
    if (LEVEL.test(early) || LOGFMT.test(text.slice(0, 300)) || BRACKET.test(early)) {
      // The logger's line right above the traceback it announces is the same error.
      if (L[i + 1]?.text.startsWith('Traceback (most recent call last):')) continue;
      out.push(entry(ts, 'log', headline(text), [text]));
    }
  }
  return out;
}

/** Drop the 5xx access lines that an exception in the same two seconds already explains. */
export function mergeStreams(lists) {
  const all = lists.flat().sort((a, b) => a.at - b.at);
  const thrown = all.filter((e) => !e.http).map((e) => e.at);
  return all.filter((e) => !e.http || !thrown.some((t) => Math.abs(t - e.at) <= 2000));
}
