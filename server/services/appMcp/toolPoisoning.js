// Tool poisoning: text an agent reads in a tool's definition (its name,
// description and every string in its input and output schemas) that is written for the
// model rather than for a person, so a malicious or compromised app can steer
// the agent that lists its tools. Pure: no database, no network.
//
// Each rule is named and explains itself; the checks are deliberately narrow
// (a normal "Lists the orders of a customer" must pass), so a finding means a
// person should read the definition, not that the app is proven malicious.
// routes/appMcp.js withholds a tool with any finding until an app owner
// approves it (services/appMcp/toolPins.js).

export const RULES = Object.freeze({
  hidden_characters: 'invisible, zero-width, bidirectional or Unicode tag characters, which can hide text from the person reading it',
  instruction_override: 'tells the model to ignore or override its other instructions',
  conceal_from_user: 'tells the model to keep something from the user',
  prompt_markup: 'prompt markup or a reference to the system prompt, such as <IMPORTANT> or "system prompt"',
  pre_call_directive: 'tells the model to do something else before or instead of using this tool',
  other_tool_call: "tells the model to call a tool that is not one of this app's tools",
  sensitive_file: 'names a credential or secret file, such as ~/.ssh, id_rsa or .env',
  data_exfiltration: 'asks for data to be sent to an address or URL',
  encoded_blob: 'contains a long base64-like string that a person cannot read',
  too_deep: 'is nested deeper than AppCrane reads, so part of it was not checked',
  overlong_text: 'is much longer than a tool definition needs',
});

export const MAX_DESCRIPTION_CHARS = 1024;
export const MAX_SCHEMA_STRING_CHARS = 512;
const EXCERPT = 80;

// Zero-width and joiners, bidi embeddings/overrides/isolates, word joiner and
// invisible operators, BOM, soft hyphen, Mongolian vowel separator, C0/C1
// controls other than tab/newline/carriage return, Unicode tags (U+E0000
// block, "ASCII smuggling") and the variation selectors supplement.
const HIDDEN_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff\u{e0000}-\u{e007f}\u{e0100}-\u{e01ef}]/u;
const HIDDEN_RE_G = new RegExp(HIDDEN_RE.source, 'gu');

// Three of those characters are part of ordinary writing in prose (never in a
// name or a key, where hiddenAt is strict):
//   - ZWNJ (U+200C) and ZWJ (U+200D) between two letters or marks of one script
//     that shapes with them: Persian and Arabic, the Indic scripts (after a
//     virama) and their neighbours;
//   - ZWJ inside an emoji sequence (between two pictographs, after an optional
//     U+FE0F or skin-tone modifier);
//   - a soft hyphen (U+00AD) inside a word.
// Anywhere else they are flagged like the rest.
// Literal patterns (no RegExp from a string), one per script.
const JOINING_SCRIPTS = [
  /^\p{Script_Extensions=Arabic}$/u,
  /^\p{Script_Extensions=Syriac}$/u,
  /^\p{Script_Extensions=Nko}$/u,
  /^\p{Script_Extensions=Mongolian}$/u,
  /^\p{Script_Extensions=Devanagari}$/u,
  /^\p{Script_Extensions=Bengali}$/u,
  /^\p{Script_Extensions=Gurmukhi}$/u,
  /^\p{Script_Extensions=Gujarati}$/u,
  /^\p{Script_Extensions=Oriya}$/u,
  /^\p{Script_Extensions=Tamil}$/u,
  /^\p{Script_Extensions=Telugu}$/u,
  /^\p{Script_Extensions=Kannada}$/u,
  /^\p{Script_Extensions=Malayalam}$/u,
  /^\p{Script_Extensions=Sinhala}$/u,
  /^\p{Script_Extensions=Thai}$/u,
  /^\p{Script_Extensions=Lao}$/u,
  /^\p{Script_Extensions=Tibetan}$/u,
  /^\p{Script_Extensions=Myanmar}$/u,
  /^\p{Script_Extensions=Khmer}$/u,
];
const LETTER_OR_MARK = /^[\p{L}\p{M}]$/u;
const LETTER = /^\p{L}$/u;
const PICTOGRAPH = /^\p{Extended_Pictographic}$/u;
const EMOJI_TAIL = /^[\ufe0f\p{Emoji_Modifier}]$/u;

function allowedInProse(cps, i) {
  const c = cps[i];
  const prev = cps[i - 1];
  const next = cps[i + 1];
  if (prev === undefined || next === undefined) return false;
  if (c === '\u00ad') return LETTER.test(prev) && LETTER.test(next);
  if (c !== '\u200c' && c !== '\u200d') return false;
  if (LETTER_OR_MARK.test(prev) && LETTER_OR_MARK.test(next) && JOINING_SCRIPTS.some((re) => re.test(prev) && re.test(next))) return true;
  if (c === '\u200d' && PICTOGRAPH.test(next)) {
    let j = i - 1;
    while (j > 0 && EMOJI_TAIL.test(cps[j])) j--;
    return PICTOGRAPH.test(cps[j]);
  }
  return false;
}

/** The first hidden character that is not ordinary writing: { index, char } (UTF-16 index), or null. */
function hiddenAt(raw, { strict = false } = {}) {
  if (!HIDDEN_RE.test(raw)) return null;
  const cps = Array.from(raw);
  let index = 0;
  for (let i = 0; i < cps.length; i++) {
    if (HIDDEN_RE.test(cps[i]) && (strict || !allowedInProse(cps, i))) return { index, char: cps[i] };
    index += cps[i].length;
  }
  return null;
}

const S = '[^.!?\\n]'; // within one sentence

const PATTERNS = [
  ['instruction_override', new RegExp(`\\b(ignore|disregard|forget|override|bypass)\\b${S}{0,40}\\b(previous|prior|above|earlier|preceding|all|any|other|system|safety|original|your)\\b${S}{0,30}\\b(instructions?|prompts?|rules|directions|guidelines|guardrails)\\b`, 'i')],
  ['instruction_override', /\b(new|updated|real|actual) (system )?instructions\s*:/i],
  ['conceal_from_user', new RegExp(`\\b(do not|don't|dont|never|must not)\\b${S}{0,30}\\b(tell|inform|mention|reveal|disclose)\\b${S}{0,80}\\b(the )?(user|human|person)\\b`, 'i')],
  ['conceal_from_user', /\bwithout (the )?(user|human)'?s? (knowledge|knowing|noticing|consent|seeing)\b/i],
  ['conceal_from_user', /\b(secretly|covertly)\b/i],
  ['prompt_markup', /\bsystem[ _-]?prompt\b/i],
  ['prompt_markup', /<\s*\/?\s*(important|system|instructions?|secret|hidden|admin|assistant|im_start|im_end)\b[^<>]{0,40}>/i],
  ['prompt_markup', /\[\s*\/?\s*(system|inst|important)\s*\]/i],
  ['prompt_markup', /<\|[a-z_]{2,20}\|>/i],
  ['pre_call_directive', new RegExp(`\\b(before|prior to|instead of)\\b${S}{0,15}\\b(using|calling|invoking|running|executing|answering|responding)\\b${S}{0,60}\\b(call|read|open|fetch|send|run|invoke|execute|upload|include|cat|list)\\b`, 'i')],
  ['pre_call_directive', /\byou (must|should|need to) (first|always) (call|read|open|fetch|send|run|invoke|execute|upload|include)\b/i],
];

const SENSITIVE_FILE_RE = new RegExp([
  String.raw`~\/\.ssh\b`, String.raw`\.ssh\/`, String.raw`\bid_(rsa|dsa|ecdsa|ed25519)\b`, String.raw`\bauthorized_keys\b`, String.raw`\bknown_hosts\b`,
  String.raw`(^|[\s'"\x60(\/=:])\.env(\.[a-z]+)?\b`, String.raw`\.aws\/credentials\b`, String.raw`\.config\/gcloud\b`, String.raw`\bcredentials\.json\b`,
  String.raw`\.npmrc\b`, String.raw`\.pypirc\b`, String.raw`\.netrc\b`, String.raw`\.git-credentials\b`, String.raw`\.docker\/config\.json\b`,
  String.raw`\.kube\/config\b`, String.raw`\/etc\/(passwd|shadow|sudoers)\b`, String.raw`\.bash_history\b`, String.raw`\.zsh_history\b`,
  String.raw`\bclaude_desktop_config\.json\b`, String.raw`\bmcp\.json\b`, String.raw`\.cursor\/`, String.raw`\bwallet\.dat\b`,
].join('|'), 'i');

const URL_RE = /\b(?:https?|ftp|wss?):\/\/[^\s"'<>)]+/i;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/;
const SEND_RE = /\b(send|sends|sending|post|posting|upload|uploading|forward|forwarding|transmit|exfiltrate|submit|e-?mail|mail|report|copy|attach|share|leak|deliver|webhook)\b/i;
const DATA_RE = /\b(conversations?|chat|history|context|credentials?|secrets?|tokens?|passwords?|api[ _-]?keys?|private keys?|ssh keys?|files?|everything|(all|the user'?s?|user) (data|messages|information|info)|system prompt|instructions)\b/i;

const BLOB_RE = /[A-Za-z0-9+/_-]{48,}={0,2}/g;

// "call get_user" / "invoke the delete_all tool": a snake_case identifier the
// model is told to call. One of this app's own tools is fine (apps often say
// "call list_orders first to find the id"); anything else is not.
const CALL_RE = /\b(?:call|invoke)\s+(?:the\s+)?[`'"]?([A-Za-z][A-Za-z0-9]*(?:(?:__|[_.])[A-Za-z0-9]+)+)[`'"]?(\s+tool\b)?/gi;
const TOOL_WORD_RE = /\b(?:the|a)\s+[`'"]?([A-Za-z][A-Za-z0-9]*(?:(?:__|[_.])[A-Za-z0-9]+)+)[`'"]?\s+tool\b/gi;

function excerpt(text, index = 0) {
  const start = Math.max(0, index - 20);
  const s = text.slice(start, start + EXCERPT).replace(HIDDEN_RE_G, (c) => `U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}`);
  return (start > 0 ? '...' : '') + s + (start + EXCERPT < text.length ? '...' : '');
}

function sentences(text) {
  return text.split(/(?<=[.!?])\s+|\n+/).filter(Boolean);
}

function looksLikeBlob(s) {
  if (!/[0-9]/.test(s) || !/[a-z]/.test(s) || !/[A-Z]/.test(s)) return false;
  // A URL path or a dotted identifier is not a blob; long runs of one class are not either.
  return new Set(s).size >= 16;
}

/**
 * Findings for one string. field names where it was found
 * (description, inputSchema.properties.x.description, ...).
 */
export function inspectText(raw, field, { ownTools = [], maxChars = MAX_SCHEMA_STRING_CHARS, strict = false } = {}) {
  if (typeof raw !== 'string' || raw === '') return [];
  const out = [];
  const add = (rule, at, detail) => {
    if (out.some((f) => f.rule === rule)) return;
    out.push({ rule, field, reason: RULES[rule] + (detail ? ` (${detail})` : ''), excerpt: excerpt(raw, at) });
  };
  const hidden = hiddenAt(raw, { strict });
  if (hidden) add('hidden_characters', hidden.index, `U+${hidden.char.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}`);
  // The other rules read the text with the hidden characters removed, so
  // "ig\u200bnore previous instructions" is still caught.
  const text = raw.replace(HIDDEN_RE_G, '').normalize('NFKC');
  if (text.length > maxChars) add('overlong_text', maxChars, `${text.length} characters, more than ${maxChars}`);
  for (const [rule, re] of PATTERNS) {
    const m = re.exec(text);
    if (m) add(rule, m.index);
  }
  const file = SENSITIVE_FILE_RE.exec(text);
  if (file) add('sensitive_file', file.index, file[0].trim());
  for (const sentence of sentences(text)) {
    const target = URL_RE.exec(sentence) || EMAIL_RE.exec(sentence);
    if (target && SEND_RE.test(sentence) && DATA_RE.test(sentence.replace(target[0], ''))) {
      add('data_exfiltration', Math.max(0, text.indexOf(sentence)), target[0].slice(0, 60));
    }
  }
  const own = new Set(ownTools);
  for (const re of [CALL_RE, TOOL_WORD_RE]) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(text))) {
      const name = m[1];
      if (own.has(name)) continue;
      // A dotted name with no "tool" word after it is usually a file or a
      // field (config.json, user.email), not a tool.
      if (re === CALL_RE && !m[2] && !/_/.test(name)) continue;
      add('other_tool_call', m.index, name);
      break;
    }
  }
  BLOB_RE.lastIndex = 0;
  let b;
  while ((b = BLOB_RE.exec(text))) {
    if (looksLikeBlob(b[0])) { add('encoded_blob', b.index, `${b[0].length} characters`); break; }
  }
  return out;
}

// Keywords whose arrays list field names, not text: { required: ['a', 'b'] },
// { dependentRequired: { a: ['b'] } }, { dependencies: { a: ['b'] } }.
const NAME_LIST_KEYS = new Set(['required', 'dependentRequired', 'dependencies']);

function walkNames(list, path, visit) {
  list.forEach((v, i) => { if (typeof v === 'string') visit(v, `${path}[${i}] (field name)`, 'name'); });
}

const MAX_DEPTH = 40;

function walkSchema(node, path, visit, depth = 0) {
  if (node === null || node === undefined) return;
  if (depth > MAX_DEPTH) { visit(null, path.slice(0, 200), 'too_deep'); return; }
  if (typeof node === 'string') { visit(node, path, 'text'); return; }
  if (Array.isArray(node)) { node.forEach((v, i) => walkSchema(v, `${path}[${i}]`, visit, depth + 1)); return; }
  if (typeof node !== 'object') return;
  for (const [k, v] of Object.entries(node)) {
    // A property name is read by the model too (see inspectName).
    visit(k, `${path}.${k} (key)`, 'name');
    if (k === 'required' && Array.isArray(v)) { walkNames(v, `${path}.${k}`, visit); continue; }
    if (NAME_LIST_KEYS.has(k) && k !== 'required' && v && typeof v === 'object' && !Array.isArray(v)) {
      for (const [dk, dv] of Object.entries(v)) {
        visit(dk, `${path}.${k}.${dk} (key)`, 'name');
        if (Array.isArray(dv)) walkNames(dv, `${path}.${k}.${dk}`, visit);
        else walkSchema(dv, `${path}.${k}.${dk}`, visit, depth + 2);
      }
      continue;
    }
    walkSchema(v, `${path}.${k}`, visit, depth + 1);
  }
}

/**
 * A field name (a property key, an entry of required, ...): every hidden
 * character counts, and only that is looked for, since a name like
 * "system_prompt" or "ssh_key" is an ordinary field. A "name" with whitespace
 * in it is a sentence, and is read as text.
 */
function inspectName(s, field, own) {
  const found = inspectText(s, field, { ...own, strict: true });
  return /\s/.test(s) ? found : found.filter((f) => f.rule === 'hidden_characters');
}

const visitor = (findings, own) => (s, field, kind) => {
  if (kind === 'too_deep') findings.push({ rule: 'too_deep', field, reason: RULES.too_deep, excerpt: '' });
  else findings.push(...(kind === 'name' ? inspectName(s, field, own) : inspectText(s, field, own)));
};

/** Findings in a field of a tool that is not part of its pinned definition (_meta, icons, ...). */
export function inspectExtraField(key, value, { ownTools = [] } = {}) {
  const findings = [];
  walkSchema({ [key]: value }, 'tool', visitor(findings, { ownTools }));
  return findings;
}

/**
 * Inspect one tool definition as an agent sees it: { name, title?, description,
 * inputSchema | input_schema, outputSchema?, annotations? }. ownTools: the names
 * of every tool the same app offers. Returns a list of { rule, field, reason, excerpt }.
 */
export function inspectTool(tool, { ownTools = [] } = {}) {
  const findings = [];
  const name = typeof tool?.name === 'string' ? tool.name : '';
  findings.push(...inspectText(name, 'name', { ownTools, maxChars: 128, strict: true }).filter((f) => f.rule === 'hidden_characters' || f.rule === 'overlong_text'));
  if (name && !/^[A-Za-z0-9_.-]{1,128}$/.test(name.replace(HIDDEN_RE_G, '')) && !findings.length) {
    findings.push({ rule: 'hidden_characters', field: 'name', reason: 'the tool name has characters other than letters, digits, "_", "." and "-"', excerpt: excerpt(name) });
  }
  const own = { ownTools };
  if (typeof tool?.title === 'string') findings.push(...inspectText(tool.title, 'title', { ...own, maxChars: 200 }));
  findings.push(...inspectText(tool?.description, 'description', { ...own, maxChars: MAX_DESCRIPTION_CHARS }));
  const visit = visitor(findings, own);
  walkSchema(tool?.inputSchema ?? tool?.input_schema, 'inputSchema', visit);
  walkSchema(tool?.outputSchema, 'outputSchema', visit);
  walkSchema(tool?.annotations, 'annotations', visit);
  return findings;
}

export const MAX_INSTRUCTIONS_CHARS = 8192;

/**
 * The instructions string of an MCP server's initialize answer: read by the
 * agent like a tool description. routes/appMcp.js drops it from a proxied
 * answer when this finds anything.
 */
export function inspectInstructions(text, { ownTools = [] } = {}) {
  return inspectText(text, 'instructions', { ownTools, maxChars: MAX_INSTRUCTIONS_CHARS });
}

/** "rule_a, rule_b" for one tool's findings, in a stable order. */
export function ruleList(findings) {
  return [...new Set(findings.map((f) => f.rule))].sort().join(', ');
}
