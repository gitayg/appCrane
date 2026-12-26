// What to do with one statement of a foreign Postgres dump. Pure.
//
// Kept: the app's own tables, types, sequences, views, functions, indexes,
// constraints, triggers and rows, plus Supabase's auth.users. Left out: the
// hosting platform's schemas, ownership and permissions (roles that do not
// exist here), and row-level policies, which are collected for the report
// because they said who may see which row.

const ID = '(?:"(?:[^"]|"")+"|[A-Za-z_\\x80-\\xff][A-Za-z0-9_$\\x80-\\xff]*)';
const QN = `(${ID})(?:\\s*\\.\\s*(${ID}))?`;
const re = (s) => new RegExp(`^${s}`, 'i');

const PLATFORM_SCHEMAS = new Set([
  'auth', 'storage', 'realtime', '_realtime', 'supabase_functions', 'supabase_migrations', 'graphql', 'graphql_public',
  'vault', 'pgsodium', 'pgsodium_masks', 'net', 'cron', 'extensions', 'pgbouncer', '_analytics', '_supavisor', 'pgtle',
  'pgmq', 'neon', 'neon_auth', 'neon_control_plane', 'information_schema',
]);
export const isPlatformSchema = (s) => PLATFORM_SCHEMAS.has(s) || /^pg_/.test(s);

// Extensions a database owner may create without being a superuser
// ("trusted" in Postgres 16's contrib).
export const TRUSTED_EXTENSIONS = new Set([
  'btree_gin', 'btree_gist', 'citext', 'cube', 'dict_int', 'fuzzystrmatch', 'hstore', 'intarray', 'isn', 'lo', 'ltree',
  'pg_trgm', 'pgcrypto', 'seg', 'tablefunc', 'tcn', 'tsm_system_rows', 'tsm_system_time', 'unaccent', 'uuid-ossp',
]);
const PLATFORM_EXTENSIONS = new Set(['plpgsql', 'pg_graphql', 'supabase_vault', 'pgsodium', 'pg_stat_statements', 'pgjwt', 'pg_net', 'pg_cron', 'pgmq', 'neon', 'neon_utils', 'pgtle']);

const unq = (id) => (id.startsWith('"') ? id.slice(1, -1).replace(/""/g, '"') : id.toLowerCase());
const q = (id) => `"${id.replace(/"/g, '""')}"`;

/** { schema, name } of a possibly qualified identifier; unqualified means public. */
function obj(a, b) {
  return b === undefined ? { schema: 'public', name: unq(a) } : { schema: unq(a), name: unq(b) };
}
export const quoted = (o) => `${q(o.schema)}.${q(o.name)}`;
export const label = (o) => (o.schema === 'public' ? o.name : `${o.schema}.${o.name}`);
const isAuthUsers = (o) => o.schema === 'auth' && o.name === 'users';
const wanted = (o) => !isPlatformSchema(o.schema) || isAuthUsers(o);

const drop = (why, extra = {}) => ({ action: 'drop', why, ...extra });
const keep = (kind, o, extra = {}) => ({ action: 'keep', kind, object: o, name: o ? label(o) : '', required: false, late: false, ...extra });

/** Splits a COPY column list. */
function columns(list) {
  if (!list) return null;
  return [...list.matchAll(new RegExp(ID, 'g'))].map((m) => unq(m[0]));
}

const COPY = re(`COPY\\s+${QN}\\s*(?:\\(([\\s\\S]*?)\\))?\\s*FROM\\s+STDIN\\s*(\\S[\\s\\S]*)?$`);

/** { object, columns } of a COPY header, or null for a form that is not pg_dump's plain text one. */
export function parseCopy(text) {
  const m = COPY.exec(text);
  if (!m || (m[4] && m[4].trim())) return null;
  return { object: obj(m[1], m[2]), columns: columns(m[3]) };
}
export const copyHeader = (c) => `COPY ${quoted(c.object)}${c.columns ? ` (${c.columns.map(q).join(', ')})` : ''} FROM stdin;`;

const VECTOR = /(?:"?(?:extensions|public)"?\.)?"?\b(?:half|sparse)?vec(?:tor)?"?\s*\(\s*\d+\s*\)|(?:"?(?:extensions|public)"?\.)"?(?:halfvec|sparsevec|vector)\b"?/gi;

export function classify(text) {
  const t = text.trimStart();
  let m;

  if ((m = re(`INSERT\\s+INTO\\s+(?:ONLY\\s+)?${QN}`).exec(t))) {
    const o = obj(m[1], m[2]);
    return wanted(o) ? keep('rows', o, { required: true, insert: true }) : drop('platform');
  }
  if ((m = re(`CREATE\\s+(?:UNLOGGED\\s+)?TABLE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?${QN}`).exec(t))) {
    const o = obj(m[1], m[2]);
    if (!wanted(o)) return drop('platform');
    const plain = t.replace(VECTOR, 'text');
    return keep('table', o, { required: true, ...(plain !== t ? { text: plain, vector: true } : {}) });
  }
  if ((m = re(`ALTER\\s+TABLE\\s+(?:IF\\s+EXISTS\\s+)?(?:ONLY\\s+)?${QN}\\s+([\\s\\S]*)$`).exec(t))) {
    const o = obj(m[1], m[2]);
    const rest = m[3];
    if (!wanted(o)) return drop('platform');
    if (/^OWNER\s+TO\b/i.test(rest)) return drop('permissions');
    if (/^(?:ENABLE|FORCE)\s+ROW\s+LEVEL/i.test(rest)) return drop('row-security', { table: label(o) });
    if (/^(?:ENABLE|DISABLE|NO\s+FORCE|REPLICA|CLUSTER)\b/i.test(rest)) return drop('settings');
    // auth.users is rebuilt with fewer columns after its rows are in.
    if (isAuthUsers(o)) return drop('platform');
    if (/^(?:ALTER|ATTACH|ADD\s+COLUMN)\b/i.test(rest)) return keep('column', o, { required: true });
    return keep('constraint', o, { late: true });
  }
  if ((m = re(`(?:CREATE|ALTER)\\s+SEQUENCE\\s+(?:IF\\s+(?:NOT\\s+)?EXISTS\\s+)?${QN}([\\s\\S]*)$`).exec(t))) {
    const o = obj(m[1], m[2]);
    if (!wanted(o) || isAuthUsers(o)) return drop('platform');
    if (/^\s*OWNER\s+TO\b/i.test(m[3])) return drop('permissions');
    return keep('sequence', o, { required: true });
  }
  if ((m = re(`CREATE\\s+(TYPE|DOMAIN)\\s+${QN}`).exec(t))) {
    const o = obj(m[2], m[3]);
    return wanted(o) ? keep('type', o, { required: true }) : drop('platform');
  }
  if ((m = re(`CREATE\\s+SCHEMA\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?(${ID})`).exec(t))) {
    const s = unq(m[1]);
    if (s === 'public' || isPlatformSchema(s)) return drop('platform');
    return keep('schema', { schema: s, name: '' }, { required: true, name: s, text: `CREATE SCHEMA IF NOT EXISTS ${q(s)}` });
  }
  if ((m = re(`CREATE\\s+EXTENSION\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?(${ID})(?:\\s+(?:WITH\\s+)?(?:SCHEMA\\s+(${ID})))?`).exec(t))) {
    const name = unq(m[1]);
    if (PLATFORM_EXTENSIONS.has(name)) return drop('platform');
    if (!TRUSTED_EXTENSIONS.has(name)) return drop('extension', { extension: name });
    const s = m[2] ? unq(m[2]) : 'public';
    // The installed version is whatever the server here ships.
    return keep('extension', null, { name, text: `CREATE EXTENSION IF NOT EXISTS ${q(name)} WITH SCHEMA ${q(/^pg_/.test(s) ? 'public' : s)}` });
  }
  if ((m = re(`CREATE\\s+(?:OR\\s+REPLACE\\s+)?(?:FUNCTION|PROCEDURE|AGGREGATE)\\s+${QN}`).exec(t))) {
    const o = obj(m[1], m[2]);
    return wanted(o) && o.schema !== 'auth' ? keep('function', o) : drop('platform');
  }
  if ((m = re(`CREATE\\s+(?:OR\\s+REPLACE\\s+)?(?:RECURSIVE\\s+)?(?:MATERIALIZED\\s+)?VIEW\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?${QN}`).exec(t))) {
    const o = obj(m[1], m[2]);
    return wanted(o) ? keep('view', o, { late: true }) : drop('platform');
  }
  if ((m = re(`REFRESH\\s+MATERIALIZED\\s+VIEW\\s+(?:CONCURRENTLY\\s+)?${QN}`).exec(t))) {
    const o = obj(m[1], m[2]);
    return wanted(o) ? keep('view', o, { late: true }) : drop('platform');
  }
  if ((m = re(`CREATE\\s+(?:UNIQUE\\s+)?INDEX\\s+(?:CONCURRENTLY\\s+)?(?:IF\\s+NOT\\s+EXISTS\\s+)?(?:${ID}\\s+)?ON\\s+(?:ONLY\\s+)?${QN}`).exec(t))) {
    const o = obj(m[1], m[2]);
    return wanted(o) && !isAuthUsers(o) ? keep('index', o, { late: true, text: t.replace(/^(CREATE\s+(?:UNIQUE\s+)?INDEX\s+)CONCURRENTLY\s+/i, '$1') }) : drop('platform');
  }
  if ((m = re(`CREATE\\s+(?:OR\\s+REPLACE\\s+)?(?:CONSTRAINT\\s+)?TRIGGER\\s+${ID}\\s[\\s\\S]*?\\sON\\s+${QN}`).exec(t))) {
    const o = obj(m[1], m[2]);
    if (isAuthUsers(o)) return drop('sign-up trigger', { table: label(o) });
    return wanted(o) ? keep('trigger', o, { late: true }) : drop('platform');
  }
  if ((m = re(`CREATE\\s+POLICY\\s+(${ID})\\s+ON\\s+${QN}`).exec(t))) {
    const o = obj(m[2], m[3]);
    return wanted(o) ? drop('policy', { table: label(o), policy: unq(m[1]) }) : drop('platform');
  }
  if ((m = /^SELECT\s+(?:pg_catalog\.)?setval\(\s*'((?:[^']|'')+)'(?:::(?:pg_catalog\.)?regclass)?\s*,\s*-?\d+\s*(?:,\s*(?:true|false)\s*)?\)$/i.exec(t))) {
    const n = re(`${QN}$`).exec(m[1].replace(/''/g, "'"));
    if (!n) return drop('other', { what: 'a sequence position' });
    const o = obj(n[1], n[2]);
    return wanted(o) ? keep('sequence', o, { late: true }) : drop('platform');
  }
  if ((m = re(`COMMENT\\s+ON\\s+(TABLE|COLUMN|FUNCTION|VIEW|TYPE)\\s+(${ID})\\s*\\.`).exec(t))) {
    return isPlatformSchema(unq(m[2])) ? drop('platform') : keep('comment', null, { late: true, name: 'comment' });
  }
  if (/^SET\s+standard_conforming_strings\s*(?:=|TO)\s*'?off/i.test(t)) return { action: 'refuse', message: 'This dump uses an old text format (standard_conforming_strings = off) that cannot be read safely. Export it again with a current pg_dump.' };
  if ((m = /^SET\s+client_encoding\s*(?:=|TO)\s*'?([A-Za-z0-9_-]+)/i.exec(t)) && !/^(?:utf-?8|unicode)$/i.test(m[1])) {
    return { action: 'refuse', message: `This dump is in ${m[1]}, not UTF-8. Export it again with --encoding=UTF8.` };
  }
  if (/^(?:SET|RESET|DROP|BEGIN|START|COMMIT|END|ANALYZE|VACUUM|COMMENT|SELECT\s+pg_catalog\.set_config)\b/i.test(t)) return drop('settings');
  if (/^(?:GRANT|REVOKE|ALTER\s+DEFAULT\s+PRIVILEGES|(?:CREATE|ALTER)\s+(?:ROLE|USER|GROUP)\b|ALTER\s+[\s\S]*\sOWNER\s+TO\s)/i.test(t)) return drop('permissions');
  if (/^(?:CREATE|ALTER)\s+(?:PUBLICATION|EVENT\s+TRIGGER|SUBSCRIPTION|EXTENSION|DATABASE|SCHEMA)\b/i.test(t)) return drop('platform');
  if (/^ALTER\s+(?:POLICY|DATABASE)\b/i.test(t)) return drop('platform');
  // Anything else (DO blocks, rules, casts, foreign servers): named, not run.
  return drop('other', { what: t.slice(0, 80).replace(/\s+/g, ' ') });
}
