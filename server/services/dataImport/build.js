// Turns a foreign dump into the SQL AppCrane loads, and says what is in it.
//
// Every foreign statement goes to the server inside a dollar quote with a
// random tag (DO ... EXECUTE), so psql never parses it, and every COPY line is
// rebuilt from its parsed names. The load runs as the app's own login, which
// can reach only its own database (managedDb.js).

import { randomBytes } from 'crypto';
import { createReadStream, createWriteStream } from 'fs';
import { join } from 'path';
import { readSql, SqlReadError } from './sqlReader.js';
import { classify, parseCopy, copyHeader, quoted, label, isPlatformSchema } from './classify.js';

const LIST = 200;
const POLICY_TEXT = 200 * 1024;
export const MAX_PEOPLE = 5000;

// What stays of auth.users. The rest is one-time tokens and platform state.
const USER_COLUMNS = ['id', 'aud', 'role', 'email', 'phone', 'email_confirmed_at', 'phone_confirmed_at', 'last_sign_in_at', 'raw_app_meta_data', 'raw_user_meta_data', 'created_at', 'updated_at', 'banned_until', 'deleted_at', 'is_anonymous'];

// For a data-only dump with auth.users rows and no table for them.
const AUTH_USERS_DDL = `CREATE TABLE auth.users (${[
  'instance_id uuid', 'id uuid NOT NULL', 'aud text', 'role text', 'email text', 'encrypted_password text', 'email_confirmed_at timestamptz', 'invited_at timestamptz',
  'confirmation_token text', 'confirmation_sent_at timestamptz', 'recovery_token text', 'recovery_sent_at timestamptz', 'email_change_token_new text', 'email_change text',
  'email_change_sent_at timestamptz', 'last_sign_in_at timestamptz', 'raw_app_meta_data jsonb', 'raw_user_meta_data jsonb', 'is_super_admin boolean', 'created_at timestamptz',
  'updated_at timestamptz', 'phone text', 'phone_confirmed_at timestamptz', 'phone_change text', 'phone_change_token text', 'phone_change_sent_at timestamptz', 'confirmed_at timestamptz',
  'email_change_token_current text', 'email_change_confirm_status smallint', 'banned_until timestamptz', 'reauthentication_token text', 'reauthentication_sent_at timestamptz',
  'is_sso_user boolean', 'deleted_at timestamptz', 'is_anonymous boolean',
].join(', ')})`;

const OLD_LINK = /https?:\/\/((?:[a-z0-9-]+\.)*(?:supabase\.co|supabase\.in|created\.app|createanything\.com|anything\.com|ucarecdn\.com|lovable\.app|lovable\.dev))\b/gi;

function quoter() {
  const outer = `$c${randomBytes(12).toString('hex')}$`;
  const inner = `$c${randomBytes(12).toString('hex')}$`;
  return {
    body: (sql) => `DO ${outer} ${sql} ${outer};\n`,
    text: (t) => {
      if (t.includes(inner) || t.includes(outer)) throw new SqlReadError('The dump could not be quoted safely. Try again.');
      return `${inner}${t}${inner}`;
    },
  };
}

/** A write stream that waits when the disk is behind, and stops at a size. */
function sink(path, limit) {
  const out = createWriteStream(path, { flags: 'wx', mode: 0o600, encoding: 'latin1' });
  let failed = null;
  out.on('error', (e) => { failed = e; });
  let pending = [];
  let size = 0;
  let wake = null;
  const settle = () => { wake?.(); wake = null; };
  out.on('drain', settle).on('error', settle).on('close', settle);
  const flush = async () => {
    if (!pending.length) return;
    const text = pending.join('');
    pending = []; size = 0;
    if (failed) throw failed;
    limit(text.length);
    if (!out.write(text, 'latin1')) await new Promise((ok) => { wake = ok; });
    if (failed) throw failed;
  };
  return {
    put: (s) => { pending.push(s); size += s.length; return size > 256 * 1024 ? flush() : null; },
    end: async () => { await flush(); await new Promise((ok, ko) => { out.end((e) => (e || failed ? ko(e || failed) : ok())); }); },
    destroy: () => out.destroy(),
  };
}

const utf8 = (s) => Buffer.from(s, 'latin1').toString('utf8');

/**
 * Read `stream` (a plain SQL dump) and write dir/early.sql and dir/late.sql.
 * Returns the report. Nothing is executed.
 */
export async function buildLoad(stream, dir, { maxBytes, onProgress = null } = {}) {
  let written = 0;
  const limit = (n) => {
    written += n;
    if (written > maxBytes) throw Object.assign(new SqlReadError(`The database is over the ${Math.round(maxBytes / 1024 ** 2)} MB this server imports.`), { status: 413 });
    onProgress?.(written);
  };
  const early = sink(join(dir, 'early.sql'), limit);
  const late = sink(join(dir, 'late.sql'), limit);
  const qt = quoter();
  const tables = new Map();
  const optional = [];
  const policies = [];
  let policyText = '';
  const rowSecurity = new Set();
  const noExtension = new Set();
  const other = [];
  let otherCount = 0;
  const vectors = [];
  const links = new Map();
  const buckets = new Map();
  let usesAuth = false;
  let usesExtensions = false;
  let signUpTrigger = false;
  let sawPlatform = false;
  const table = (o) => {
    const k = quoted(o);
    if (!tables.has(k)) tables.set(k, { object: o, name: utf8(label(o)), defined: false, rows: 0, inserts: 0 });
    return tables.get(k);
  };
  const countLinks = (s) => { for (const m of s.matchAll(OLD_LINK)) { const h = m[1].toLowerCase(); if (links.has(h) || links.size < 50) links.set(h, (links.get(h) || 0) + 1); } };

  // auth.users may arrive as rows only; its table is then ours.
  const ensureTarget = async (o) => {
    const t = table(o);
    if (!t.defined && o.schema === 'auth') {
      t.defined = true; usesAuth = true;
      await early.put(qt.body(`BEGIN EXECUTE ${qt.text(AUTH_USERS_DDL)}; END`));
    }
    return t;
  };

  try {
    for await (const item of readSql(stream)) {
      if (item.type === 'copy') {
        const c = parseCopy(item.text);
        if (!c) throw new SqlReadError('The dump holds rows in a form AppCrane does not read. Export it with pg_dump in its default format, or with --inserts.');
        const o = c.object;
        if (isPlatformSchema(o.schema) && !(o.schema === 'auth' && o.name === 'users')) {
          sawPlatform = true;
          const at = o.schema === 'storage' && o.name === 'objects' ? (c.columns || []).indexOf('bucket_id') : -1;
          for await (const line of item.rows) if (at >= 0) { const b = utf8(line.split('\t')[at] || ''); if (buckets.has(b) || buckets.size < 50) buckets.set(b, (buckets.get(b) || 0) + 1); }
          continue;
        }
        const t = await ensureTarget(o);
        await early.put(`${copyHeader(c)}\n`);
        for await (const line of item.rows) {
          t.rows++;
          if (line.includes('://')) countLinks(line);
          const w = early.put(`${line}\n`);
          if (w) await w;
        }
        await early.put('\\.\n');
        continue;
      }
      const c = classify(item.text);
      if (c.action === 'refuse') throw new SqlReadError(c.message);
      if (c.action === 'drop') {
        if (c.why === 'policy') {
          policies.push({ table: utf8(c.table), name: utf8(c.policy) });
          if (policyText.length < POLICY_TEXT) policyText += `${utf8(item.text)};\n\n`;
        } else if (c.why === 'row-security') rowSecurity.add(utf8(c.table));
        else if (c.why === 'extension') noExtension.add(utf8(c.extension));
        else if (c.why === 'sign-up trigger') signUpTrigger = true;
        else if (c.why === 'platform') sawPlatform = true;
        else if (c.why === 'other') { otherCount++; if (other.length < LIST) other.push(utf8(c.what)); }
        continue;
      }
      const text = c.text || item.text;
      if (c.kind === 'rows') {
        const t = await ensureTarget(c.object);
        t.inserts++;
        if (text.includes('://')) countLinks(text);
        await early.put(qt.body(`BEGIN EXECUTE ${qt.text(text)}; END`));
        continue;
      }
      if (/\bauth"?\s*\./i.test(text)) usesAuth = true;
      if (/\bextensions"?\s*\.|SCHEMA "extensions"/i.test(text)) usesExtensions = true;
      if (c.kind === 'table') { table(c.object).defined = true; if (c.vector) vectors.push(utf8(c.name)); }
      if (c.required) {
        await (c.late ? late : early).put(qt.body(`BEGIN EXECUTE ${qt.text(text)}; END`));
        continue;
      }
      const n = optional.length;
      optional.push({ kind: c.kind, name: utf8(c.name) });
      const attempt = `EXECUTE ${qt.text(text)}; EXCEPTION WHEN OTHERS THEN INSERT INTO pg_temp.appcrane_skipped VALUES (${n}, SQLERRM);`;
      await (c.late ? late : early).put(qt.body(`BEGIN ${attempt} END`));
      // A function may name a view that comes later: one more try at the end.
      if (c.kind === 'function') {
        await late.put(qt.body(`BEGIN IF EXISTS (SELECT 1 FROM pg_temp.appcrane_skipped s WHERE s.n = ${n}) THEN EXECUTE ${qt.text(text)}; DELETE FROM pg_temp.appcrane_skipped s WHERE s.n = ${n}; END IF; EXCEPTION WHEN OTHERS THEN NULL; END`));
      }
    }
    await early.end();
    await late.end();
  } catch (e) {
    early.destroy(); late.destroy();
    throw e;
  }

  const orphan = [...tables.values()].find((t) => !t.defined);
  if (orphan) throw new SqlReadError(`The file has rows for "${orphan.name}" but not the table itself. Export the structure together with the data.`);
  if (!tables.size) throw new SqlReadError('No tables were found in this file.');

  const users = [...tables.values()].find((t) => t.object.schema === 'auth' && t.object.name === 'users')
    || [...tables.values()].find((t) => t.object.schema === 'public' && t.object.name === 'auth_users') || null;
  const anything = tables.has('"public"."auth_users"') && tables.has('"public"."auth_accounts"');
  const supabase = sawPlatform && (usesAuth || buckets.size > 0 || policies.length > 0) || Boolean(users && users.object.schema === 'auth');
  return {
    source: anything ? 'anything' : supabase ? 'supabase' : 'postgres',
    tables: [...tables.values()].filter((t) => t.object.schema !== 'auth').map((t) => ({ name: t.name, rows: t.inserts ? null : t.rows, inserts: t.inserts || undefined })),
    users: users ? { table: users.name, count: users.inserts ? null : users.rows } : null,
    policies: { count: policies.length, tables: [...new Set([...policies.map((p) => p.table), ...rowSecurity])].slice(0, LIST), text: policyText },
    storage: [...buckets].map(([name, files]) => ({ name, files })),
    old_links: [...links].map(([host, count]) => ({ host, count })),
    extensions_missing: [...noExtension],
    vector_tables: vectors,
    not_copied: { count: otherCount, items: other },
    sign_up_trigger: signUpTrigger,
    sql_bytes: written,
    // For loadChunks; not shown.
    plan: { optional, uses_auth: usesAuth, uses_extensions: usesExtensions, tables: [...tables.values()].map((t) => t.object), users: users?.object || null },
  };
}

const sqlText = (s) => `'${s.replace(/'/g, "''")}'`;
const raw = (s) => Buffer.from(s, 'latin1').toString('latin1');

/** The whole script for one load, as chunks (latin1 text written as bytes). */
export async function* loadChunks(dir, plan, { appUser = null, keepPasswords = false } = {}) {
  const lines = [
    "SET client_encoding = 'UTF8';", 'SET standard_conforming_strings = on;', 'SET client_min_messages = error;', 'SET check_function_bodies = off;',
    'SET row_security = off;', 'SET lock_timeout = 0;', 'SET idle_in_transaction_session_timeout = 0;', 'SET search_path = public, extensions;',
    'CREATE TEMP TABLE appcrane_skipped (n int, message text);', 'CREATE TEMP TABLE appcrane_people (email text);',
  ];
  if (plan.uses_extensions) {
    lines.push('CREATE SCHEMA IF NOT EXISTS extensions;');
    // Supabase has these from the start, so a dump of a few schemas uses them without creating them.
    for (const x of ['uuid-ossp', 'pgcrypto']) {
      if (!plan.optional.some((o) => o.kind === 'extension' && o.name === x)) lines.push(`DO $appcrane$ BEGIN CREATE EXTENSION IF NOT EXISTS "${x}" WITH SCHEMA extensions; EXCEPTION WHEN OTHERS THEN NULL; END $appcrane$;`);
    }
  }
  if (plan.uses_auth) {
    // Columns default to auth.uid() in many of these apps. Here it answers
    // from a setting the app may fill in per request, else null.
    lines.push('CREATE SCHEMA IF NOT EXISTS auth;',
      "CREATE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS $$ SELECT nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$;",
      "CREATE FUNCTION auth.role() RETURNS text LANGUAGE sql STABLE AS $$ SELECT nullif(current_setting('request.jwt.claim.role', true), '') $$;",
      "CREATE FUNCTION auth.email() RETURNS text LANGUAGE sql STABLE AS $$ SELECT nullif(current_setting('request.jwt.claim.email', true), '') $$;",
      "CREATE FUNCTION auth.jwt() RETURNS jsonb LANGUAGE sql STABLE AS $$ SELECT nullif(current_setting('request.jwt.claims', true), '')::jsonb $$;");
  }
  yield Buffer.from(`${lines.join('\n')}\n`);
  yield* createReadStream(join(dir, 'early.sql'));

  if (plan.users?.schema === 'auth') {
    const cols = [...USER_COLUMNS, ...(keepPasswords ? ['encrypted_password'] : [])];
    yield Buffer.from(`DO $appcrane$ DECLARE cols text; BEGIN
SELECT string_agg(quote_ident(attname), ', ' ORDER BY attnum) INTO cols FROM pg_attribute WHERE attrelid = 'auth.users'::regclass AND attnum > 0 AND NOT attisdropped AND attname = ANY (ARRAY[${cols.map(sqlText).join(',')}]);
EXECUTE format('CREATE TABLE auth.appcrane_users AS SELECT %s FROM auth.users', cols);
DROP TABLE auth.users CASCADE;
ALTER TABLE auth.appcrane_users RENAME TO users;
ALTER TABLE auth.users ADD PRIMARY KEY (id);
ALTER TABLE auth.users ALTER COLUMN id SET DEFAULT gen_random_uuid();
ALTER TABLE auth.users ALTER COLUMN created_at SET DEFAULT now();
CREATE INDEX ON auth.users (lower(email::text));
END $appcrane$;\n`);
  }
  yield* createReadStream(join(dir, 'late.sql'));

  const end = [];
  if (plan.users) {
    end.push(`DO $appcrane$ BEGIN INSERT INTO pg_temp.appcrane_people SELECT DISTINCT lower(btrim(email::text)) FROM ${quoted(plan.users)} WHERE email IS NOT NULL ORDER BY 1 LIMIT ${MAX_PEOPLE}; EXCEPTION WHEN OTHERS THEN NULL; END $appcrane$;`);
  }
  if (appUser) {
    for (const s of new Set(plan.tables.map((t) => t.schema).filter((x) => x !== 'public'))) {
      const id = `"${s.replace(/"/g, '""')}"`;
      end.push(`GRANT USAGE ON SCHEMA ${id} TO "${appUser}";`, `GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA ${id} TO "${appUser}";`, `GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA ${id} TO "${appUser}";`);
    }
  }
  for (const [i, t] of plan.tables.entries()) end.push(`COPY (SELECT 'rows', ${i}, count(*) FROM ${quoted(t)}) TO STDOUT;`);
  end.push("COPY (SELECT 'skip', n, translate(left(message, 300), E'\\t\\n\\r', '   ') FROM pg_temp.appcrane_skipped ORDER BY n) TO STDOUT;");
  end.push("COPY (SELECT 'mail', email FROM pg_temp.appcrane_people) TO STDOUT;");
  yield Buffer.from(raw(`${end.join('\n')}\n`), 'latin1');
}

/** Reads what loadChunks printed. */
export function parseOutput(stdout, plan) {
  const rows = plan.tables.map(() => 0);
  const skipped = [];
  const people = [];
  for (const line of String(stdout).split('\n')) {
    const [kind, a, b] = line.split('\t');
    if (kind === 'rows') rows[Number(a)] = Number(b);
    else if (kind === 'skip' && plan.optional[Number(a)]) skipped.push({ ...plan.optional[Number(a)], reason: String(b || '').replace(/\\\\/g, '\\') });
    else if (kind === 'mail' && a) people.push(a);
  }
  return {
    tables: plan.tables.map((t, i) => ({ name: utf8(label(t)), rows: rows[i] })),
    skipped: skipped.filter((s) => s.kind !== 'comment'),
    people,
  };
}
