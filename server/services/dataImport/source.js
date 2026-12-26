// What was uploaded: a plain SQL dump, a pg_dump archive (Lovable's ".backup"),
// either one gzipped, or a zip holding dumps, files or both (Anything's
// export, a storage bucket downloaded from Lovable). Nothing here trusts a
// name or a size from the file.

import { spawn } from 'child_process';
import { createReadStream, createWriteStream } from 'fs';
import { mkdir, open } from 'fs/promises';
import { dirname, join } from 'path';
import { Transform } from 'stream';
import { pipeline } from 'stream/promises';
import { createGunzip, createInflateRaw } from 'zlib';
import { readHead, readZipDirectory } from '../backupFiles.js';
import { unsafeEntryName } from '../adopt/archive.js';
import { describeImage } from '../fipsImages.js';
import { HELPER_LABEL } from '../volumeHelper.js';
import { OOM_APP_FLAG } from '../oomPriority.js';
import { CPU_APP_FLAG } from '../cpuPriority.js';
import { AppError } from '../../utils/errors.js';

const bad = (m, code = 'UNREADABLE_EXPORT', status = 400) => new AppError(m, status, code);
const SQL_NAME = /\.(?:sql|backup|dump)(?:\.gz)?$/i;
const base = (p) => p.split('/').pop();
const MAX_FILES = 50_000;

/** Fails once more than `max` bytes went through. */
function cap(max, message) {
  let n = 0;
  return new Transform({
    transform(chunk, _e, cb) {
      n += chunk.length;
      if (n > max) cb(bad(message, 'EXPORT_TOO_LARGE', 413)); else cb(null, chunk);
    },
  });
}

async function zipEntryStream(path, entry) {
  const fh = await open(path, 'r');
  let start;
  try {
    const lh = Buffer.alloc(30);
    await fh.read(lh, 0, 30, entry.offset);
    if (lh.readUInt32LE(0) !== 0x04034b50) throw bad(`The zip is damaged at ${entry.name}.`);
    start = entry.offset + 30 + lh.readUInt16LE(26) + lh.readUInt16LE(28);
  } finally { await fh.close(); }
  const limit = cap(entry.rawSize, `The zip is damaged: ${entry.name} is larger than it says.`);
  if (!entry.compSize) { limit.end(); return limit; }
  const src = createReadStream(path, { start, end: start + entry.compSize - 1 });
  chain(src, ...(entry.method === 8 ? [createInflateRaw()] : []), limit);
  return limit;
}

/** pipe() that carries an error to the last stream instead of leaving it hanging. */
function chain(...s) {
  for (let i = 0; i < s.length - 1; i++) {
    s[i].on('error', (e) => s[s.length - 1].destroy(e));
    s[i].pipe(s[i + 1]);
  }
  s[s.length - 1].on('close', () => { for (const x of s.slice(0, -1)) x.destroy(); });
  return s[s.length - 1];
}

/**
 * { kind, sql: [entry or 'file'], choice, others, files: [entries], env_files, csv }
 * prefer: which database to take when the export holds both.
 */
export async function inspectUpload(path, { prefer = 'production' } = {}) {
  const head = await readHead(path, 8);
  if (head.length < 4) throw bad('The file is empty.');
  if (head.subarray(0, 4).toString('latin1') !== 'PK\u0003\u0004') return { kind: 'file', sql: [{ name: null }], choice: null, others: [], files: [], env_files: [], csv: 0 };

  let entries;
  try { ({ entries } = await readZipDirectory(path)); } catch (e) { throw bad(`The zip could not be read: ${e.message}.`); }
  entries = entries.filter((e) => !e.isDirectory && !e.name.startsWith('__MACOSX/') && !/(?:^|\/)\.DS_Store$/.test(e.name));
  if (entries.length > MAX_FILES) throw bad(`The zip holds more than ${MAX_FILES} files.`, 'EXPORT_TOO_LARGE', 413);
  for (const e of entries) {
    const why = unsafeEntryName(e.name);
    if (why || /[\n\r]/.test(e.name)) throw bad(`Refused: the zip has an unsafe file name (${why || 'line break in name'}).`);
  }
  const isCode = entries.some((e) => base(e.name) === 'package.json');
  const dumps = entries.filter((e) => SQL_NAME.test(e.name) && !/(?:^|\/)(?:migrations|node_modules|supabase|seeds?|drizzle|prisma|src)\//i.test(e.name));
  const named = (n) => dumps.find((e) => base(e.name).toLowerCase().startsWith(`${n}.`));

  let sql = [];
  if (named('schema') && named('data')) sql = [named('schema'), named('data')];
  else if (named('production') || named('development')) sql = [named(prefer) || named('production') || named('development')];
  else if (dumps.length) sql = [[...dumps].sort((a, b) => b.rawSize - a.rawSize)[0]];

  const env = entries.filter((e) => base(e.name).toLowerCase().startsWith('.env'));
  // Next to source code only an assets folder at the top is the app's files.
  const files = entries.filter((e) => !dumps.includes(e) && !env.includes(e) && !SQL_NAME.test(e.name)
    && (!isCode || /^(?:[^/]+\/)?assets\//.test(e.name)));
  if (!sql.length && !files.length) throw bad('The zip holds no database dump (.sql or .backup) and no files to import.');
  return {
    kind: 'zip', sql, choice: sql.map((e) => e.name).join(' + ') || null,
    others: dumps.filter((e) => !sql.includes(e)).map((e) => e.name).slice(0, 20),
    files, env_files: env.map((e) => e.name).slice(0, 20), csv: files.filter((e) => /\.csv$/i.test(e.name)).length,
  };
}

/** argv that prints a pg_dump archive (stdin) as SQL, in a container with no network, no rights and nothing mounted. */
export function archiveReaderArgs(image) {
  return ['run', '--rm', '-i', OOM_APP_FLAG, CPU_APP_FLAG, '--network', 'none', '--read-only', '--user', '65534:65534',
    '--label', HELPER_LABEL, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--memory', '512m', '--pids-limit', '32',
    '--entrypoint', 'pg_restore', image, '-f', '-', '--no-owner', '--no-privileges'];
}

// pg_dump 17 raised the archive format to 1.16, which pg_restore 16 refuses.
export function archiveReaderImage(head) {
  const minor = head[5] === 1 ? head[6] : 99;
  if (minor > 16) throw bad('This database archive was made by a newer Postgres than AppCrane can read. Export it as plain SQL instead.');
  return minor > 15 ? 'postgres:18-alpine' : describeImage('postgres').image;
}

async function* unpackArchive(src, head) {
  const child = spawn('docker', archiveReaderArgs(archiveReaderImage(head)), { stdio: ['pipe', 'pipe', 'pipe'] });
  let err = '';
  let srcErr = null;
  child.stderr.on('data', (d) => { err = (err + d).slice(-4000); });
  const exit = new Promise((ok) => { child.on('error', (e) => { err = e.message; ok(1); }); child.on('close', ok); });
  child.stdin.on('error', () => {});
  src.on('error', (e) => { srcErr = e; child.kill('SIGKILL'); });
  src.pipe(child.stdin);
  try {
    yield* child.stdout;
    const code = await exit;
    if (srcErr) throw srcErr;
    if (code !== 0) throw bad(`The database archive could not be read: ${err.trim().split('\n').pop() || `exit ${code}`}`);
  } finally { child.kill('SIGKILL'); src.destroy(); }
}

/** Puts the first bytes in front of the rest again, and says what they are. */
async function* sqlOf(stream, maxBytes) {
  const it = stream[Symbol.asyncIterator]();
  let head = Buffer.alloc(0);
  while (head.length < 8) {
    const { value, done } = await it.next();
    if (done) break;
    head = Buffer.concat([head, value]);
  }
  const rest = async function* () { if (head.length) yield head; for (;;) { const { value, done } = await it.next(); if (done) return; yield value; } };
  const { Readable } = await import('stream');
  if (head[0] === 0x1f && head[1] === 0x8b) {
    const out = chain(Readable.from(rest()), createGunzip(), cap(maxBytes, 'The unpacked dump is too large.'));
    yield* sqlOf(out, maxBytes);
    return;
  }
  if (head.subarray(0, 5).toString('latin1') === 'PGDMP') { yield* unpackArchive(Readable.from(rest()), head); return; }
  if (head.includes(0)) throw bad('This is not a database export AppCrane reads. Use the .sql or .backup file, or a zip that holds one.');
  yield* rest();
}

/** The dump as plain SQL bytes. */
export async function* openSql(path, found, maxBytes) {
  for (const e of found.sql) {
    const src = found.kind === 'zip' ? await zipEntryStream(path, e) : createReadStream(path);
    try { yield* sqlOf(src, maxBytes); } finally { src.destroy(); }
    yield Buffer.from('\n');
  }
}

/** Unpacks the export's files under `dir`. Returns { count, bytes }. */
export async function unpackFiles(path, files, dir, maxBytes) {
  let bytes = 0;
  for (const e of files) {
    bytes += e.rawSize;
    if (bytes > maxBytes) throw bad(`The files are over the ${Math.round(maxBytes / 1024 ** 2)} MB this server imports at once.`, 'EXPORT_TOO_LARGE', 413);
    const to = join(dir, e.name);
    await mkdir(dirname(to), { recursive: true });
    await pipeline(await zipEntryStream(path, e), createWriteStream(to, { flags: 'wx', mode: 0o644 }));
  }
  return { count: files.length, bytes };
}
