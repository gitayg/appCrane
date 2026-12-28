// The file one app travels in between two AppCrane servers.
//
//   MAGIC (8) | salt (16) | code check (16) | AES-256-GCM of a tar (backupCrypto)
//
// The key comes from a transfer code AppCrane makes up (125 random bits), so there
// is no weak passphrase to guess and neither server's ENCRYPTION_KEY is in the
// file. The code is shown once and never stored. The check says "wrong code"
// without decrypting a large file first.
//
// Inside the tar: settings.json and flat member names from a fixed list, nothing
// else. A file comes from another server, so unpacking trusts none of it.

import { execFile, spawn } from 'child_process';
import { createHmac, hkdfSync, randomBytes, timingSafeEqual } from 'crypto';
import { createReadStream, createWriteStream, lstatSync, mkdirSync, readdirSync } from 'fs';
import { open } from 'fs/promises';
import { pipeline } from 'stream/promises';
import { Writable } from 'stream';
import { createGunzip } from 'zlib';
import { promisify } from 'util';
import { AppError } from '../../utils/errors.js';
import { encryptStream, decryptFile } from '../backupCrypto.js';
import { extractTar } from '../backupFiles.js';

const run = promisify(execFile);
const MAGIC = Buffer.from('ACMOVE1\0', 'latin1');
const SALT = 16;
const CHECK = 16;
export const HEADER_BYTES = MAGIC.length + SALT + CHECK;
export const FORMAT = 1;
export const FILE_EXT = '.appcrane';

const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'; // no I, L, O or U
const CODE_CHARS = 25;

export function newCode() {
  const c = Array.from(randomBytes(CODE_CHARS), (b) => ALPHABET[b % 32]).join('');
  return c.match(/.{5}/g).join('-');
}

/** What a person typed or pasted, as the 25 characters, or null. */
export function normalizeCode(v) {
  const c = String(v ?? '').toUpperCase().replace(/[\s-]/g, '').replace(/[IL]/g, '1').replace(/O/g, '0');
  return c.length === CODE_CHARS && [...c].every((x) => ALPHABET.includes(x)) ? c : null;
}

const derive = (code, salt, label) => Buffer.from(hkdfSync('sha256', normalizeCode(code), salt, label, 32));
const checkOf = (code, salt) => createHmac('sha256', derive(code, salt, 'appcrane-move-check-v1')).update(MAGIC).digest().subarray(0, CHECK);

/** Every member a file may hold. Flat names, so nothing can point outside. */
export const MEMBER_RE = /^(settings\.json|repo\.bundle|icon\.img|shot-[1-4]\.img|(data|volumes)-(production|sandbox)\.tgz|db-(postgres|mariadb|mongo|redis)-(production|sandbox)\.dump)$/;

/** Encrypts the named files of `dir` into `dest`. No plain copy of the whole is written. */
export async function packFile(dir, members, dest, code) {
  for (const m of members) if (!MEMBER_RE.test(m)) throw new Error(`refusing member ${JSON.stringify(m)}`);
  const salt = randomBytes(SALT);
  const out = createWriteStream(dest, { mode: 0o600 });
  out.write(Buffer.concat([MAGIC, salt, checkOf(code, salt)]));
  const tar = spawn('tar', ['-c', '-C', dir, ...members], { stdio: ['ignore', 'pipe', 'pipe'], env: { PATH: process.env.PATH || '/usr/bin:/bin', LC_ALL: 'C', COPYFILE_DISABLE: '1' } });
  let err = '';
  tar.stderr.on('data', (d) => { err = (err + d).slice(-4000); });
  const exit = new Promise((ok, no) => { tar.on('error', no); tar.on('close', ok); });
  exit.catch(() => {});
  await pipeline(tar.stdout, encryptStream(derive(code, salt, 'appcrane-move-file-v1')), out);
  const status = await exit;
  if (status !== 0) throw new Error(`tar create failed (exit ${status}): ${err.trim()}`);
}

const notOurs = () => new AppError('This is not an app file from AppCrane, or the upload was cut off. Export the app again and upload the file as it is.', 422, 'NOT_AN_APP_FILE');

/** Refuses a file that is not ours or a code that is not its code, reading only the header. */
export async function checkCode(file, code) {
  if (!normalizeCode(code)) throw new AppError('A transfer code is 25 letters and digits, like 7K2QX-M4T9B-... It was shown when the app was exported.', 400, 'BAD_CODE');
  const fh = await open(file, 'r');
  const head = Buffer.alloc(HEADER_BYTES);
  let n;
  try { n = (await fh.read(head, 0, HEADER_BYTES, 0)).bytesRead; } finally { await fh.close(); }
  if (n < HEADER_BYTES || !head.subarray(0, MAGIC.length).equals(MAGIC)) throw notOurs();
  const salt = head.subarray(MAGIC.length, MAGIC.length + SALT);
  if (!timingSafeEqual(head.subarray(MAGIC.length + SALT), checkOf(code, salt))) throw new AppError('That is not the transfer code of this file. Codes belong to one export: use the one shown with this file.', 400, 'WRONG_CODE');
  return Buffer.from(salt);
}

/** Decrypts `file` and unpacks it into the new directory `dest`. Returns the member names. */
export async function unpackFile(file, plainTar, dest, code) {
  const salt = await checkCode(file, code);
  try { await decryptFile(file, plainTar, derive(code, salt, 'appcrane-move-file-v1'), { offset: HEADER_BYTES }); } catch (e) {
    if (e.code === 'ENOSPC') throw e;
    throw new AppError('The file is damaged or was cut off on the way. Export the app again.', 422, 'DAMAGED_FILE');
  }
  // Names before a byte is unpacked: from the list, each once.
  const list = async (how) => (await run('tar', [how, plainTar], { maxBuffer: 1024 * 1024, env: { PATH: process.env.PATH || '/usr/bin:/bin', LC_ALL: 'C' } })).stdout.split('\n').filter(Boolean);
  let names; let types;
  try { names = await list('-tf'); types = await list('-tvf'); } catch { throw notOurs(); }
  // The long listing starts with the kind of member: a link or device is not a file.
  if (types.length !== names.length || types.some((l) => l[0] !== '-')) throw notOurs();
  if (new Set(names).size !== names.length || !names.includes('settings.json') || names.some((n) => !MEMBER_RE.test(n))) throw notOurs();
  mkdirSync(dest, { mode: 0o700 });
  await extractTar(plainTar, dest);
  for (const n of readdirSync(dest)) if (!MEMBER_RE.test(n) || !lstatSync(`${dest}/${n}`).isFile()) throw notOurs();
  return names;
}

/** The unpacked size of a .tgz, stopping past `max`: a small file must not fill the disk. */
export async function gunzippedBytes(file, max) {
  let n = 0;
  const sink = new Writable({
    write(chunk, _e, cb) {
      n += chunk.length;
      cb(n > max ? new AppError('The files in this app are larger than the free space on this server.', 507, 'DISK_FULL') : null);
    },
  });
  try { await pipeline(createReadStream(file), createGunzip(), sink); } catch (e) {
    if (e instanceof AppError) throw e;
    throw new AppError('The app\'s files in this export are damaged. Export the app again.', 422, 'DAMAGED_FILE');
  }
  return n;
}
