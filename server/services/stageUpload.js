// One-shot upload URLs for staging (appcrane_stage_upload_url).
//
// An agent with a shell gets a large local file into staging with one curl,
// with no public URL, no bytes through the model and no API key on the command
// line: the MCP tool issues a token bound to one user, app, filename, exact
// size and SHA-256 (10 minutes, single use), and PUT /api/stage/upload takes
// the raw bytes with that token as its only credential.
//
// The token goes in the Authorization header, never the URL: Caddy's access log
// records the request URI and every request header, except Authorization, Cookie
// and Proxy-Authorization, which it writes as "REDACTED" (measured on caddy 2.11.9:
// an X-AppCrane-Upload header was logged verbatim). Only its SHA-256 is stored.
//
// A good upload becomes a staged_files row (token = staged_token, directory
// DATA_DIR/staged/<staged_token>/), so appcrane_deploy_artifact,
// appcrane_push_staged_file and appcrane_push_to_managed_app take it like a
// chunked or multipart upload, and sweepStagedFiles removes it at expiry.

import crypto from 'crypto';
import { createWriteStream, existsSync, mkdirSync, chmodSync, rmSync } from 'fs';
import { join } from 'path';
import { getDb } from '../db.js';
import { logAudit } from '../middleware/audit.js';
import { stagedMaxBytes, stagedTtlMs, stagedRoot, sanitizeFilename } from '../routes/stagedFiles.js';
import { dashboardBaseUrl } from './vulnRequests.js';
import { assertStagingRoom } from './stagingQuota.js';
import log from '../utils/logger.js';

export const UPLOAD_PATH = '/api/stage/upload';
export const TOKEN_TTL_MS = 10 * 60 * 1000;
const TOKEN_RE = /^[A-Za-z0-9_-]{43}$/;

const sqlTime = (ms) => new Date(ms).toISOString().slice(0, 19).replace('T', ' ');
const hashToken = (t) => crypto.createHash('sha256').update(t).digest('hex');

export function issueUploadToken({ user, app, filename, size, sha256 }) {
  const name = sanitizeFilename(filename);
  if (/^\.env/i.test(name)) throw new Error('.env files are not staged; set env vars with appcrane_set_env or the env-files tools.');
  const max = stagedMaxBytes();
  if (!Number.isInteger(size) || size < 1) throw new Error('size must be the file size in bytes, a positive integer');
  if (size > max) throw new Error(`size ${size} exceeds the ${max}-byte staging limit`);
  const want = String(sha256 || '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(want)) throw new Error('sha256 must be the 64-character hex SHA-256 of the file');

  assertStagingRoom(user.id, size);

  const token = crypto.randomBytes(32).toString('base64url');
  const stagedToken = crypto.randomBytes(16).toString('base64url');
  const expiresAt = sqlTime(Date.now() + TOKEN_TTL_MS);
  getDb().prepare(`
    INSERT INTO stage_upload_tokens (token_hash, user_id, app_id, filename, size_bytes, sha256, staged_token, expires_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(hashToken(token), user.id, app.id, name, size, want, stagedToken, expiresAt);
  logAudit(user.id, app.id, 'file-stage-upload-url', { filename: name, bytes: size, sha256: want });

  const url = dashboardBaseUrl() + UPLOAD_PATH;
  return {
    url,
    token,
    header: `Authorization: Bearer ${token}`,
    expires_at: expiresAt,
    filename: name,
    size_bytes: size,
    sha256: want,
    staged_token: stagedToken,
    curl: `curl --fail-with-body -sS -X PUT -H "Authorization: Bearer ${token}" -H "Content-Type: application/octet-stream" --data-binary @<file> ${url}`,
    note: 'Replace <file> with the local path and run the curl once. The token works for one PUT within 10 minutes, '
      + 'only for these exact bytes (size and sha256). On success the reply carries staged_token '
      + `(${stagedToken}); pass it as token to appcrane_push_staged_file or appcrane_deploy_artifact, or as staged_token `
      + 'to appcrane_push_to_managed_app. A failed PUT uses the token up: call this tool again.',
  };
}

const INVALID = { error: { code: 'UPLOAD_TOKEN_INVALID', message: 'upload token unknown, expired or already used; call appcrane_stage_upload_url again' } };
const fail = (res, status, code, message) => res.status(status).set('Connection', 'close').json({ error: { code, message } });

function bearerOf(req) {
  const m = /^Bearer\s+(\S+)\s*$/i.exec(req.headers.authorization || '');
  return m ? m[1] : null;
}

// Single use: the first request that gets here owns the row. Unknown, expired
// and used tokens fall through to the same answer, naming no app.
function claim(token) {
  if (!token || !TOKEN_RE.test(token)) return null;
  return getDb().prepare(`
    UPDATE stage_upload_tokens SET used_at = datetime('now')
    WHERE token_hash = ? AND used_at IS NULL AND expires_at > datetime('now')
    RETURNING *
  `).get(hashToken(token)) || null;
}

export function handleUpload(req, res) {
  // The token belongs in the header. A query string is refused before the
  // token is looked at, so one pasted into a URL is neither used nor spent.
  if (req.originalUrl.includes('?')) {
    return fail(res, 400, 'QUERY_NOT_ALLOWED', 'send the token in the Authorization header, never in the URL; nothing was read');
  }
  const row = claim(bearerOf(req));
  if (!row) return res.status(401).set('Connection', 'close').json(INVALID);

  const user = getDb().prepare('SELECT id, active FROM users WHERE id = ?').get(row.user_id);
  if (!user || !user.active) return res.status(401).set('Connection', 'close').json(INVALID);

  const declared = req.headers['content-length'];
  if (declared != null && Number(declared) !== row.size_bytes) {
    return fail(res, 400, 'SIZE_MISMATCH', `Content-Length ${declared} is not the declared size ${row.size_bytes}; nothing was staged`);
  }

  const max = Math.min(row.size_bytes, stagedMaxBytes());
  const root = stagedRoot();
  mkdirSync(root, { recursive: true, mode: 0o700 });
  chmodSync(root, 0o700);
  const dir = join(root, row.staged_token);
  mkdirSync(dir, { mode: 0o700 });
  const file = join(dir, row.filename);
  const out = createWriteStream(file, { flags: 'wx', mode: 0o600 });
  const hash = crypto.createHash('sha256');
  let total = 0;
  let done = false;

  const discard = () => { try { rmSync(dir, { recursive: true, force: true }); } catch (e) { log.warn(`stage upload cleanup: ${e.message}`); } };
  const refuse = (status, code, message) => {
    if (done) return;
    done = true;
    req.unpipe?.(out);
    out.destroy();
    discard();
    if (!res.headersSent) fail(res, status, code, message);
    // Stop reading the rest: the socket goes once the answer is out.
    res.once('finish', () => req.destroy());
  };

  req.on('data', (chunk) => {
    if (done) return;
    total += chunk.length;
    if (total > max) {
      return refuse(400, 'SIZE_MISMATCH', `more than the declared ${row.size_bytes} bytes arrived; nothing was staged`);
    }
    hash.update(chunk);
    if (!out.write(chunk)) { req.pause(); out.once('drain', () => req.resume()); }
  });
  req.on('aborted', () => refuse(400, 'ABORTED', 'upload aborted before it finished; nothing was staged'));
  req.on('error', () => refuse(400, 'ABORTED', 'upload failed while reading; nothing was staged'));
  out.on('error', (e) => refuse(500, 'WRITE_FAILED', e.message));
  req.on('end', () => {
    if (done) return;
    out.end(() => {
      if (done) return;
      if (total !== row.size_bytes) {
        return refuse(400, 'SIZE_MISMATCH', `${total} bytes arrived, the token was issued for ${row.size_bytes}; nothing was staged`);
      }
      const got = hash.digest('hex');
      if (got !== row.sha256) {
        return refuse(400, 'SHA256_MISMATCH', `the bytes hash to ${got}, the token was issued for ${row.sha256}; nothing was staged`);
      }
      done = true;
      const expiresAt = sqlTime(Date.now() + stagedTtlMs());
      getDb().prepare(`
        INSERT INTO staged_files (token, user_id, filename, size_bytes, sha256, scratch_path, expires_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `).run(row.staged_token, row.user_id, row.filename, total, got, file, expiresAt);
      logAudit(row.user_id, row.app_id, 'file-stage', { filename: row.filename, bytes: total, sha256: got, via: 'upload-url' });
      res.status(201).json({
        staged_token: row.staged_token,
        token: row.staged_token,
        filename: row.filename,
        size_bytes: total,
        sha256: got,
        expires_at: expiresAt,
        next: 'appcrane_push_staged_file { slug, token, dest } or appcrane_deploy_artifact { slug, token } or appcrane_push_to_managed_app files: [{ path, staged_token }]',
      });
    });
  });
}

// Token rows an hour past expiry go; a claimed token whose upload never became a
// staged_files row (a crash mid-upload) leaves no directory behind.
export function sweepUploadTokens() {
  const db = getDb();
  const old = db.prepare("SELECT token_hash, staged_token FROM stage_upload_tokens WHERE expires_at < datetime('now', '-1 hour')").all();
  for (const r of old) {
    const staged = db.prepare('SELECT 1 FROM staged_files WHERE token = ?').get(r.staged_token);
    const dir = join(stagedRoot(), r.staged_token);
    if (!staged && existsSync(dir)) { try { rmSync(dir, { recursive: true, force: true }); } catch (_) {} }
    db.prepare('DELETE FROM stage_upload_tokens WHERE token_hash = ?').run(r.token_hash);
  }
  return old.length;
}
