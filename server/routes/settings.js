import { Router } from 'express';
import { assertStepUp, requireStepUp, stepUpRefusal, ctxFromReq, windowMinutes, WINDOW_SETTING } from '../services/stepUp.js';
import { getDb } from '../db.js';
import { requireAuth, requirePlatformAdmin } from '../middleware/auth.js';
import { PERMISSIONS, getMatrix, setMatrix, resetToDefaults } from '../services/permissions.js';
import { encrypt } from '../services/encryption.js';
import { reloadCaddy, BROTLI_GUARD_KEY, brotliGuardEnabled } from '../services/caddy.js';
import { platformEmbedAncestors, platformRegistrableDomain } from '../utils/embed.js';
import { settingVisibility, PUBLIC, AUTHED } from '../utils/settingsVisibility.js';
import { RESERVED_SETTING_PREFIX as MARIADB_ENCRYPTION_PREFIX } from '../services/managedDbEncryption.js';
import { cryptoStatus } from '../services/fipsMode.js';
import { REMEMBER_KEY } from '../services/trustedDevices.js';
import { normalizeDomain, isolationEnabled, parseAppHost } from '../services/appOrigin.js';
import { accessSync, statSync, constants as fsConstants } from 'fs';
import psl from 'psl';
import log from '../utils/logger.js';
import { logAudit } from '../middleware/audit.js';
import { ownedSettingRoute, protectedSetting } from '../services/settingsOwnedKeys.js';
import { requireArchiveSession, requireArchiveStepUp, instanceName, confirmMatches, sha256File, liveKeyFingerprint, keyAuditFields, recordInRestoredDb } from '../services/configArchiveGuard.js';

const router = Router();

/**
 * Keys that must never be returned to any caller, authenticated or not.
 * Includes all hashed credentials, encrypted secrets, and token material.
 *
 * This is belt-and-braces on top of settingsVisibility.js: those keys are
 * already ADMIN-by-default there, and this set means even a platform admin
 * can't pull the ciphertext back out through the generic settings reader.
 */
const SENSITIVE_KEYS = new Set([
  'oidc_client_secret_enc',
  'mfa_recovery_legacy_secrets_enc',
  'saml_idp_cert_enc',
  'scim_token_hash',
  'scim_token_created_at',
  'github_service_token_enc',
  'graph_client_secret_encrypted',
  'backup_s3_secret_enc',
  // The MariaDB data-at-rest key (managedDbEncryption.js SETTING_KEYS.keyEnc),
  // encrypted. A literal: test/settings-visibility.test.js reads this set
  // from the source.
  'managed_db_mariadb_encryption_key_enc',
  // The platform Anthropic API key (services/platformAnthropicKey.js
  // SETTING_KEY), encrypted. Read and written only through
  // /api/appstudio/anthropic-key.
  'platform_anthropic_key_encrypted',
  // The image-signing private key of this instance (services/imageTrust/signingKey.js
  // PRIVATE_KEY_SETTING), encrypted. Only the public half is ever exported.
  'image_signing_key_enc',
  // The AppCrane Pro licence text (server/pro/). Written through /api/pro/licence;
  // GET /api/pro reports its status, never the text.
  'pro_licence',
]);

/**
 * v2.7.8: keys kept out of the bulk dump but still readable via the targeted
 * GET /:key. `auth_sso_only` is auth policy read by the unauthenticated login
 * page, not general config, so it doesn't belong in the catch-all list.
 */
const BULK_EXCLUDED_KEYS = new Set(['auth_sso_only']);

/**
 * Enforce the per-key read visibility from settingsVisibility.js.
 *
 * Applied to GET /:key, which previously had NO middleware of its own. The 401
 * an anonymous caller saw came from logs.js doing `router.use(requireAuth)` on
 * the broader '/api' mount registered ahead of '/api/settings' — accidental
 * gating that would evaporate if those two mounts were ever reordered. This
 * makes the gate explicit and per-key.
 */
function requireSettingVisibility(req, res, next) {
  const level = settingVisibility(req.params.key);
  if (level === PUBLIC) return next();
  requireAuth(req, res, (err) => {
    if (err) return next(err);
    if (level === AUTHED) return next();
    requirePlatformAdmin(req, res, next);
  });
}

/**
 * GET /api/settings - All non-sensitive settings (platform admin only).
 *
 * v2.38.0: was ungated. It dumps every non-denylisted row, so a drifted
 * denylist turns into a full config disclosure — which is exactly how the S3
 * backup credentials leaked. Nothing in the SPA, the server, or the agent
 * pipeline reads the bulk endpoint, so it's admin-only now.
 */
router.get('/', requireAuth, requirePlatformAdmin, (req, res) => {
  const db = getDb();
  const rows = db.prepare('SELECT key, value FROM settings').all();
  const settings = {};
  for (const row of rows) {
    if (SENSITIVE_KEYS.has(row.key) || BULK_EXCLUDED_KEYS.has(row.key)) continue;
    settings[row.key] = row.value;
  }
  res.json({ settings });
});

// ── Configurable RBAC matrix ───────────────────────────────────────────
//
// /api/settings/role-permissions GET returns the catalog + current matrix.
// PUT (admin) bulk-updates. POST /reset (admin) restores the seeded defaults.
//
// v2.38.0: the GET was requireAuth-only, so any authenticated user could read
// the whole RBAC matrix — a map of which role can do what, i.e. free privilege-
// escalation reconnaissance. Its only caller is the platform-admin-gated
// Settings page (studio-web/src/pages/Settings.tsx), so it's admin-only now.
//
// IMPORTANT: these routes MUST be registered before the generic /:key
// handlers below — otherwise PUT /:key captures /role-permissions first
// and rejects the body with "value required" (the matrix payload has no
// `value` field).

router.get('/crypto', requireAuth, requirePlatformAdmin, async (req, res) => {
  const db = getDb();
  const { runscUnderFips } = await import('../services/containerRuntime.js');
  const { scannerImageStatus } = await import('../services/imageScan.js');
  const { mongoFipsStatus, withMongoStatus } = await import('../services/fipsMongo.js');
  const { caddyFipsStatus } = await import('../services/fipsGoBinaries.js');
  const { fipsImageReport } = await import('../services/fipsImages.js');
  let servers = [];
  try { servers = db.prepare('SELECT engine, container_name AS name, image FROM managed_db_servers').all(); } catch (_) { servers = []; }
  const caddy = await caddyFipsStatus();
  res.json(withMongoStatus(cryptoStatus(db, { gvisor: runscUnderFips(db), scanner: scannerImageStatus(), caddy, images: fipsImageReport(servers) }), mongoFipsStatus(db)));
});

router.get('/role-permissions/catalog', requireAuth, requirePlatformAdmin, (req, res) => {
  res.json({
    permissions: PERMISSIONS,
    matrix: getMatrix(),
    roles: ['user', 'admin', 'owner', 'platform_admin'],
  });
});

router.put('/role-permissions', requireAuth, requirePlatformAdmin, requireStepUp('security_settings'), (req, res) => {
  const { matrix } = req.body || {};
  if (!matrix || typeof matrix !== 'object') {
    return res.status(400).json({ error: { code: 'VALIDATION', message: 'matrix required' } });
  }
  setMatrix(matrix);
  res.json({ matrix: getMatrix() });
});

router.post('/role-permissions/reset', requireAuth, requirePlatformAdmin, requireStepUp('security_settings'), (req, res) => {
  const { permissions } = req.body || {};
  resetToDefaults(Array.isArray(permissions) ? permissions : null);
  res.json({ matrix: getMatrix() });
});

// ── Mail configuration (v2.8.0) ────────────────────────────────────────
//
// Microsoft Graph send-as-mailbox config for the app email service. The
// client secret is stored encrypted (graph_client_secret_encrypted, in
// SENSITIVE_KEYS) and never returned — the GET reports only whether it's set.
// Must be registered before the generic /:key handlers.

const MAIL_KEYS = {
  graph_tenant_id:   'tenant_id',
  graph_client_id:   'client_id',
  email_from_address:'from_address',
  email_from_name:   'from_name',
};

router.get('/mail/config', requireAuth, requirePlatformAdmin, (req, res) => {
  const db = getDb();
  const get = (k) => db.prepare('SELECT value FROM settings WHERE key = ?').get(k)?.value ?? '';
  const out = {};
  for (const [key, field] of Object.entries(MAIL_KEYS)) out[field] = get(key);
  out.client_secret_set = !!get('graph_client_secret_encrypted');
  out.configured = !!(out.tenant_id && out.client_id && out.client_secret_set && out.from_address);
  res.json({ mail: out });
});

router.put('/mail/config', requireAuth, requirePlatformAdmin, (req, res) => {
  const db = getDb();
  const body = req.body || {};
  const upsert = db.prepare(`
    INSERT INTO settings (key, value, updated_by, updated_at) VALUES (?, ?, ?, datetime('now'))
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = datetime('now')
  `);
  for (const [key, field] of Object.entries(MAIL_KEYS)) {
    if (body[field] !== undefined) upsert.run(key, String(body[field] ?? '').trim(), req.user.id);
  }
  // client_secret: only write when a non-empty value is supplied (so a save
  // that leaves the field blank doesn't wipe the stored secret). Encrypted.
  if (typeof body.client_secret === 'string' && body.client_secret.trim()) {
    upsert.run('graph_client_secret_encrypted', encrypt(body.client_secret.trim()), req.user.id);
  }
  res.json({ message: 'Mail settings saved' });
});

// Send a test email to the calling admin via the live transport + queue path.
router.post('/mail/test', requireAuth, requirePlatformAdmin, async (req, res) => {
  if (!req.user.email) throw new Error('Your account has no email address to send a test to');
  const { enqueueEmail } = await import('../services/emailQueue.js');
  const { brandedFromText } = await import('../services/mail/brandedLayout.js');
  const { dashboardBaseUrl } = await import('../services/vulnRequests.js');
  const { id } = enqueueEmail({
    to: req.user.email,
    subject: '[AppCrane] Mail configuration test',
    text: 'This is a test email from AppCrane. If you received it, the mail service is configured correctly.',
    html: brandedFromText({
      text: 'This is a test email from AppCrane. If you received it, the mail service is configured correctly.',
      preheader: 'The AppCrane mail service is configured correctly.',
      cta: { label: 'Open Settings', url: `${dashboardBaseUrl()}/settings` },
      footer: 'You get this because you sent a test from Settings > Mail.',
    }),
    source: 'test',
  });
  res.json({ message: `Test email queued to ${req.user.email} (queue #${id}). Check your inbox shortly.`, queue_id: id });
});

// ── Data backup / restore (v2.9.0, streamed since v2.74.0) — platform_admin only
//
// The data archive (DB + .env + icons + /data + declared volumes) contains the
// ENCRYPTION_KEY and every encrypted secret, so every route is
// platform-admin-gated. Registered before the generic /:key handlers.
//
// Nothing here holds an archive in memory: exports are written to disk by a
// spawned tar, downloads are piped from that file, uploads are streamed to disk
// by multer's diskStorage, and imports read the file. See services/configBackup.js.

// In-flight backup jobs (data and repo exports). Opaque ids; looked up only by
// a platform admin who was handed the id.
const backupJobs = new Map();

async function newBackupJob(kind, fields) {
  const { randomBytes } = await import('crypto');
  const id = randomBytes(16).toString('base64url');
  const job = { id, kind, state: 'running', started_at: new Date().toISOString(), result: null, error: null, ...fields };
  backupJobs.set(id, job);
  return job;
}

const finishJob = (job, p) => p
  .then((r) => { job.result = r; job.state = 'done'; job.finished_at = new Date().toISOString(); })
  .catch((e) => { job.error = e.message; job.state = 'failed'; job.finished_at = new Date().toISOString(); });

// Browser download (the Settings page). Written to a private temp file, piped
// to the response, deleted when the response ends — the backups directory is
// not left holding a key-bearing file nobody asked to keep.
const archiveGate = [requireAuth, requirePlatformAdmin, requireArchiveSession, requireArchiveStepUp];
const archiveActor = (req) => req.real_user || req.user;
const archiveIp = (req) => req.ip || req.socket?.remoteAddress || 'unknown';

// The name an import must repeat in `confirm` (the Settings page shows it).
router.get('/config/instance', requireAuth, requirePlatformAdmin, (req, res) => res.json({ instance: instanceName() }));

router.get('/config/export', ...archiveGate, async (req, res) => {
  const { exportDataArchive } = await import('../services/configBackup.js');
  const { newWorkDir } = await import('../services/backupFiles.js');
  const { createReadStream } = await import('fs');
  const { rm } = await import('fs/promises');
  const { join } = await import('path');
  const work = await newWorkDir('download');
  const cleanup = () => rm(work, { recursive: true, force: true }).catch(() => {});
  let out;
  try {
    const at = new Date();
    const { dataArchiveFileName } = await import('../services/configBackup.js');
    out = await exportDataArchive({ at, dest: join(work, 'export.tar.gz') });
    const host = (process.env.CRANE_DOMAIN || 'appcrane').replace(/[^a-z0-9.-]/gi, '');
    out.file = dataArchiveFileName(host, out.manifest.image_set?.fingerprint, at);
  } catch (e) {
    await cleanup();
    logAudit(archiveActor(req).id, null, 'config-export-failed', { kind: 'download', ip: archiveIp(req), error: e.message });
    return res.status(e.status || 500).json({ error: { code: 'EXPORT_FAILED', message: e.message } });
  }
  logAudit(archiveActor(req).id, null, 'config-export', {
    kind: 'download', ip: archiveIp(req), file: out.file, bytes: out.bytes, sha256: await sha256File(out.path), encryption_key: liveKeyFingerprint(),
  });
  res.setHeader('Content-Type', 'application/gzip');
  res.setHeader('Content-Disposition', `attachment; filename="${out.file}"`);
  res.setHeader('Content-Length', out.bytes);
  const stream = createReadStream(out.path);
  res.on('close', () => { stream.destroy(); cleanup(); });
  stream.pipe(res);
});

// On-host export, kept in DATA_DIR/backups. Returns a job; poll GET /config/export/:id.
router.post('/config/export', ...archiveGate, async (req, res) => {
  const { exportDataArchive } = await import('../services/configBackup.js');
  const who = archiveActor(req);
  const ip = archiveIp(req);
  const job = await newBackupJob('data-export', { user_id: who.id });
  logAudit(who.id, null, 'config-export-started', { kind: 'on-host', ip, job: job.id.slice(0, 8) });
  finishJob(job, exportDataArchive({ force: !!(req.body || {}).force }).then(async (r) => {
    logAudit(who.id, null, 'config-export', { kind: 'on-host', ip, file: r.file, bytes: r.bytes, sha256: await sha256File(r.path), encryption_key: liveKeyFingerprint() });
    return r;
  }, (e) => {
    logAudit(who.id, null, 'config-export-failed', { kind: 'on-host', ip, error: e.message });
    throw e;
  }));
  res.status(202).json({ job_id: job.id, state: job.state });
});

router.get('/config/export/:id', ...archiveGate, (req, res) => {
  const job = backupJobs.get(req.params.id);
  if (!job || job.kind !== 'data-export' || job.user_id !== archiveActor(req).id) return res.status(404).json({ error: { code: 'NO_SUCH_JOB', message: 'Unknown export job' } });
  const r = job.result ? { path: job.result.path, file: job.result.file, bytes: job.result.bytes, warnings: job.result.warnings, manifest: job.result.manifest } : null;
  res.json({ job_id: job.id, state: job.state, started_at: job.started_at, finished_at: job.finished_at || null, result: r, error: job.error });
});

// ── Managed-app repository archives (v2.74.0) — platform_admin only ─────
//
// One archive per host-local repo, written to DATA_DIR/backups and restored
// from a path confined there, one repo at a time. See services/repoArchive.js.

router.get('/repos/plan', requireAuth, requirePlatformAdmin, async (req, res) => {
  const { planRepoArchives } = await import('../services/repoArchive.js');
  try {
    res.json(await planRepoArchives());
  } catch (e) {
    res.status(400).json({ error: { code: 'PLAN_FAILED', message: e.message } });
  }
});

router.post('/repos/export', requireAuth, requirePlatformAdmin, async (req, res) => {
  const { exportRepoArchives } = await import('../services/repoArchive.js');
  const { SLUG_RE } = await import('../services/backupFiles.js');
  const body = req.body || {};
  let slugs;
  if (body.slugs !== undefined) {
    if (!Array.isArray(body.slugs) || !body.slugs.every((s) => typeof s === 'string' && SLUG_RE.test(s))) {
      return res.status(400).json({ error: { code: 'VALIDATION', message: 'slugs must be an array of app slugs' } });
    }
    slugs = body.slugs;
  }
  const job = await newBackupJob('repo-export', { progress: null });
  finishJob(job, exportRepoArchives({ slugs, onProgress: (p) => { job.progress = p; } }));
  res.status(202).json({ job_id: job.id, state: job.state });
});

router.get('/repos/export/:id', requireAuth, requirePlatformAdmin, (req, res) => {
  const job = backupJobs.get(req.params.id);
  if (!job || job.kind !== 'repo-export') return res.status(404).json({ error: { code: 'NO_SUCH_JOB', message: 'Unknown export job' } });
  res.json({ job_id: job.id, state: job.state, started_at: job.started_at, finished_at: job.finished_at || null, progress: job.progress, result: job.result, error: job.error });
});

// Restore ONE repo. `slug` is required and must match the archive, so an
// archive cannot be restored over a different app by mistake.
router.post('/repos/import', requireAuth, requirePlatformAdmin, async (req, res) => {
  const { importRepoArchive } = await import('../services/repoArchive.js');
  const { SLUG_RE } = await import('../services/backupFiles.js');
  const { path, slug } = req.body || {};
  if (typeof slug !== 'string' || !SLUG_RE.test(slug)) {
    return res.status(400).json({ error: { code: 'VALIDATION', message: 'slug required (the app whose repository this archive restores)' } });
  }
  try {
    res.json(await importRepoArchive(path, { slug }));
  } catch (e) {
    res.status(e.status || 400).json({ error: { code: 'IMPORT_FAILED', message: e.message } });
  }
});

router.get('/repos/verify', requireAuth, requirePlatformAdmin, async (req, res) => {
  const { verifyRepoSet } = await import('../services/repoArchive.js');
  try {
    res.json(await verifyRepoSet());
  } catch (e) {
    res.status(400).json({ error: { code: 'VERIFY_FAILED', message: e.message } });
  }
});

// ── Offline image archive (v2.72.0) — platform_admin only ──────────────
//
// The config zip above restores configuration and data. It does NOT contain the
// container images, and a restore that re-pulls them fails outright when the
// publisher has removed the image — bitnami/* 404 since their registry change,
// and medusajs/medusa, vendureio/vendure and crater/crater 404 today. These
// routes save the bytes the live deployments actually ran.
//
// The archive is 5-30 GB on a real box, so nothing here streams image bytes
// through Express: the export writes a file with `docker save -o` and answers
// with its path, and the import reads a path on the host. Copy the file with
// scp/rsync, which is the right tool for that size; a 30 GB browser download
// through Caddy is not.

// In-flight exports. Opaque ids (never Date.now() or a counter) and the job
// is looked up only by a platform admin who was handed the id.
const imageExportJobs = new Map();

router.get('/images/plan', requireAuth, requirePlatformAdmin, async (req, res) => {
  const { planImageArchive } = await import('../services/imageArchive.js');
  try {
    res.json(await planImageArchive(req.query.scope || 'live'));
  } catch (e) {
    res.status(400).json({ error: { code: 'PLAN_FAILED', message: e.message } });
  }
});

// Starts the save and returns immediately. A 30 GB `docker save` outlives any
// sane HTTP timeout, so the response is a job id rather than a result; poll
// GET /images/export/:id, whose progress is the destination file's size on disk
// — a real measurement, not a guess from the writer.
router.post('/images/export', requireAuth, requirePlatformAdmin, async (req, res) => {
  const { planImageArchive, exportImageArchive } = await import('../services/imageArchive.js');
  const scope = (req.body || {}).scope || 'live';
  let plan;
  try {
    plan = await planImageArchive(scope);
  } catch (e) {
    return res.status(400).json({ error: { code: 'PLAN_FAILED', message: e.message } });
  }

  const { randomBytes } = await import('crypto');
  const { archiveFileName, archiveDir } = await import('../services/imageArchive.js');
  const { join } = await import('path');
  const id = randomBytes(16).toString('base64url');
  // One timestamp for the whole job. The filename carries a date, so deriving
  // it twice would name two different files either side of a UTC midnight and
  // the progress poll would stat one that is never written.
  const at = new Date();
  const destPath = join(archiveDir(), archiveFileName(plan.fingerprint, at));
  const job = { id, scope, state: 'running', started_at: at.toISOString(), dest_path: destPath, plan, result: null, error: null };
  imageExportJobs.set(id, job);

  exportImageArchive({ scope, at, force: !!(req.body || {}).force })
    .then((r) => { job.result = r; job.state = 'done'; job.finished_at = new Date().toISOString(); })
    .catch((e) => { job.error = e.message; job.state = 'failed'; job.finished_at = new Date().toISOString(); });

  res.status(202).json({
    job_id: id, state: 'running', scope,
    estimated_bytes: plan.estimated_bytes, required_bytes: plan.required_bytes, free_bytes: plan.free_bytes,
    images: plan.included, missing: plan.missing.length, fingerprint: plan.fingerprint,
    expected_path: destPath,
  });
});

router.get('/images/export/:id', requireAuth, requirePlatformAdmin, async (req, res) => {
  const job = imageExportJobs.get(req.params.id);
  if (!job) return res.status(404).json({ error: { code: 'NO_SUCH_JOB', message: 'Unknown export job' } });
  // Progress is the destination file's real size, not a number the writer
  // reports about itself — `docker save -o` writes the file directly and this
  // process never sees a byte of it.
  let bytesWritten = null;
  if (job.state === 'running') {
    const { statSync } = await import('fs');
    try { bytesWritten = statSync(job.dest_path).size; } catch (_) { bytesWritten = 0; }
  }
  res.json({
    job_id: job.id, state: job.state, scope: job.scope, path: job.dest_path,
    started_at: job.started_at, finished_at: job.finished_at || null,
    estimated_bytes: job.plan.estimated_bytes,
    bytes_written: bytesWritten,
    result: job.result, error: job.error,
  });
});

// Load an archive that is already on this host. Takes a PATH, not an upload:
// multer's memoryStorage would put the whole archive in this process's heap,
// which is the exact failure the separate artifact exists to avoid. The path is
// confined to the backups directory so an admin cannot make the daemon read an
// arbitrary file through this route.
// Loading images puts code on this host that the next start of an app runs,
// so it takes the platform_archive step-up (a fresh session, or an API key
// holding a grant) and is audited before and after.
router.post('/images/import', requireAuth, requirePlatformAdmin, requireStepUp('platform_archive'), async (req, res) => {
  const { importImageArchive, archiveDir, verifyImageSet } = await import('../services/imageArchive.js');
  const { resolve, join, basename } = await import('path');
  const raw = String((req.body || {}).path || '').trim();
  if (!raw) return res.status(400).json({ error: { code: 'VALIDATION', message: 'path required (the .tar on this host)' } });

  const dir = resolve(archiveDir());
  const abs = resolve(raw.includes('/') ? raw : join(dir, raw));
  if (abs !== dir && !abs.startsWith(dir + '/')) {
    return res.status(400).json({
      error: { code: 'VALIDATION', message: `archive must be inside ${dir} (got ${basename(abs)} elsewhere)` },
    });
  }
  const who = archiveActor(req);
  const audit = { ip: archiveIp(req), via: req.auth_kind || null, file: basename(abs) };
  logAudit(who.id, null, 'images-import-started', audit);
  try {
    const loadResult = await importImageArchive(abs);
    const verification = await verifyImageSet('live');
    logAudit(who.id, null, 'images-import', {
      ...audit, loaded: loadResult.loaded.length, unnamed: loadResult.unnamed.length, fingerprint: loadResult.fingerprint,
      expected_fingerprint: verification.expected_fingerprint, present_fingerprint: verification.present_fingerprint,
    });
    res.json({
      ...loadResult,
      verification: {
        checked: verification.checked,
        restorable: verification.restorable,
        unrestorable: verification.unrestorable,
        expected_fingerprint: verification.expected_fingerprint,
        present_fingerprint: verification.present_fingerprint,
        matched: verification.expected_fingerprint === verification.present_fingerprint,
      },
    });
  } catch (e) {
    logAudit(who.id, null, 'images-import-failed', { ...audit, error: e.message });
    res.status(400).json({ error: { code: 'IMPORT_FAILED', message: e.message } });
  }
});

// Does this host hold what the restored DB says is running? The pair check.
router.get('/images/verify', requireAuth, requirePlatformAdmin, async (req, res) => {
  const { verifyImageSet } = await import('../services/imageArchive.js');
  try {
    const v = await verifyImageSet(req.query.scope || 'live');
    res.json({ ...v, matched: v.expected_fingerprint === v.present_fingerprint });
  } catch (e) {
    res.status(400).json({ error: { code: 'VERIFY_FAILED', message: e.message } });
  }
});

// ── Scheduled off-site (S3) backup config — platform_admin only (v2.21.9) ──
//
// v2.79.0: the payload carries `off_site` beside the raw config. The fields
// were always enough to WORK OUT that nothing is being uploaded — bucket empty,
// last_run null — and the dashboard rendered neither, so the honest state was
// derivable and invisible. It is now a sentence the API states, so the SPA
// renders the same words the MCP status tool returns instead of composing its
// own. The existing flat fields are untouched: they are what the Settings form
// binds to.
router.get('/backup/s3', requireAuth, requirePlatformAdmin, async (_req, res) => {
  const { getBackupConfig, offSiteState } = await import('../services/backupScheduler.js');
  // Managed-database coverage is on GET /backup/local (which Settings → Backup
  // also loads), not here: this payload is pinned to the form's fields plus
  // off_site by test/backup-honesty.test.js.
  res.json({ ...getBackupConfig(), off_site: offSiteState() });
});

router.put('/backup/s3', requireAuth, requirePlatformAdmin, async (req, res) => {
  const { setBackupConfig, offSiteState } = await import('../services/backupScheduler.js');
  const cfg = setBackupConfig(req.body || {}, req.user.id);
  res.json({ ...cfg, off_site: offSiteState() });
});

router.post('/backup/s3/run', requireAuth, requirePlatformAdmin, async (_req, res) => {
  const { runS3Backup } = await import('../services/backupScheduler.js');
  // 402 PRO_REQUIRED without a licence (v2.187.0), not the 200 { ok: false }
  // of a failed upload: nothing was attempted.
  (await import('../services/backupLicence.js')).assertBackupsLicensed();
  try {
    const r = await runS3Backup();
    res.json({ ok: true, ...r });
  } catch (e) {
    res.json({ ok: false, error: e.message });
  }
});

// Test connection: PUT + GET + DELETE a probe object, with the saved config or
// unsaved form values in the body (a blank secret keeps the stored one).
router.post('/backup/s3/test', requireAuth, requirePlatformAdmin, async (req, res) => {
  const { testS3Connection } = await import('../services/backupScheduler.js');
  const b = req.body || {};
  const overrides = {};
  for (const k of ['bucket', 'region', 'prefix', 'endpoint', 'access_key_id', 'secret_access_key', 'sse', 'sse_kms_key_id']) {
    if (typeof b[k] === 'string') overrides[k] = b[k];
  }
  res.json(await testS3Connection(overrides));
});

router.get('/backup/s3/backups', requireAuth, requirePlatformAdmin, async (_req, res) => {
  const { listS3Backups } = await import('../services/backupScheduler.js');
  try {
    res.json(await listS3Backups());
  } catch (e) {
    res.status(e.status || 502).json({ error: { code: 'S3_LIST_FAILED', message: e.message } });
  }
});

router.get('/backup/s3/backups/:id', requireAuth, requirePlatformAdmin, async (req, res) => {
  const { getS3BackupManifest } = await import('../services/backupScheduler.js');
  try {
    res.json(await getS3BackupManifest(req.params.id));
  } catch (e) {
    res.status(e.status || 502).json({ error: { code: 'S3_MANIFEST_FAILED', message: e.message } });
  }
});

// Browser download of ONE artifact: fetched to a private temp dir, verified
// against the manifest (and decrypted), then streamed and deleted.
router.get('/backup/s3/backups/:id/download', requireAuth, requirePlatformAdmin, async (req, res) => {
  const { fetchS3Backup } = await import('../services/backupScheduler.js');
  const { newWorkDir } = await import('../services/backupFiles.js');
  const { logAudit } = await import('../middleware/audit.js');
  const { createReadStream } = await import('fs');
  const { rm } = await import('fs/promises');
  const artifact = typeof req.query.artifact === 'string' ? req.query.artifact : null;
  const work = await newWorkDir('s3-download');
  const cleanup = () => rm(work, { recursive: true, force: true }).catch(() => {});
  let f;
  try {
    const r = await fetchS3Backup(req.params.id, work, { only: artifact ? [artifact] : null });
    f = artifact ? r.files[0] : r.files.find((x) => x.kind === 'data');
    if (!f) throw Object.assign(new Error('This backup has no data archive'), { status: 404 });
  } catch (e) {
    await cleanup();
    return res.status(e.status || 502).json({ error: { code: 'S3_DOWNLOAD_FAILED', message: e.message } });
  }
  logAudit(req.user.id, null, 'backup-s3-download', { backup: req.params.id, artifact: f.local_file, verified: f.verified });
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('Content-Disposition', `attachment; filename="${f.local_file}"`);
  res.setHeader('X-AppCrane-Verified', f.verified ? 'sha256' : 'none');
  const stream = createReadStream(f.path);
  res.on('close', () => { stream.destroy(); cleanup(); });
  stream.pipe(res);
});

// Fetch every artifact of a backup into DATA_DIR/backups, verified, so the
// existing restore routes (/config/import, /repos/import,
// /backup/restore-database) can take them by name.
router.post('/backup/s3/backups/:id/fetch', requireAuth, requirePlatformAdmin, async (req, res) => {
  const { fetchS3Backup } = await import('../services/backupScheduler.js');
  const { backupsDir } = await import('../services/backupFiles.js');
  const { logAudit } = await import('../middleware/audit.js');
  try {
    const r = await fetchS3Backup(req.params.id, backupsDir());
    logAudit(req.user.id, null, 'backup-s3-fetch', { backup: req.params.id, files: r.files.length });
    res.json({ ok: true, set: r.set, files: r.files.map(({ path: _p, ...f }) => f) });
  } catch (e) {
    res.status(e.status || 502).json({ error: { code: 'S3_FETCH_FAILED', message: e.message } });
  }
});

// One-step restore: fetch + verify, then the same importers as /config/import
// and /repos/import. Destructive, so the body must repeat the backup id.
router.post('/backup/s3/backups/:id/restore', ...archiveGate, async (req, res) => {
  const { restoreS3Backup } = await import('../services/backupScheduler.js');
  const who = archiveActor(req);
  const ip = archiveIp(req);
  const body = req.body || {};
  if (body.confirm !== req.params.id) {
    return res.status(400).json({ error: { code: 'CONFIRM_REQUIRED', message: 'Type the backup id into confirm to restore it' } });
  }
  if (!confirmMatches(body.instance)) {
    logAudit(who.id, null, 'backup-s3-restore-refused', { ip, backup: req.params.id, reason: 'instance', instance: typeof body.instance === 'string' ? body.instance.slice(0, 200) : null });
    return res.status(400).json({ error: { code: 'CONFIRM_REQUIRED', message: `Type this instance's name (${instanceName()}) into instance to restore a backup over it`, instance: instanceName() } });
  }
  const base = { ip, backup: req.params.id, actor: { id: who.id, name: who.name || null, email: who.email || null } };
  const keyBefore = liveKeyFingerprint();
  logAudit(who.id, null, 'backup-s3-restore-started', { ...base, encryption_key: keyBefore });
  let r;
  try {
    r = await restoreS3Backup(req.params.id);
  } catch (e) {
    logAudit(who.id, null, 'backup-s3-restore-failed', { ...base, error: e.message });
    return res.status(e.status || 400).json({ error: { code: 'S3_RESTORE_FAILED', message: e.message } });
  }
  const outcome = {
    ...base, env_replaced: !!r.data?.envRestored, ...keyAuditFields(keyBefore, liveKeyFingerprint()),
    files: (r.files || []).map((f) => ({ kind: f.kind, slug: f.slug || null, name: f.name || null, bytes: f.bytes ?? null, verified: !!f.verified })),
    repos_restored: r.repos.restored.length, repos_failed: r.repos.failed.length,
  };
  logAudit(who.id, null, 'backup-s3-restore', outcome);
  const recorded = recordInRestoredDb('backup-s3-restore', { ...outcome, instance: instanceName() });
  res.json({ message: 'Backup restored. The server will restart now to load the restored database.', ...r, audit_in_restored_db: recorded });
  if (!process.env.APPCRANE_NO_RESTART_AFTER_IMPORT) setTimeout(() => process.exit(0), 1200);
});

// ── Scheduled LOCAL backup — platform_admin only (v2.79.0) ─────────────────
//
// On by default, unlike the off-site schedule, which is a no-op until someone
// enters credentials. Same gate as the off-site config: a local archive holds
// the ENCRYPTION_KEY and every encrypted secret, so listing and triggering it
// is not an app-owner operation.
router.get('/backup/local', requireAuth, requirePlatformAdmin, async (_req, res) => {
  const { getLocalBackupConfig, listLocalBackups } = await import('../services/localBackup.js');
  const { offSiteState } = await import('../services/backupScheduler.js');
  const { managedDbBackupCoverage } = await import('../services/managedDbBackup.js');
  res.json({ ...getLocalBackupConfig(), archives: await listLocalBackups(), off_site: offSiteState(), managed_databases: managedDbBackupCoverage() });
});

router.put('/backup/local', requireAuth, requirePlatformAdmin, async (req, res) => {
  const { setLocalBackupConfig, listLocalBackups } = await import('../services/localBackup.js');
  const { offSiteState } = await import('../services/backupScheduler.js');
  const cfg = setLocalBackupConfig(req.body || {}, req.user.id);
  res.json({ ...cfg, archives: await listLocalBackups(), off_site: offSiteState() });
});

router.post('/backup/local/run', requireAuth, requirePlatformAdmin, async (_req, res) => {
  const { runLocalBackup, listLocalBackups } = await import('../services/localBackup.js');
  (await import('../services/backupLicence.js')).assertBackupsLicensed();
  try {
    const r = await runLocalBackup();
    res.json({ ok: true, ...r, archives: await listLocalBackups() });
  } catch (e) {
    res.json({ ok: false, error: e.message });
  }
});

// ── Backup recovery key — platform_admin, dashboard session, step-up (v2.145.0)
//
// Platform backups no longer carry ENCRYPTION_KEY (backupKeySeparation.js), so
// the key has to be kept somewhere else, and this is how a person takes it.
// Only an interactive dashboard session can: no API key, MCP key or agent
// reads the key that decrypts every secret on the platform. The session must
// have authenticated within the step-up window, and every read is audited.
router.get('/backup/recovery-key', requireAuth, requirePlatformAdmin, async (_req, res) => {
  const { recoveryKeyStatus } = await import('../services/recoveryKey.js');
  res.json(recoveryKeyStatus());
});

function recoveryKeyStepUp(req, res, next) {
  if (req.auth_kind !== 'session') {
    return res.status(403).json({ error: { code: 'SESSION_REQUIRED', message: 'The recovery key can only be downloaded from a signed-in dashboard session, not with an API key, MCP key or agent.' } });
  }
  const db = getDb();
  const err = stepUpRefusal(db, ctxFromReq(req), 'security_settings');
  if (err) err.message = `Confirm it's you: to download the backup recovery key you need to have signed in within the last ${windowMinutes(db)} minutes.`;
  return next(err || undefined);
}

router.post('/backup/recovery-key', requireAuth, requirePlatformAdmin, recoveryKeyStepUp, async (req, res) => {
  const { issueRecoveryKey } = await import('../services/recoveryKey.js');
  let r;
  try {
    r = issueRecoveryKey(req.user.id);
  } catch (e) {
    return res.status(e.status || 500).json({ error: { code: e.code || 'RECOVERY_KEY_FAILED', message: e.message } });
  }
  logAudit(req.user.id, null, 'backup-recovery-key-download', { fingerprint: r.fingerprint.slice(0, 16) });
  res.setHeader('Cache-Control', 'no-store');
  res.json(r);
});

// ── Managed databases in backups (v2.102.0) ────────────────────────────────
//
// Restore ONE app's managed database from a whole-system export archive (the
// on-demand export, a local archive or a downloaded off-site copy placed in
// DATA_DIR/backups). Platform admin only: the archive holds every app's
// database, and choosing one to load into a live app is not an app owner's
// operation — app owners restore their own databases from per-app backups.
// The archive member is derived from the TARGET app's own row
// (managedDbBackup.restoreFromExport), so this cannot load app Y's dump into
// app X whatever the body says.
let restoreDbOps = null;
export function __setRestoreDbOpsForTests(ops) { restoreDbOps = ops; }

// Production needs the platform_archive step-up: a fresh dashboard session,
// or an API key holding a grant its person made from one. A sandbox restore
// keeps the admin key alone.
const productionRestoreStepUp = (req, res, next) => ((req.body || {}).env === 'production' ? requireStepUp('platform_archive')(req, res, next) : next());

router.post('/backup/restore-database', requireAuth, requirePlatformAdmin, productionRestoreStepUp, async (req, res) => {
  const { confineToBackups } = await import('../services/backupFiles.js');
  const { localBackupsDir } = await import('../services/localBackup.js');
  const { restoreFromExport } = await import('../services/managedDbBackup.js');
  const { logAudit } = await import('../middleware/audit.js');
  const { join } = await import('path');
  const { archive, app: slug, env, engine } = req.body || {};
  if (!['postgres', 'mariadb', 'mongo', 'redis'].includes(engine)) {
    return res.status(400).json({ error: { code: 'VALIDATION', message: 'engine must be postgres, mariadb, mongo or redis' } });
  }
  const app = getDb().prepare('SELECT id, slug FROM apps WHERE slug = ?').get(String(slug || ''));
  if (!app) return res.status(404).json({ error: { code: 'NOT_FOUND', message: 'No such app' } });
  let abs;
  try {
    abs = await confineToBackups(archive);
  } catch (e) {
    // A bare name may also be a local nightly archive (DATA_DIR/backups/local).
    if (e.status !== 404 || String(archive || '').includes('/')) {
      return res.status(e.status || 400).json({ error: { code: 'VALIDATION', message: e.message } });
    }
    try { abs = await confineToBackups(join(localBackupsDir(), String(archive))); } catch (e2) {
      return res.status(e2.status || 400).json({ error: { code: 'VALIDATION', message: e2.message } });
    }
  }
  const { runWithAppStopped, envsForRestore, describeSteps } = await import('../services/managedDbRestoreGuard.js');
  const { SANDBOX_TENANT } = await import('../services/sandboxDb.js');
  const keepRunning = (req.body || {}).keep_running === true;
  const envs = ['production', 'sandbox'].includes(env)
    ? envsForRestore(app.id, { tenants: [env === 'sandbox' ? SANDBOX_TENANT : ''] })
    : [];
  try {
    const run = await runWithAppStopped({ app, envs, keepRunning },
      () => restoreFromExport({ archivePath: abs, appId: app.id, env, engine }, { ops: restoreDbOps }));
    const r = run.result;
    logAudit(req.user.id, app.id, 'managed-db-restore', { engine, env, via: req.auth_kind || null, archive: String(archive).split('/').pop(), db_name: r.db_name, envs, keep_running: keepRunning, steps: run.steps });
    const message = `Restored the ${engine} database of ${app.slug} (${env}) from ${String(archive).split('/').pop()}`;
    if (run.startFailures.length) {
      return res.status(500).json({ error: { code: 'APP_START_FAILED', message: `${message}, but the app (${run.startFailures.map((f) => `${f.env}: ${f.error}`).join('; ')}) did not start again. Start it from the app page or redeploy.` }, steps: run.steps, ...r });
    }
    res.json({ ok: true, message: `${message} (${describeSteps(run.steps)})`, steps: run.steps, ...r });
  } catch (e) {
    if (e.restoreSteps) logAudit(req.user.id, app.id, 'managed-db-restore-failed', { engine, env, envs, keep_running: keepRunning, steps: e.restoreSteps });
    const notStarted = (e.startFailures || []).map((f) => f.env);
    res.status(e.status || 500).json({
      error: { code: e.code || 'RESTORE_FAILED', message: e.message + (notStarted.length ? ` The app (${notStarted.join(', ')}) also did not start again; start it from the app page or redeploy.` : '') },
      ...(e.restoreSteps ? { steps: e.restoreSteps } : {}),
    });
  }
});

// Restore a data archive. Two ways in:
//   - multipart upload (field `file`, the Settings page): streamed to a private
//     file under DATA_DIR/backups by multer's diskStorage, imported, deleted.
//   - JSON { path }: an archive already in DATA_DIR/backups (scp'd there),
//     confined to that directory.
//
// v2.74.0: the 200 MB cap is gone. It existed because the upload was held in
// memory; it now goes to disk, so the limit that matters is disk. The upload
// is refused up front when Content-Length exceeds free space minus a reserve,
// and multer's fileSize is set to that same figure so a request that lies
// about its length (or is chunked) is cut off before it fills the disk.
export const UPLOAD_DISK_RESERVE = 1024 * 1024 * 1024;

// The confirm (this instance's name, GET /config/instance) is read from the
// query string, or the JSON body, before any upload is read.
router.post('/config/import', ...archiveGate, async (req, res) => {
  const { importDataArchive } = await import('../services/configBackup.js');
  const { ensureBackupsDir, freeBytes, confineToBackups } = await import('../services/backupFiles.js');
  const { rm } = await import('fs/promises');
  const restoreEnv = req.query.restore_env !== '0' && (req.body || {}).restore_env !== false;
  const who = archiveActor(req);
  const ip = archiveIp(req);
  const confirm = typeof req.query.confirm === 'string' ? req.query.confirm : (req.body || {}).confirm;
  if (!confirmMatches(confirm)) {
    logAudit(who.id, null, 'config-import-refused', { ip, reason: 'confirm', confirm: typeof confirm === 'string' ? confirm.slice(0, 200) : null });
    return res.status(400).json({ error: { code: 'CONFIRM_REQUIRED', message: `Type this instance's name (${instanceName()}) into confirm to import a backup over it`, instance: instanceName() } });
  }

  // The uploaded copy is removed BEFORE answering, so a client that sees the
  // response never sees a key-bearing temp file still on disk.
  const runImport = async (path, cleanup) => {
    let result;
    let error;
    const base = { ip, restore_env: restoreEnv, recovery_key_supplied: !!(req.body || {}).encryption_key, actor: { id: who.id, name: who.name || null, email: who.email || null } };
    let sha256 = null;
    try { sha256 = await sha256File(path); } catch (_) {}
    const keyBefore = liveKeyFingerprint();
    logAudit(who.id, null, 'config-import-started', { ...base, sha256, encryption_key: keyBefore });
    try {
      // A platform backup written without its key (v2.145.0) takes the
      // recovery key here: a JSON field or a multipart text field. Never logged.
      result = await importDataArchive(path, { restoreEnv, encryptionKey: (req.body || {}).encryption_key });
    } catch (e) {
      error = e;
    }
    if (cleanup) await rm(path, { force: true }).catch(() => {});
    if (error) {
      logAudit(who.id, null, 'config-import-failed', { ...base, sha256, error: error.message });
      return res.status(error.status || 400).json({ error: { code: 'IMPORT_FAILED', message: error.message } });
    }
    const keyAfter = liveKeyFingerprint();
    const outcome = {
      ...base, sha256, env_replaced: !!result.envRestored,
      ...keyAuditFields(keyBefore, keyAfter),
      pre_import_dir: result.preImportDir ? result.preImportDir.split('/').pop() : null,
    };
    logAudit(who.id, null, 'config-import', outcome);
    const recorded = recordInRestoredDb('config-import', { ...outcome, instance: instanceName() });
    res.json({ message: 'Backup imported. The server will restart now to load the restored database.', ...result, audit_in_restored_db: recorded });
    // better-sqlite3 holds the old DB open; restart so the imported one
    // takes effect. systemd brings the process back up. Delay so the
    // response flushes first.
    if (!process.env.APPCRANE_NO_RESTART_AFTER_IMPORT) setTimeout(() => process.exit(0), 1200);
  };

  if (!req.is('multipart/form-data')) {
    let abs;
    try { abs = await confineToBackups((req.body || {}).path); } catch (e) {
      return res.status(e.status || 400).json({ error: { code: 'VALIDATION', message: e.message } });
    }
    return runImport(abs, false);
  }

  const dir = await ensureBackupsDir();
  const free = freeBytes(dir);
  const allowed = free === null ? Infinity : Math.max(0, free - UPLOAD_DISK_RESERVE);
  const declared = Number(req.headers['content-length']);
  if (Number.isFinite(declared) && declared > allowed) {
    return res.status(507).json({ error: { code: 'INSUFFICIENT_STORAGE', message: `Upload of ${declared} bytes does not fit: ${free} bytes free in ${dir}, ${UPLOAD_DISK_RESERVE} kept in reserve.` } });
  }
  const multer = (await import('multer')).default;
  const { randomBytes } = await import('crypto');
  const storage = multer.diskStorage({
    destination: (_r, _f, cb) => cb(null, dir),
    filename: (_r, _f, cb) => cb(null, `.upload-${randomBytes(12).toString('hex')}.part`),
  });
  const upload = multer({ storage, limits: { fileSize: Number.isFinite(allowed) ? allowed : undefined, files: 1 } }).single('file');
  upload(req, res, async (err) => {
    if (err) {
      if (req.file?.path) await rm(req.file.path, { force: true }).catch(() => {});
      return res.status(err.code === 'LIMIT_FILE_SIZE' ? 507 : 400).json({ error: { code: 'UPLOAD_ERROR', message: err.message } });
    }
    if (!req.file) return res.status(400).json({ error: { code: 'NO_FILE', message: 'No backup file uploaded (field name: file)' } });
    return runImport(req.file.path, true);
  });
});

/**
 * GET /api/settings/embed/config — same-site iframe embedding policy (v2.25.0).
 * Apps are embeddable by any host under the platform's own registrable domain
 * unless this is turned off. Platform-admin only.
 */
router.get('/embed/config', requireAuth, requirePlatformAdmin, (req, res) => {
  const db = getDb();
  const get = (k) => db.prepare('SELECT value FROM settings WHERE key = ?').get(k)?.value;
  res.json({
    enabled: (get('platform_embed_same_site') ?? 'on') !== 'off',
    domain_override: get('platform_embed_domain') || '',
    derived_domain: platformRegistrableDomain() || '',
    effective: platformEmbedAncestors(db) || '',
  });
});

/**
 * PUT /api/settings/embed/config  { enabled, domain_override } — platform-admin.
 * Reloads Caddy so the change lands on the live per-app frame-ancestors blocks.
 */
router.put('/embed/config', requireAuth, requirePlatformAdmin, async (req, res) => {
  const db = getDb();
  const { enabled, domain_override } = req.body || {};
  const upsert = db.prepare(
    `INSERT INTO settings (key, value, updated_by, updated_at) VALUES (?, ?, ?, datetime('now'))
     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = datetime('now')`
  );
  if (enabled !== undefined) upsert.run('platform_embed_same_site', enabled ? 'on' : 'off', req.user.id);
  if (domain_override !== undefined) {
    const d = String(domain_override || '').trim().toLowerCase();
    if (d && !/^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/.test(d)) {
      return res.status(400).json({ error: { code: 'VALIDATION', message: 'domain_override must be a bare hostname like example.com' } });
    }
    upsert.run('platform_embed_domain', d, req.user.id);
  }
  await reloadCaddy().catch(() => {});
  res.json({ ok: true, effective: platformEmbedAncestors(db) || '' });
});

/**
 * GET/PUT /api/settings/edge/brotli { enabled } — platform-admin. Whether Caddy
 * refuses request bodies sent with Content-Encoding: br to hosted apps
 * (CVE-2026-111497). On unless turned off; PUT reloads Caddy.
 */
router.get('/edge/brotli', requireAuth, requirePlatformAdmin, (req, res) => {
  res.json({ enabled: brotliGuardEnabled(getDb()) });
});

router.put('/edge/brotli', requireAuth, requirePlatformAdmin, async (req, res) => {
  const { enabled } = req.body || {};
  if (typeof enabled !== 'boolean') {
    return res.status(400).json({ error: { code: 'VALIDATION', message: 'enabled must be true or false' } });
  }
  getDb().prepare(
    `INSERT INTO settings (key, value, updated_by, updated_at) VALUES (?, ?, ?, datetime('now'))
     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = datetime('now')`
  ).run(BROTLI_GUARD_KEY, enabled ? 'on' : 'off', req.user.id);
  const { logAudit } = await import('../middleware/audit.js');
  logAudit(req.user.id, null, 'edge-brotli-guard', { enabled });
  await reloadCaddy().catch(() => {});
  res.json({ ok: true, enabled });
});

// ── Per-app origins (services/appOrigin.js) ────────────────────────────
//
// app_isolation_domain puts every app on its own host under that domain
// (<slug>.<domain>, <slug>-sandbox.<domain>); empty = off. The two TLS keys
// name a wildcard certificate and key for it; both or neither (neither =
// Caddy on-demand TLS). Written only here, never through PUT /:key, so the
// checks below cannot be skipped.
const ISOLATION_KEYS = ['app_isolation_domain', 'app_isolation_tls_cert_file', 'app_isolation_tls_key_file'];

function isolationSettings(db) {
  const get = (k) => db.prepare('SELECT value FROM settings WHERE key = ?').get(k)?.value || '';
  return {
    domain: get('app_isolation_domain'),
    tls_cert_file: get('app_isolation_tls_cert_file'),
    tls_key_file: get('app_isolation_tls_key_file'),
    enabled: isolationEnabled(db),
  };
}

function registrableDomain(host) {
  try { return psl.parse(host)?.domain || null; } catch (_) { return null; }
}

// Apps open inside the dashboard's frame (its app tabs). A browser treats a
// frame on another site as third-party and blocks its cookies, so the app's
// sign-in cookie would never be sent there.
function isolationWarning(domain) {
  if (!domain) return null;
  const crane = (process.env.CRANE_DOMAIN || '').trim().toLowerCase();
  const a = registrableDomain(domain);
  if (a && a === platformRegistrableDomain()) return null;
  return `${domain} is not under the same registrable domain as the platform host (${crane}). `
    + "Apps opened inside the dashboard's frame lose their sign-in there, because browsers block "
    + 'third-party cookies. Opened in their own tab they work. Use a domain under the platform\'s own '
    + 'registrable domain to avoid this.';
}

function readableFile(label, path) {
  try {
    if (!statSync(path).isFile()) throw new Error('not a file');
    accessSync(path, fsConstants.R_OK);
  } catch (_) {
    return `${label} ${path} does not exist or is not a readable file`;
  }
  return null;
}

router.get('/isolation', requireAuth, requirePlatformAdmin, (req, res) => {
  const db = getDb();
  const cur = isolationSettings(db);
  res.json({ ...cur, warning: cur.enabled ? isolationWarning(cur.domain) : null });
});

/**
 * PUT /api/settings/isolation { domain?, tls_cert_file?, tls_key_file? } —
 * platform-admin. An omitted field keeps its value; '' clears it. Reloads
 * Caddy after the response (the routing of every app changes) and audits.
 */
router.put('/isolation', requireAuth, requirePlatformAdmin, requireStepUp('security_settings'), async (req, res) => {
  const db = getDb();
  const body = req.body || {};
  const before = isolationSettings(db);
  const bad = (message) => res.status(400).json({ error: { code: 'VALIDATION', message } });
  for (const f of ['domain', 'tls_cert_file', 'tls_key_file']) {
    if (body[f] !== undefined && body[f] !== null && typeof body[f] !== 'string') return bad(`${f} must be a string`);
  }

  let domain = before.domain;
  if (body.domain !== undefined) {
    const raw = String(body.domain || '').trim();
    if (!raw) domain = '';
    else {
      domain = normalizeDomain(raw);
      if (!domain) return bad('domain must be a bare hostname like apps.example.com');
    }
  }
  const crane = (process.env.CRANE_DOMAIN || '').trim().toLowerCase().replace(/\.$/, '');
  if (domain) {
    if (!crane) return bad('CRANE_DOMAIN is not set, so there is no platform host to sign in on. Set it before turning on per-app origins.');
  }
  const cert = body.tls_cert_file !== undefined ? String(body.tls_cert_file || '').trim() : before.tls_cert_file;
  const key = body.tls_key_file !== undefined ? String(body.tls_key_file || '').trim() : before.tls_key_file;
  if (!!cert !== !!key) return bad('Set both tls_cert_file and tls_key_file, or neither (neither = on-demand TLS)');
  if (cert) {
    const why = readableFile('tls_cert_file', cert) || readableFile('tls_key_file', key);
    if (why) return bad(why);
  }

  const upsert = db.prepare(
    `INSERT INTO settings (key, value, updated_by, updated_at) VALUES (?, ?, ?, datetime('now'))
     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = datetime('now')`
  );
  const PLATFORM_IS_APP_HOST = 'PLATFORM_IS_APP_HOST';
  try {
    db.transaction(() => {
      upsert.run('app_isolation_domain', domain, req.user.id);
      upsert.run('app_isolation_tls_cert_file', cert, req.user.id);
      upsert.run('app_isolation_tls_key_file', key, req.user.id);
      // The platform host must never read as an app host (e.g. crane.example.com
      // under domain example.com would be the app "crane"). Checked against the
      // stored value with the same parser routing uses, then rolled back.
      if (domain && parseAppHost(db, crane)) throw new Error(PLATFORM_IS_APP_HOST);
    })();
  } catch (e) {
    if (e.message !== PLATFORM_IS_APP_HOST) throw e;
    return bad(`The platform host ${crane} would itself be an app host under ${domain}. Use a domain the platform host is not directly under, such as apps.<platform domain>.`);
  }

  const after = isolationSettings(db);
  const changed = before.domain !== after.domain
    || before.tls_cert_file !== after.tls_cert_file || before.tls_key_file !== after.tls_key_file;
  if (changed) {
    const strip = ({ enabled, ...rest }) => rest;
    const { logAudit } = await import('../middleware/audit.js');
    logAudit(req.user.id, null, 'app-isolation-change', { from: strip(before), to: strip(after) });
    // After the response: the reload can escalate to restarting Caddy, which
    // would cut this very connection (see reloadCaddyAfterResponse in apps.js).
    res.once('finish', () => {
      reloadCaddy()
        .then(r => { if (r && r.success === false) log.warn(`Caddy reload after isolation change failed: ${r.error}`); })
        .catch(e => log.warn(`Caddy reload after isolation change: ${e.message}`));
    });
  }
  res.json({ ok: true, ...after, warning: after.enabled ? isolationWarning(after.domain) : null });
});

/**
 * GET /api/settings/:key - Single setting, gated by its classified visibility
 * (PUBLIC / AUTHED / ADMIN, defaulting to ADMIN). See settingsVisibility.js.
 *
 * The SENSITIVE_KEYS check runs AFTER the gate so an anonymous caller gets a
 * plain 401 rather than a 403 that confirms the key names a stored secret.
 */
router.get('/:key', requireSettingVisibility, (req, res) => {
  if (SENSITIVE_KEYS.has(req.params.key)) {
    return res.status(403).json({ error: { code: 'FORBIDDEN', message: 'Access to this setting is restricted' } });
  }
  const db = getDb();
  const row = db.prepare('SELECT value, updated_at FROM settings WHERE key = ?').get(req.params.key);
  res.json({ key: req.params.key, value: row ? row.value : null, updated_at: row?.updated_at || null });
});

/**
 * PUT /api/settings/:key - Upsert a setting (admin only)
 */
router.put('/:key', requireAuth, requirePlatformAdmin, (req, res) => {
  const { value } = req.body;
  if (value === undefined) return res.status(400).json({ error: { code: 'VALIDATION', message: 'value required' } });
  // The MariaDB encryption state and key are written ONLY through
  // /api/managed-db/encryption. Overwriting the key row here would make the
  // encrypted data unreadable, and writing key_loaded=0 would skip the check
  // that nothing is still encrypted with it.
  if (req.params.key.startsWith(MARIADB_ENCRYPTION_PREFIX)) {
    return res.status(403).json({ error: { code: 'FORBIDDEN', message: 'Use /api/managed-db/encryption to change MariaDB encryption' } });
  }
  if (ISOLATION_KEYS.includes(req.params.key)) {
    return res.status(403).json({ error: { code: 'FORBIDDEN', message: 'Use /api/settings/isolation to change per-app origins' } });
  }
  // Written only through PUT /api/identity/mfa/policy, which validates the
  // 1-30 range, revokes devices when it is turned off, and audits the change.
  if (req.params.key === REMEMBER_KEY) {
    return res.status(403).json({ error: { code: 'FORBIDDEN', message: 'Use the sign-in security policy to change remembered devices' } });
  }
  // A plaintext value written here would be handed to agents as the key.
  if (req.params.key === 'platform_anthropic_key_encrypted') {
    return res.status(403).json({ error: { code: 'FORBIDDEN', message: 'Use /api/appstudio/anthropic-key to change the platform Anthropic key' } });
  }
  if (req.params.key.startsWith('image_signing_') || req.params.key.startsWith('image_trust_')) {
    return res.status(403).json({ error: { code: 'FORBIDDEN', message: 'Use /api/image-trust/policy to change image signing and verification' } });
  }
  if (req.params.key === 'auto_approve_rce_fixes' || req.params.key === 'auto_patch_cooldown_hours') {
    return res.status(403).json({ error: { code: 'FORBIDDEN', message: 'Use /api/auto-patch/policy to change the auto-patch policy' } });
  }
  const owner = ownedSettingRoute(req.params.key);
  if (owner) {
    return res.status(403).json({ error: { code: 'FORBIDDEN', message: `Use ${owner} to change ${req.params.key}` } });
  }
  const guarded = protectedSetting(req.params.key);
  if (guarded) {
    const message = guarded.readOnly
      ? `${req.params.key} is recorded by AppCrane only and cannot be written`
      : `${req.params.key} is a protected setting: use ${guarded.route}`;
    return res.status(409).json({ error: { code: 'PROTECTED_SETTING', message, route: guarded.route || null } });
  }
  const db = getDb();

  // Require SSO sign-in is in force only while a provider is enabled
  // (services/authPolicy.js ssoRequired), so 'true' with none is a no-op that
  // takes effect when OIDC or SAML is turned on, the same as the default.
  if (req.params.key === 'auth_sso_only' && !['true', 'false'].includes(String(value))) {
    return res.status(400).json({ error: { code: 'VALIDATION', message: "auth_sso_only must be 'true' or 'false'" } });
  }
  if (req.params.key === WINDOW_SETTING) {
    return res.status(403).json({ error: { code: 'FORBIDDEN', message: 'Use PUT /api/identity/step-up/policy to change the step-up window' } });
  }
  if (req.params.key === 'auth_sso_only') assertStepUp(req, 'security_settings');

  db.prepare(`
    INSERT INTO settings (key, value, updated_by, updated_at) VALUES (?, ?, ?, datetime('now'))
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = datetime('now')
  `).run(req.params.key, String(value), req.user.id);
  if (req.params.key === 'auth_sso_only') {
    logAudit(req.user.id, null, 'sso-enforce-set', { value: String(value) });
  }
  res.json({ key: req.params.key, value, message: 'Setting saved' });
});

export default router;
