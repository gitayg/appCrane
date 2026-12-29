import { Router } from 'express';
import { assertStepUp } from '../services/stepUp.js';
import { getDb } from '../db.js';
// requireAppUser: assigned app users only — a global role, on its own, grants
// no access to env-var values (middleware/auth.js codifies the rule).
//
// v1.27.34 H4 established that for `admin`. It did NOT hold for
// `platform_admin`, which returned early from requireAppUser with no assignment
// check at all, so ?reveal=true handed a platform admin the plaintext of every
// app on the box. Closed in v2.39.0 — assignment is now authoritative for every
// role, and an admin who needs access assigns themselves, which is auditable.
import { requireAuth, requireAppAccess, requireAppUser } from '../middleware/auth.js';
import { auditMiddleware, logAudit } from '../middleware/audit.js';
import log from '../utils/logger.js';
import { encrypt, decrypt } from '../services/encryption.js';
import { userHasAppPermission, canAccessAppSecrets, SECRETS_REFUSAL } from '../services/permissions.js';
import { recordSecretReveal } from '../services/secretReveal.js';
import { secretFingerprint, secretPreview } from '../services/secretMask.js';
import { AppError } from '../utils/errors.js';
import {
  REF_SOURCE, SecretRefError, assertStorableValue, assertStoreRequest, isSecretRef, refSource, storeAppSecrets,
} from '../services/secretRefs.js';
import { deleteEnvVar } from '../services/envVarDelete.js';
import { isShown, plainSettings, setShown } from '../services/plainSettings.js';

const router = Router();

router.use(requireAuth);

// Assigned to the app (requireAppUser) AND its owner or a platform admin, for
// both environments: listing, revealing, setting and deleting alike.
function requireSecretsAccess(req, res, next) {
  if (!canAccessAppSecrets(req.user, req.appRow)) return next(new AppError(SECRETS_REFUSAL, 403, 'FORBIDDEN'));
  next();
}

function refused(e) {
  if (!(e instanceof SecretRefError)) return e;
  return new AppError(e.message, 400, e.code);
}

function recordReveal(req, env, keys) {
  recordSecretReveal({ user: req.user, app: req.appRow, env, keys, action: 'env-reveal' });
}

/**
 * GET /api/apps/:slug/env/:env - List env vars
 * The app owner or a platform admin, assigned to the app; ?reveal=true returns
 * plaintext and is audited, and in production needs a step-up.
 */
router.get('/:slug/env/:env', requireAppUser, requireSecretsAccess, (req, res) => {
  const { env } = req.params;
  // Express 5: req.query may be a getter; access safely
  const url = new URL(req.url, `http://${req.headers.host}`);
  const showValues = url.searchParams.get('reveal') === 'true';
  if (showValues && env === 'production') assertStepUp(req, 'reveal_production_secret', req.appRow);
  const db = getDb();

  const vars = db.prepare(
    'SELECT id, key, value_encrypted, not_secret, updated_at FROM env_vars WHERE app_id = ? AND env = ? ORDER BY key'
  ).all(req.appRow.id, env);

  // v2.42.1: a plaintext read is an event worth recording. Writes were audited
  // (env-set, env-delete) and reads were not, so the log could tell you who
  // CHANGED a secret but not who took a copy of one — backwards for incident
  // response, where the question is always "who saw this". The MCP path already
  // logs secret-reveal; this is the same operation through the other door.
  //
  // Only the reveal. The masked list is the ordinary UI render on every visit to
  // the Environment tab, and logging that would bury the reads that matter.
  if (showValues && vars.length) recordReveal(req, env, vars.map(v => v.key));

  const result = vars.map(v => {
    if (showValues) {
      const value = decrypt(v.value_encrypted);
      return { id: v.id, key: v.key, value, ...(isSecretRef(value) && { source: refSource(value) }), ...(isShown(v, value) && { not_secret: true }), updated_at: v.updated_at };
    }
    let plain = null;
    try { plain = decrypt(v.value_encrypted); } catch (_) { /* reported below */ }
    if (plain == null) return { id: v.id, key: v.key, value: '********', error: 'decrypt_failed', updated_at: v.updated_at };
    return {
      id: v.id,
      key: v.key,
      // A reference is a name, not a value, and it is never fetched to be shown.
      value: isSecretRef(plain) ? plain : '********',
      ...(isSecretRef(plain) && { source: refSource(plain) }),
      length: plain.length,
      fingerprint: secretFingerprint(plain),
      preview: secretPreview(plain),
      ...(isShown(v, plain) && { not_secret: true, value: plain, preview: plain }),
      updated_at: v.updated_at,
    };
  });

  // Check for matching values across envs (safety warning)
  const warnings = [];
  if (env === 'sandbox') {
    const prodVars = db.prepare(
      'SELECT key, value_encrypted FROM env_vars WHERE app_id = ? AND env = ?'
    ).all(req.appRow.id, 'production');

    const prodMap = new Map(prodVars.map(v => [v.key, v.value_encrypted]));
    for (const v of vars) {
      if (prodMap.has(v.key) && prodMap.get(v.key) === v.value_encrypted) {
        warnings.push(`WARNING: ${v.key} has the same value in production and sandbox!`);
      }
    }
  }

  res.json({
    env, vars: result, warnings,
    can_reveal: true,
  });
});

/**
 * POST /api/apps/:slug/env/:env/:key/reveal - Plaintext of ONE env var
 * POST, not GET: a reveal writes an audit row, spends the reveal budget and can
 * mail the owners, so it must not be cached, prefetched or replayed from a URL.
 */
router.post('/:slug/env/:env/:key/reveal', requireAppUser, requireSecretsAccess, (req, res) => {
  const { env, key } = req.params;
  if (!['production', 'sandbox'].includes(env)) throw new AppError('env must be production or sandbox', 400, 'VALIDATION');
  if (env === 'production') assertStepUp(req, 'reveal_production_secret', req.appRow);
  const row = getDb().prepare(
    'SELECT key, value_encrypted, updated_at FROM env_vars WHERE app_id = ? AND env = ? AND key = ?'
  ).get(req.appRow.id, env, key);
  if (!row) throw new AppError(`Env var '${key}' not found in ${env}`, 404, 'NOT_FOUND');

  recordReveal(req, env, [row.key]);
  const value = decrypt(row.value_encrypted);
  res.set('Cache-Control', 'no-store');
  res.json({ env, key: row.key, value, ...(isSecretRef(value) && { source: refSource(value) }), fingerprint: secretFingerprint(value), updated_at: row.updated_at });
});

/**
 * PUT /api/apps/:slug/env/:env - Set env vars (bulk)
 * Body: { "vars": { "KEY1": "value1", "KEY2": "value2" }, "store"?: "secrets_manager" }
 * With store, each value goes to AWS Secrets Manager under this app+env's path
 * and env_vars holds only the reference.
 */
router.put('/:slug/env/:env', requireAppUser, requireSecretsAccess, auditMiddleware('env-set'), async (req, res) => {
  const { env } = req.params;
  const { vars, store } = req.body;

  if (!vars || typeof vars !== 'object') {
    throw new AppError('Body must contain { vars: { KEY: "value" } }', 400, 'VALIDATION');
  }

  // Configurable RBAC: production env writes gated by env.write.production
  if (env === 'production' && !userHasAppPermission(req.user, req.appRow, 'env.write.production')) {
    throw new AppError('Writing production env vars is not permitted by your role on this app', 403, 'FORBIDDEN');
  }
  if (store !== undefined && store !== REF_SOURCE) {
    throw new AppError(`store must be "${REF_SOURCE}"`, 400, 'VALIDATION');
  }
  for (const key of Object.keys(vars)) {
    if (!key.match(/^[A-Z_][A-Z0-9_]*$/i)) {
      throw new AppError(`Invalid env var key: ${key}`, 400, 'VALIDATION');
    }
  }
  let toWrite = vars;
  let stored = null;
  let storeFailure = null;
  try {
    if (store) {
      assertStoreRequest(env, vars);
      const outcome = await storeAppSecrets(req.appRow, env, vars);
      stored = outcome.stored;
      storeFailure = outcome.failed;
      toWrite = Object.fromEntries(stored.map((s) => [s.key, s.reference]));
    } else {
      for (const value of Object.values(vars)) assertStorableValue(String(value), { app: req.appRow });
    }
  } catch (e) {
    throw refused(e);
  }

  const db = getDb();
  const upsert = db.prepare(`
    INSERT INTO env_vars (app_id, env, key, value_encrypted, updated_by, updated_at)
    VALUES (?, ?, ?, ?, ?, datetime('now'))
    ON CONFLICT(app_id, env, key) DO UPDATE SET
      value_encrypted = excluded.value_encrypted,
      updated_by = excluded.updated_by,
      updated_at = excluded.updated_at
  `);

  const results = [];
  db.transaction(() => {
    for (const [key, value] of Object.entries(toWrite)) {
      const encrypted = encrypt(String(value));
      upsert.run(req.appRow.id, env, key, encrypted, req.user.id);
      results.push(key);
    }
  })();

  if (storeFailure) {
    const done = results.length ? ` ${results.join(', ')} ${results.length === 1 ? 'was' : 'were'} stored.` : '';
    throw new AppError(`${storeFailure.key}: ${storeFailure.reason}.${done}`, 502, 'SECRETS_PROVIDER_WRITE_FAILED');
  }
  res.json({
    message: `Set ${results.length} env var(s) for ${env}`, keys: results,
    ...(stored && { source: REF_SOURCE, secrets: stored.map((s) => ({ key: s.key, reference: s.reference, aws_secret: s.name })) }),
  });
});

/**
 * PUT /api/apps/:slug/env/:env/:key/not-secret { not_secret } - show a variable's
 * value to everyone with access to the app, or keep it a secret (the default).
 */
router.put('/:slug/env/:env/:key/not-secret', requireAppUser, requireSecretsAccess, (req, res) => {
  res.json(setShown({ user: req.user, app: req.appRow, env: req.params.env, key: req.params.key, shown: req.body?.not_secret }));
});

/** GET /api/apps/:slug/plain-settings - only the variables marked "not a secret". */
router.get('/:slug/plain-settings', requireAppAccess, (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json({ settings: plainSettings(req.appRow) });
});

/**
 * DELETE /api/apps/:slug/env/:env/:key - Delete single env var
 */
router.delete('/:slug/env/:env/:key', requireAppUser, requireSecretsAccess, auditMiddleware('env-delete'), (req, res) => {
  const { env, key } = req.params;
  if (!['production', 'sandbox'].includes(env)) throw new AppError('env must be production or sandbox', 400, 'VALIDATION');
  const retained = deleteEnvVar({ user: req.user, app: req.appRow, env, key });

  // The AWS secret is the operator's to delete: AppCrane holds no delete call.
  res.json({ message: `Deleted ${key} from ${env}`, ...(retained && { aws_secret_retained: retained }) });
});

export default router;
