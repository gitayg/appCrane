import { Router } from 'express';
import { readFileSync } from 'node:fs';
import { requireAuth, requirePlatformAdmin } from '../middleware/auth.js';
import { requireStepUp } from '../services/stepUp.js';
import { installId } from '../services/installCheckin.js';
import { logAudit } from '../middleware/audit.js';
import { AppError } from '../utils/errors.js';
import { getDb } from '../db.js';
import { checkLicence, loadPro, proStatus, LICENCE_SETTING } from '../pro/index.js';
import { appLimitStatus, LICENCE_CONTACT_URL } from '../services/appLimit.js';
import { checkLicenceRequest, clearLicenceRequest, licenceRequestView, requestLicence } from '../services/licenceRequest.js';
import { reloadCaddyForLicenceChange } from '../services/embeddingLicence.js';

// AppCrane licence and status (server/pro/). Platform admin only, except
// apps-limit.
//   GET    /api/pro            status; the install ID a licence is issued for;
//                              the app limit. Never the licence text.
//   GET    /api/pro/apps-limit the app count and limit (any signed-in user)
//   PUT    /api/pro/licence    { licence }: checked before it is stored, so a
//                              typo never replaces a working licence (step-up)
//   DELETE /api/pro/licence    removes it (step-up)
//   POST   /api/pro/trial      { email }: asks the trial issuer to mail a
//                              30-day trial licence for this install (step-up)
//   POST   /api/pro/licence-request  { company, email, plan, billing, note? }: asks
//                              for a licence; it turns on by itself once approved
//                              (services/licenceRequest.js; step-up)
//   POST   /api/pro/licence-request/check   looks for the answer now
//   DELETE /api/pro/licence-request  stops waiting for it
// Saving or removing the licence re-applies Caddy once the answer is sent:
// an app's "Allowed embedders" is in the Caddyfile only while licensed
// (services/embeddingLicence.js, v2.190.0).

const router = Router();
const guard = [requireAuth, requirePlatformAdmin];
const view = () => ({ ...proStatus(), install_id: installId(), request: licenceRequestView(), apps: appLimitStatus() });
const VERSION = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8')).version;
const TRIAL_TIMEOUT_MS = 10_000;
const EMAIL_RE = /^[^\s@"<>,;]+@[^\s@"<>,;]+\.[^\s@"<>,;]+$/;
const trialUrl = () => process.env.APPCRANE_TRIAL_URL || 'https://trial.appcrane.dev/v1/trial';

router.get('/', ...guard, (req, res) => {
  res.json(view());
});

router.get('/apps-limit', requireAuth, (req, res) => {
  res.json(appLimitStatus());
});

router.put('/licence', ...guard, requireStepUp('security_settings'), async (req, res) => {
  const text = req.body?.licence;
  if (typeof text !== 'string' || !text.trim()) throw new AppError('licence is required: paste the licence key you were sent', 400, 'VALIDATION');
  const v = checkLicence(text);
  if (!v.valid) throw new AppError(`This licence key was not accepted: ${v.reason}. The current licence is unchanged.`, 400, 'INVALID_LICENCE');
  getDb().prepare(`INSERT INTO settings (key, value) VALUES (?, ?)
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')`).run(LICENCE_SETTING, text.trim());
  clearLicenceRequest();
  logAudit(req.user.id, null, 'pro-licence-set', { licensee: v.licensee, features: v.features, expires_at: v.expires_at });
  await loadPro();
  reloadCaddyForLicenceChange(res, 'licence saved');
  res.json(view());
});

router.delete('/licence', ...guard, requireStepUp('security_settings'), async (req, res) => {
  const had = getDb().prepare('DELETE FROM settings WHERE key = ?').run(LICENCE_SETTING).changes > 0;
  clearLicenceRequest();
  logAudit(req.user.id, null, 'pro-licence-removed', { had_licence: had });
  await loadPro();
  reloadCaddyForLicenceChange(res, 'licence removed');
  res.json(view());
});

router.post('/trial', ...guard, requireStepUp('security_settings'), async (req, res) => {
  const email = typeof req.body?.email === 'string' ? req.body.email.trim() : '';
  if (!email || email.length > 254 || !EMAIL_RE.test(email)) throw new AppError('email must be a valid e-mail address: the trial licence is sent there', 400, 'VALIDATION');
  let r;
  try {
    r = await fetch(trialUrl(), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ install_id: installId(), email, version: VERSION }),
      signal: AbortSignal.timeout(TRIAL_TIMEOUT_MS),
    });
  } catch (_) {
    throw new AppError(`The trial service could not be reached. Request a licence key with the contact form instead: ${LICENCE_CONTACT_URL}`, 502, 'TRIAL_UNAVAILABLE');
  }
  if (r.status === 202) {
    logAudit(req.user.id, null, 'pro-trial-requested', { status: 'sent' });
    return res.json({ status: 'sent', email });
  }
  let issuerMessage = '';
  try {
    const body = await r.json();
    const m = body?.error?.message ?? body?.error ?? body?.message;
    if (typeof m === 'string') issuerMessage = m.slice(0, 300);
  } catch (_) { /* not json */ }
  if (r.status >= 400 && r.status < 500) {
    const err = new AppError(issuerMessage || `The trial service refused the request (HTTP ${r.status}).`, 400, 'TRIAL_REFUSED');
    err.publicDetails = { issuer_status: r.status };
    throw err;
  }
  throw new AppError(`The trial service did not answer as expected (HTTP ${r.status}). Request a licence key with the contact form instead: ${LICENCE_CONTACT_URL}`, 502, 'TRIAL_UNAVAILABLE');
});

router.post('/licence-request', ...guard, requireStepUp('security_settings'), async (req, res) => {
  await requestLicence(req.user, req.body, VERSION);
  res.json(view());
});

router.post('/licence-request/check', ...guard, async (req, res) => {
  const result = await checkLicenceRequest();
  if (result === 'installed') reloadCaddyForLicenceChange(res, 'licence saved');
  res.json({ ...view(), result });
});

router.delete('/licence-request', ...guard, (req, res) => {
  if (clearLicenceRequest()) logAudit(req.user.id, null, 'pro-licence-request-cancelled', {});
  res.json(view());
});

export default router;
