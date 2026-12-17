/**
 * Platform credential health checker (v2.25.2).
 *
 * Every 15 minutes, probes the platform's integration credentials — the tokens
 * whose silent expiry breaks core features:
 *   - Microsoft Graph mail client secret (email sending)
 *   - GitHub service-account PAT (managed-app repos / deploys)
 * and emails every platform admin when one stops working. Probes skip cleanly
 * when a credential isn't configured (nothing to check).
 *
 * State is persisted in settings.credcheck_state so we alert on the *transition*
 * to failing (not every tick), re-alert at most once a day while still failing,
 * and send a one-line recovery notice when it comes back. Each state entry
 * carries the probe's `fix` breadcrumb and `href` so GET /api/credentials/health
 * can serve both to the dashboard banner without re-deriving them.
 *
 * Caveat: if the failing credential is Graph itself and Graph is the only mail
 * transport, the alert email can't be delivered — that case is logged loudly
 * (ERROR) so it surfaces in the server logs / log drain.
 */

import { hostname } from 'os';
import { getDb } from '../db.js';
import { sendEmail } from './emailService.js';
import { probeGraph } from './graphMailer.js';
import { probeServiceAccount } from './githubService.js';
import { probeGitHubApp } from './githubApp.js';
import { repoBackendOf, REPO_BACKEND_LOCAL } from './managedRepo.js';
import { listAttachedApps } from './githubCredential.js';
import log from '../utils/logger.js';
import { filterRecipients } from './alertPrefs.js';
import { brandedFromText } from './mail/brandedLayout.js';
import { jobStarted, trackJob } from './jobHealth.js';

const CHECK_INTERVAL_MS = 15 * 60_000;
const FIRST_CHECK_DELAY_MS = 60_000;      // let the app finish booting
const RE_ALERT_MS = 24 * 60 * 60_000;     // renotify at most once/day while broken
const STATE_KEY = 'credcheck_state';
// A probe that got no answer at all (DNS, TCP, TLS, timeout, a 5xx from the
// provider) says nothing about the credential. app.opswat.com mailed admins
// "credential stopped working … expired, rotated or revoked" for a single
// "fetch failed" on 30 Oct 2026. Such a failure alerts only once it has lasted
// this many checks in a row (an hour at 15 min), and says it is unreachable.
export const UNREACHABLE_ALERT_AFTER = 4;
const UNREACHABLE = /fetch failed|ECONN|ETIMEDOUT|ENOTFOUND|EAI_AGAIN|ENETUNREACH|EHOSTUNREACH|socket hang up|timed? ?out|aborted|\b5\d\d\b/i;
export const isUnreachable = (error) => UNREACHABLE.test(String(error || ''));
let timer = null;

// `fix` is the human breadcrumb (CredentialAlertBanner renders it, the health
// route serves it); `href` is the same destination as something clickable —
// a real SPA route + Settings tab hash (studio-web/src/pages/Settings.tsx
// VALID_TABS). Both are kept: dropping `fix` would blank the banner.
//
// `impact` is the blast-radius paragraph the alert and recovery mails carry:
// an admin who got "credential is FAILING" could not tell which apps it hit.
export const PROBES = [
  { name: 'Microsoft Graph (email)', fix: 'Settings → Mail',   href: '/settings#mail',   run: probeGraph,                impact: graphImpact },
  { name: 'GitHub service account',  fix: 'Settings → GitHub', href: '/settings#github', run: probeGithubServiceAccount, impact: serviceAccountImpact },
  { name: 'GitHub App',              fix: 'Settings → GitHub', href: '/settings#github', run: probeGitHubApp,            impact: githubAppImpact },
];

/**
 * The service-account token is used only by managed apps whose repository is
 * on GitHub (apps.repo_backend NULL). New managed apps are local, so a box can
 * reach a state where nothing uses the token: alerting every admin daily that
 * an unused credential failed is noise, and it trains people to ignore the
 * alert that matters. So the probe runs while at least one managed app is
 * GitHub-backed and skips otherwise — the same { ok, skipped } a disabled
 * service account already returns.
 *
 * The backend is read through managedRepo.js, the one place that decides it. A
 * row it cannot classify (unknown marker), or a DB that cannot be read, counts
 * as GitHub-backed: the failure direction is "probe", never "go quiet".
 */
export function githubBackedManagedApps() {
  let rows;
  try {
    rows = getDb().prepare("SELECT slug, name, source_type, repo_backend FROM apps WHERE source_type = 'managed'").all();
  } catch (_) {
    return null;
  }
  return rows.filter((r) => {
    try { return repoBackendOf(r) !== REPO_BACKEND_LOCAL; } catch (_) { return true; }
  }).map((r) => ({ slug: r.slug, name: r.name }));
}

/** The probe's skip decision: the same list the mail names, or unknown (null). */
export function hasGithubBackedManagedApp() {
  const apps = githubBackedManagedApps();
  return apps === null || apps.length > 0;
}

/** Apps attached to a GitHub App installation: resolveGitHubCredential uses it for exactly these. */
export function githubAppInstallationApps() {
  const attached = listAttachedApps();
  let names = new Map();
  try {
    names = new Map(getDb().prepare('SELECT slug, name FROM apps').all().map((r) => [r.slug, r.name]));
  } catch (_) {}
  return attached.map((r) => ({ slug: r.slug, name: names.get(r.slug) ?? null }));
}

export const AFFECTED_APPS_CAP = 20;

/** "Affected apps (N): a (A), b, … and K more." Slugs sorted; never a URL, token or email. */
export function formatAffectedApps(apps, cap = AFFECTED_APPS_CAP) {
  const sorted = [...apps].sort((a, b) => String(a.slug).localeCompare(String(b.slug)));
  const shown = sorted.slice(0, cap).map((a) => (a.name && a.name !== a.slug ? `${a.slug} (${a.name})` : a.slug));
  const more = sorted.length - shown.length;
  return `Affected apps (${sorted.length}): ${shown.length ? shown.join(', ') : 'none'}${more > 0 ? `, and ${more} more` : ''}.`;
}

function serviceAccountImpact() {
  const apps = githubBackedManagedApps();
  if (apps === null) {
    return 'Affected apps: could not be listed (the app list could not be read). Treat every managed app whose repository is on GitHub as affected.';
  }
  if (apps.length === 0) return 'Affected apps: none. No managed app keeps its repository on GitHub, so nothing deploys with this credential.';
  return `${formatAffectedApps(apps)}\n` +
    'These are the managed apps whose repository is on GitHub. Deploys and pushes for these fail until the credential is fixed. Other apps are not affected.';
}

function githubAppImpact() {
  const apps = githubAppInstallationApps();
  if (apps.length === 0) return 'Affected apps: none. No app is attached to a GitHub App installation.';
  return `${formatAffectedApps(apps)}\n` +
    'These are the apps attached to a GitHub App installation. Clones, deploys and pulls for these fail until the credential is fixed. Other apps are not affected.';
}

function graphImpact() {
  return 'Affected: all email AppCrane sends (alerts, invitations, notifications), not particular apps.';
}

/** Impact paragraph for a probe, looked up by name so a caller holding only {name, …} gets it too. */
function impactText(probe) {
  const fn = probe.impact || PROBES.find((p) => p.name === probe.name)?.impact;
  if (!fn) return '';
  try { return `${fn()}\n\n`; } catch (_) { return ''; }
}

async function probeGithubServiceAccount() {
  if (!hasGithubBackedManagedApp()) return { ok: true, skipped: true };
  return probeServiceAccount();
}

/** Breadcrumb + in-app path for a probe name, for callers holding only the name. */
export function probeLink(name) {
  const p = PROBES.find(x => x.name === name);
  return p ? { fix: p.fix, href: p.href } : null;
}

/**
 * Which AppCrane this is. An admin running more than one instance could not act
 * on the old alert at all — every box sent a byte-identical "[AppCrane] GitHub
 * service account credential is FAILING". CRANE_DOMAIN is the instance's public
 * identity; when it is unset (dev / direct-IP boxes) the OS hostname still
 * tells two machines apart, which is the whole point of naming it.
 */
function instanceName() {
  return craneDomain() || hostname();
}

function craneDomain() {
  return (process.env.CRANE_DOMAIN || '').trim();
}

/**
 * Absolute https URL to the page that fixes `probe`, or null when CRANE_DOMAIN
 * is unset. Deliberately null rather than a guessed origin: the alternatives
 * are mailing `https://undefined/settings#github`, or a bare `/settings#github`
 * that no mail client can turn into a link — both worse than the breadcrumb.
 * (server/routes/saml.js falls back to http://localhost:PORT for its own base
 * URL; that is right for a SAML callback the server itself resolves, and wrong
 * for a link a human reads on another machine.)
 */
function fixUrl(probe) {
  const domain = craneDomain();
  return domain ? `https://${domain}${probe.href}` : null;
}

/** Where-to-go line: a clickable URL when we know the domain, breadcrumb otherwise. */
function fixDirection(probe) {
  const url = fixUrl(probe);
  return url ? `Fix it here: ${url}` : `Fix it in ${probe.fix} on this instance.`;
}

/** Subject + body for the "credential stopped working" alert. Exported for tests. */
export function buildFailureAlert(probe, result, now) {
  const instance = instanceName();
  if (isUnreachable(result.error)) {
    return {
      subject: `[AppCrane: ${instance}] ${probe.name} is UNREACHABLE`,
      body:
        `Instance: ${instance}\n\n` +
        `This AppCrane could not reach ${probe.name} for its last ${UNREACHABLE_ALERT_AFTER} checks (about an hour).\n\n` +
        `Checked: ${new Date(now).toISOString()}\n` +
        `Error: ${result.error}\n\n` +
        impactText(probe) +
        `The credential was not rejected: no answer came back at all. This is usually a network, DNS or firewall problem on this server, or an outage at the provider. Check that the server can reach it before changing the credential.\n` +
        `${fixDirection(probe)}\n` +
        `You'll get a recovery notice once it works again.\n`,
    };
  }
  return {
    subject: `[AppCrane: ${instance}] ${probe.name} credential is FAILING`,
    body:
      `Instance: ${instance}\n\n` +
      `This AppCrane's ${probe.name} credential stopped working.\n\n` +
      `Checked: ${new Date(now).toISOString()}\n` +
      `Error: ${result.error || '(no detail)'}\n\n` +
      impactText(probe) +
      `This usually means the token/secret expired, was rotated, or was revoked.\n` +
      `${fixDirection(probe)}\n` +
      `You'll get a recovery notice once it works again.\n`,
  };
}

/** Subject + body for the recovery notice — same addressing as the alert it clears. */
export function buildRecoveryAlert(probe, now) {
  const instance = instanceName();
  const url = fixUrl(probe);
  return {
    subject: `[AppCrane: ${instance}] ${probe.name} credential RECOVERED`,
    body:
      `Instance: ${instance}\n\n` +
      `This AppCrane's ${probe.name} credential is working again as of ` +
      `${new Date(now).toISOString()}.\n\n` +
      impactText(probe).replace(' fail until the credential is fixed.', ' work again.') +
      (url ? `Settings: ${url}\n` : ''),
  };
}

function loadState(db) {
  try {
    const row = db.prepare('SELECT value FROM settings WHERE key = ?').get(STATE_KEY);
    return row?.value ? JSON.parse(row.value) : {};
  } catch (_) { return {}; }
}

function saveState(db, state) {
  db.prepare(`INSERT INTO settings (key, value) VALUES (?, ?)
              ON CONFLICT(key) DO UPDATE SET value = excluded.value`)
    .run(STATE_KEY, JSON.stringify(state));
}

function platformAdminEmails(db) {
  return db.prepare(
    "SELECT email FROM users WHERE role = 'platform_admin' AND active = 1 AND email IS NOT NULL"
  ).all().map(r => r.email);
}

async function alertAdmins(db, subject, body) {
  const admins = platformAdminEmails(db);
  if (admins.length === 0) { log.warn(`[credcheck] no platform admins to alert: ${subject}`); return; }
  const html = brandedFromText({
    text: body,
    preheader: subject.replace(/^\[[^\]]*\]\s*/, ''),
    footer: 'You get this because you are a platform admin of this AppCrane.',
  });
  for (const to of filterRecipients(db, admins, null, 'jobs')) {
    // Send directly (not via the queue) so a broken mail credential surfaces
    // synchronously here rather than dead-lettering silently.
    await sendEmail({ to, subject, text: body, html, fromName: 'AppCrane' }).catch(e =>
      log.error(`[credcheck] could not email admin ${to} about "${subject}": ${e.message}`));
  }
}

async function runOnce(probes = PROBES) {
  const db = getDb();
  const state = loadState(db);
  const now = Date.now();

  for (const probe of probes) {
    let result;
    try { result = await probe.run(); }
    catch (e) { result = { ok: false, error: e.message }; } // probes shouldn't throw, but be safe

    const prev = state[probe.name] || { ok: true };

    if (result.skipped) {
      // Not configured → nothing to check; forget any prior state.
      delete state[probe.name];
      continue;
    }

    if (!result.ok && prev.ok !== false && isUnreachable(result.error)) {
      const unreachable = (prev.unreachable || 0) + 1;
      if (unreachable < UNREACHABLE_ALERT_AFTER) {
        state[probe.name] = { ok: true, unreachable };
        log.warn(`[credcheck] ${probe.name} unreachable (${unreachable}/${UNREACHABLE_ALERT_AFTER}): ${result.error}`);
        continue;
      }
    }

    if (!result.ok) {
      const firstFailure = prev.ok !== false;
      const staleAlert = prev.lastAlertAt && (now - prev.lastAlertAt) >= RE_ALERT_MS;
      if (firstFailure || staleAlert) {
        const { subject, body } = buildFailureAlert(probe, result, now);
        await alertAdmins(db, subject, body);
        log.error(`[credcheck] ${probe.name} FAILING: ${result.error || '(no detail)'}`);
      }
      state[probe.name] = {
        ok: false,
        since: prev.ok === false ? prev.since : now,
        lastAlertAt: (firstFailure || staleAlert) ? now : prev.lastAlertAt,
        error: result.error || null,
        fix: probe.fix,
        href: probe.href,
      };
    } else {
      if (prev.ok === false) {
        const { subject, body } = buildRecoveryAlert(probe, now);
        await alertAdmins(db, subject, body);
        log.info(`[credcheck] ${probe.name} recovered`);
      }
      state[probe.name] = { ok: true };
    }
  }

  saveState(db, state);
}

/** Start the 15-minute credential checker. Idempotent. */
export function startCredentialChecker() {
  if (timer) return;
  log.info('[credcheck] platform credential checker started (every 15m)');
  jobStarted('credential-check');
  setTimeout(() => { trackJob('credential-check', () => runOnce()).catch(e => log.error(`[credcheck] first run: ${e.message}`)); }, FIRST_CHECK_DELAY_MS);
  timer = setInterval(() => { trackJob('credential-check', () => runOnce()).catch(e => log.error(`[credcheck] tick: ${e.message}`)); }, CHECK_INTERVAL_MS);
  if (timer.unref) timer.unref();
}

export function stopCredentialChecker() {
  if (timer) { clearInterval(timer); timer = null; }
}

// Exported for tests / manual trigger.
export { runOnce as runCredentialCheckOnce };
