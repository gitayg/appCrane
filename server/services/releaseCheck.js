// The release check: a security gate run on every production deploy and
// promote (migration 139).
//
// Checks, each pass / warn / fail with reasons:
//   intake          the app's intake allows production (appIntake.js)
//   dependencies    the candidate release's lockfile scan (or image scan) has
//                   no advisory with a published fix; advisories with no fix warn.
//                   An auto-patch run (mode 'auto-patch-delta', no user) passes
//                   it when the target advisory is gone and every fixable
//                   finding left is one production's own scan already has
//   secrets         no credential-shaped string in the candidate tree
//   served_secrets  no credential in what the release serves to browsers: the
//                   live sandbox crawled over its loopback port when it is the
//                   candidate, else the output directories copied out of the
//                   image the deploy just built (never run), else built
//                   output committed to the tree
//   supabase_rls    no table of a referenced Supabase project returns rows to
//                   its anon key (probe opt-in: policy probe_supabase_rls)
//   unauth_endpoints no API route of the live sandbox returns records, or
//                   takes a write (opt-in: policy probe_unauth_writes), to a
//                   caller with no identity on its loopback port; production
//                   is never probed
//   access_rules    path rules present, when the classification requires them
//   sso_gate        no headless mode, bypass paths, custom domain or public
//                   visibility, unless the classification allows it
//   sandbox_health  the sandbox release being shipped is live and healthy
//
// The mode comes from the classification policy (dataClassification.js):
// enforce refuses on a failed check, warn records it, off skips the checks.
// Intake is not governed by the mode: it has its own policy flag, and a
// failed intake refuses in every mode. A failed check can be covered by an
// exception with a reason and an expiry; intake cannot.

import { existsSync, readFileSync, realpathSync } from 'fs';
import { join, resolve } from 'path';
import { getDb } from '../db.js';
import { AppError } from '../utils/errors.js';
import { isPlatformAdmin } from '../utils/roles.js';
import { roleForUserOnApp } from './permissions.js';
import { logAudit } from '../middleware/audit.js';
import { recordEvent } from './eventStore.js';
import { intakeGate } from './appIntake.js';
import { releaseCheckLevel } from './aiAct/classification.js';
import { getClassification, getClassificationPolicy } from './dataClassification.js';
import { effectiveRules, parseAccessRules } from './accessRules.js';
import { scanTreeForSecrets } from './releaseSecretScan.js';
import { regularFileInside } from '../utils/paths.js';
import { crawlServed, scanBuiltDir, builtDirsIn, emptySupabase, redact } from './servedOutputScan.js';
import { manifestNotes, noManifestReason } from './pythonManifests.js';
import { probeSupabaseRls, supabaseUrlForRef } from './supabaseRlsProbe.js';
import { isPublicByDesign } from './releaseSecretScan.js';
import { jwtPayload } from './adopt/secrets.js';
import { getPortsForSlot } from './portAllocator.js';
import { probeUnauthEndpoints } from './unauthEndpointProbe.js';
import { licensePolicyCheck } from './imageTrust/licensePolicy.js';
import { sbomForDeployment } from './imageTrust/store.js';

export const CHECK_IDS = Object.freeze(['intake', 'dependencies', 'secrets', 'served_secrets', 'supabase_rls', 'unauth_endpoints', 'access_rules', 'sso_gate', 'sandbox_health', 'licenses']);
export const EXCEPTABLE = Object.freeze(CHECK_IDS.filter((c) => c !== 'intake'));
const LABELS = {
  intake: 'Intake approved',
  dependencies: 'Dependency scan',
  secrets: 'No secrets in code',
  served_secrets: 'No secrets in served output',
  supabase_rls: 'Supabase tables not readable by anon',
  unauth_endpoints: 'No API data without identity',
  access_rules: 'Access rules',
  sso_gate: 'SSO gate not bypassed',
  sandbox_health: 'Sandbox release healthy',
  licenses: 'License policy',
};
const MAX_EXCEPTION_DAYS = 90;
const DEFAULT_SCAN_TIMEOUT_MS = 90_000;

let deps = null;
/** Test seam: { scanApp, scanTree, scanSecrets, crawlServed, scanImageOutput, supabaseFetch, supabaseBaseUrl, probeUnauth } replace the real scanners. */
export function _setReleaseCheckDepsForTests(d) { deps = d; }

function scanTimeoutMs() {
  const n = Number(process.env.RELEASE_CHECK_SCAN_TIMEOUT_MS);
  return Number.isFinite(n) && n > 0 ? n : DEFAULT_SCAN_TIMEOUT_MS;
}

function withTimeout(promise, ms, what) {
  let t;
  return Promise.race([
    promise.finally(() => clearTimeout(t)),
    new Promise((_, rej) => { t = setTimeout(() => rej(new Error(`${what} did not finish within ${Math.round(ms / 1000)}s`)), ms); t.unref?.(); }),
  ]);
}

function check(id, status, reasons, extra = {}) {
  return { id, label: LABELS[id], status, reasons: reasons.filter(Boolean), ...extra };
}

function dataDir() { return resolve(process.env.DATA_DIR || './data'); }

function sandboxRelease(db, app) {
  const dep = db.prepare(`SELECT id, commit_hash, version, finished_at, started_at FROM deployments
    WHERE app_id = ? AND env = 'sandbox' AND status = 'live' ORDER BY started_at DESC, id DESC LIMIT 1`).get(app.id);
  if (!dep) return null;
  let dir = null;
  if (app.source_type !== 'image') {
    const cur = join(dataDir(), 'apps', app.slug, 'sandbox', 'current');
    try { dir = existsSync(cur) ? realpathSync(cur) : null; } catch { dir = null; }
  }
  return { ...dep, dir };
}

function intakeCheck(db, app) {
  const g = intakeGate(db, app);
  return check('intake', g.ok ? 'pass' : 'fail', [g.message], { intake_status: g.status });
}

function judgeFindings(findings, label) {
  const fixable = findings.filter((f) => f.fixed);
  const unfixed = findings.filter((f) => !f.fixed);
  const name = (f) => `${f.name}@${f.version} (${(f.ids || []).slice(0, 2).join(', ')})${f.fixed ? ` fixed in ${f.fixed}` : ''}`;
  if (fixable.length) {
    return check('dependencies', 'fail', [
      `${label}: ${fixable.length} vulnerable package(s) with a published fix`,
      ...fixable.slice(0, 5).map(name),
      unfixed.length ? `${unfixed.length} more with no published fix` : null,
    ], { findings: findings.length, fixable: fixable.length });
  }
  if (unfixed.length) {
    return check('dependencies', 'warn', [
      `${label}: ${unfixed.length} vulnerable package(s), none with a published fix yet`,
      ...unfixed.slice(0, 5).map(name),
    ], { findings: findings.length });
  }
  return check('dependencies', 'pass', [`${label}: no known vulnerabilities`], { findings: 0 });
}

function scanNotes(row) {
  if (Array.isArray(row?.notes)) return row.notes;
  try { return row?.notes ? JSON.parse(row.notes) : []; } catch { return []; }
}

function judgeScanRow(row, label) {
  if (!row) return check('dependencies', 'fail', [`${label}: no scan result`]);
  if (row.status === 'error') return check('dependencies', 'fail', [`${label}: the scan could not complete (${row.error || 'unknown error'}), so the release is not shown to be clean`]);
  const judged = row.status === 'skipped'
    ? check('dependencies', 'pass', [`${label}: nothing to scan (${row.error || 'no recognised manifest'})`])
    : judgeFindings(row.findings_json ? JSON.parse(row.findings_json) : [], label);
  const notes = scanNotes(row);
  if (!notes.length) return judged;
  return { ...judged, status: judged.status === 'pass' ? 'warn' : judged.status, reasons: [...judged.reasons, ...notes] };
}

async function scanTreeDeps(dir) {
  const { findLockfiles, parseLockfile, queryOsv } = await import('./appScan.js');
  const manifests = findLockfiles(dir);
  if (manifests.length === 0) return { status: 'skipped', error: noManifestReason(dir, 'no recognised manifest in the release') };
  const notes = manifestNotes(manifests, dir);
  const seen = new Set();
  const packages = [];
  for (const m of manifests) {
    for (const p of parseLockfile(m.path, m.ecosystem, m.entry)) {
      const k = `${p.ecosystem}:${p.name}@${p.version}`;
      if (!seen.has(k)) { seen.add(k); packages.push(p); }
    }
  }
  if (packages.length === 0 && notes.length) return { status: 'skipped', error: 'no package is pinned to an exact version, so nothing was scanned', notes };
  const osv = await queryOsv(packages);
  if (!osv.ok) return { status: 'error', error: osv.error, notes };
  return { status: osv.findings.length ? 'findings' : 'ok', findings_json: osv.findings.length ? JSON.stringify(osv.findings) : null, notes };
}

export const AUTO_PATCH_DELTA = 'auto-patch-delta';
const findingKeys = (f) => (f.ids || []).map((id) => `${f.ecosystem}|${f.name}|${id}`);
const findingName = (f) => `${f.name}@${f.version} (${(f.ids || []).join(', ')})`;

/**
 * What an environment runs now, scanned. Never throws; { ok: false, error }
 * when there is no usable scan, which makes a comparison against it fail closed.
 */
async function liveBaseline(db, app, env) {
  try {
    const live = db.prepare(`SELECT id, finished_at, started_at FROM deployments WHERE app_id = ? AND env = ? AND status = 'live'
      ORDER BY id DESC LIMIT 1`).get(app.id, env);
    if (!live) return { ok: false, error: `${env} has no live release` };
    const { latestScan } = await import('./appScan.js');
    const since = live.finished_at || live.started_at;
    let row = latestScan(db, app.id, env);
    const fresh = row && ['ok', 'findings', 'skipped'].includes(row.status) && (!since || row.scanned_at >= since);
    if (!fresh) {
      const runScanApp = deps?.scanApp || (async (...a) => (await import('./appScan.js')).scanApp(...a));
      row = await withTimeout(Promise.resolve(runScanApp(db, app, env, 'release-check')), scanTimeoutMs(), `The ${env} scan`);
    }
    if (!row || !['ok', 'findings', 'skipped'].includes(row.status)) return { ok: false, error: `the ${env} scan could not complete (${row?.error || 'no result'})` };
    return { ok: true, scan_id: row.id ?? null, scanned: row.status !== 'skipped', findings: row.findings_json ? JSON.parse(row.findings_json) : [] };
  } catch (e) {
    return { ok: false, error: e.message };
  }
}

/** The baseline an auto-patch run's release check is compared against. */
export const productionBaseline = (db, app) => liveBaseline(db, app, 'production');
export const sandboxBaseline = (db, app) => liveBaseline(db, app, 'sandbox');

/**
 * Auto-patch on an app with no production release: the sandbox scan after the
 * fix against the one before it. Passes when the target advisory is gone and no
 * fixable finding was added. The release check itself is not run there: it
 * answers "may this go to production" (intake, access rules, SSO), which is
 * not being asked, and would record a production check that never happened.
 */
export async function compareSandboxScans(before, after, target) {
  if (!after.ok) return { ok: false, why: after.error };
  if (!after.scanned) return { ok: false, why: 'the patched sandbox release has nothing the scan can read' };
  const gone = await targetGone(target, after.findings, before.findings);
  if (!gone.ok) return gone;
  const added = addedFixable(before.findings, after.findings, target);
  if (added.length) return { ok: false, why: `${added.length} fixable finding(s) sandbox did not have before: ${added.slice(0, 5).map(findingName).join('; ')}` };
  return gone;
}

function addedFixable(baseFindings, findings, target = null) {
  const known = new Set(baseFindings.flatMap(findingKeys));
  // An image move (imageWorker.js) brings a newer base whose own fixable
  // findings the worker classified already: the ones that are neither RCE nor
  // high or critical are listed in allowed_added and do not count as added.
  const allowed = target?.kind === 'image' && Array.isArray(target.allowed_added) ? new Set(target.allowed_added) : null;
  return findings.filter((f) => f.fixed && findingKeys(f).some((k) => !known.has(k) && !(allowed && allowed.has(k))));
}

// With target.version, only that copy counts, plus any copy carrying the
// advisory that the scan before the fix did not have: tiny-barons, 2026-12-14,
// fixed nanoid 3.3.12 while its server package kept nanoid 5.1.11, which
// carries the same advisory and is not what the run moved, and the run was
// reverted as "still in the release".
async function targetGone(target, findings, baseFindings = null) {
  if (target?.kind === 'npm' && target.name && target.advisory) {
    const hit = (f) => f.ecosystem === target.ecosystem && f.name === target.name && (f.ids || []).includes(target.advisory);
    const others = target.version && Array.isArray(baseFindings)
      ? new Set(baseFindings.filter((f) => hit(f) && f.version !== target.version).map((f) => f.version))
      : null;
    const still = findings.some((f) => hit(f) && (!others || f.version === target.version || !others.has(f.version)));
    return still ? { ok: false, why: `${target.advisory} on ${target.name} is still in the release` } : { ok: true, what: `${target.advisory} on ${target.name} is gone` };
  }
  if (target?.kind === 'runtime' && target.version && target.fixed_version) {
    const { compareVersions } = await import('./appScan.js');
    let fixed = false;
    try { fixed = compareVersions(target.version, target.fixed_version) >= 0; } catch { fixed = false; }
    const what = `${target.runtime || 'the runtime'} ${target.version} (fixed in ${target.fixed_version}${target.advisories?.length ? `, ${target.advisories.join(', ')}` : ''})`;
    return fixed ? { ok: true, what: `${what} is fixed` } : { ok: false, why: `${what} is not fixed` };
  }
  if (target?.kind === 'image' && Array.isArray(target.advisories) && target.advisories.length) {
    const present = new Set(findings.flatMap((f) => f.ids || []));
    const gone = target.advisories.filter((id) => !present.has(id));
    const what = `${target.to_ref || 'the new image'}`;
    if (!gone.length) return { ok: false, why: `none of the ${target.advisories.length} advisories the move was for is gone in ${what}` };
    return { ok: true, what: `${gone.length} of ${target.advisories.length} advisories are gone in ${what}` };
  }
  return { ok: false, why: 'no target advisory was named' };
}

// Auto-patch runs only: fixable findings production already has do not stop
// a release that removes the target advisory and adds nothing new. Any doubt
// (no baseline, no target, a new finding) leaves the failure as it was.
async function judgeDelta(normal, row, delta, label) {
  if (normal.status !== 'fail' || !normal.fixable || !row?.findings_json) return normal;
  const findings = JSON.parse(row.findings_json);
  const refuse = (why) => ({ ...normal, reasons: [`Auto-patch delta check did not pass: ${why}`, ...normal.reasons] });
  const base = delta?.baseline;
  if (!base?.ok || !Array.isArray(base.findings)) return refuse(`no production baseline to compare with (${base?.error || 'none given'})`);
  const gone = await targetGone(delta.target, findings, base.findings);
  if (!gone.ok) return refuse(gone.why);
  const fixable = findings.filter((f) => f.fixed);
  const added = addedFixable(base.findings, findings, delta.target);
  if (added.length) return refuse(`${added.length} fixable finding(s) production does not have: ${added.slice(0, 5).map(findingName).join('; ')}`);
  const preExisting = fixable.map(findingName);
  return check('dependencies', 'warn', [
    `${label}: auto-patch delta check passed: ${gone.what}, and the release adds no fixable finding production does not already have`,
    `${preExisting.length} pre-existing finding(s) unchanged: ${preExisting.join('; ')}`,
  ], { findings: findings.length, fixable: fixable.length, delta: { baseline_scan_id: base.scan_id ?? null, pre_existing: preExisting } });
}

async function dependencyCheck(db, app, { releaseDir, commit, sandbox, delta }) {
  const label = app.source_type === 'image' ? 'Image scan' : 'Dependency scan';
  const runScanApp = deps?.scanApp || (async (...a) => (await import('./appScan.js')).scanApp(...a));
  const runTree = deps?.scanTree || scanTreeDeps;
  const timeout = scanTimeoutMs();
  try {
    // The sandbox release is the candidate when nothing else is in hand, or
    // when the tree being deployed is the sandbox's own commit.
    const useSandbox = sandbox && (!releaseDir || (commit && sandbox.commit_hash && commit === sandbox.commit_hash) || app.source_type === 'image');
    if (useSandbox) {
      const { latestScan } = await import('./appScan.js');
      const since = sandbox.finished_at || sandbox.started_at;
      let row = latestScan(db, app.id, 'sandbox');
      const fresh = row && row.status !== 'error' && (!since || row.scanned_at >= since);
      if (!fresh) row = await withTimeout(runScanApp(db, app, 'sandbox', 'release-check'), timeout, 'The scan');
      const l = `${label} of sandbox release #${sandbox.id}`;
      const normal = judgeScanRow(row, l);
      return delta ? judgeDelta(normal, row, delta, l) : normal;
    }
    if (releaseDir && app.source_type !== 'image') {
      const row = await withTimeout(Promise.resolve(runTree(releaseDir)), timeout, 'The scan');
      const l = `${label} of the release being deployed`;
      const normal = judgeScanRow(row, l);
      return delta ? judgeDelta(normal, row, delta, l) : normal;
    }
    return check('dependencies', 'warn', [`${label}: no candidate release to scan before deploy (no live sandbox); the deploy-time scan reports after it ships`]);
  } catch (e) {
    return check('dependencies', 'fail', [`${label}: ${e.message}, so the release is not shown to be clean`]);
  }
}

function secretsCheck(app, dir) {
  if (app.source_type === 'image') return check('secrets', 'pass', ['Image app: there is no source tree to scan'], { applicable: false });
  if (!dir || !existsSync(dir)) return check('secrets', 'warn', ['No candidate release tree on disk to scan before deploy']);
  const scan = (deps?.scanSecrets || scanTreeForSecrets)(dir, { deadline: Date.now() + 20_000 });
  if (scan.findings.length) {
    return check('secrets', 'fail', [
      `${scan.findings.length}${scan.truncated ? '+' : ''} credential-shaped string(s) in the release (values not shown)`,
      ...scan.findings.slice(0, 10).map((f) => `${f.file}:${f.line} (${f.rule})`),
    ]);
  }
  if (scan.truncated) return check('secrets', 'warn', [`Scanned ${scan.files} file(s) before the scan limit; the rest were not checked`]);
  return check('secrets', 'pass', [`Scanned ${scan.files} file(s), node_modules skipped`]);
}

async function ingressType(db, app) {
  try { return (await import('./tcpIngress.js')).getIngressForApp(db, app.id)?.ingress_type || 'http'; } catch { return 'http'; }
}

function sandboxIsCandidate(app, { sandbox, releaseDir, commit }) {
  return !!sandbox && (!releaseDir || app.source_type === 'image' || !!(commit && sandbox.commit_hash && commit === sandbox.commit_hash));
}

async function scanBuiltImage(image, manifest) {
  const run = deps?.scanImageOutput || (await import('./imageServedOutput.js')).scanImageServedOutput;
  try {
    return await withTimeout(Promise.resolve(run({ image, manifest })), 60_000, 'The built-image output scan');
  } catch (e) {
    return { ok: false, error: e.message, dirs: [], scan: null };
  }
}

async function servedSecretsCheck(db, app, { sandbox, releaseDir, commit, image = null, manifest = null }) {
  const none = { check: null, supabase: emptySupabase(), crawl: null };
  if (await ingressType(db, app) === 'tcp') return { ...none, check: check('served_secrets', 'pass', ['TCP app: nothing is served to browsers over HTTP'], { applicable: false }) };
  const useSandbox = sandboxIsCandidate(app, { sandbox, releaseDir, commit });
  let scan;
  let label;
  if (useSandbox) {
    label = `Live sandbox release #${sandbox.id}`;
    const port = getPortsForSlot(app.slot).sand_be;
    try {
      scan = await withTimeout(Promise.resolve((deps?.crawlServed || crawlServed)({ baseUrl: `http://localhost:${port}`, basePath: `/${app.slug}-sandbox/` })), 45_000, 'The served-output crawl');
    } catch (e) {
      return { ...none, check: check('served_secrets', 'warn', [`${label}: ${e.message}; the served output was not scanned`]) };
    }
    if (!scan.ok) return { ...none, check: check('served_secrets', 'warn', [`${label}: ${scan.error}; the served output was not scanned`]) };
  } else {
    // The built image is what production will serve, committed output
    // included, so it is read first when the deploy has one in hand.
    let imageNote = null;
    if (image) {
      const r = await scanBuiltImage(image, manifest);
      if (r.ok && r.scan) {
        label = `Built image ${String(image).slice(0, 80)} (${r.dirs.join(', ')})`;
        scan = r.scan;
      } else {
        imageNote = r.ok
          ? 'the built image has none of the known output directories (/app/dist, /app/build, /app/out, /app/public, /usr/share/nginx/html and others)'
          : `the built image could not be read (${r.error})`;
      }
    }
    if (!scan && releaseDir && builtDirsIn(releaseDir).length) {
      label = 'Built output committed to the release';
      scan = scanBuiltDir(releaseDir, builtDirsIn(releaseDir), { deadline: Date.now() + 20_000 });
    } else if (!scan) {
      return { ...none, check: check('served_secrets', 'warn', [releaseDir || image
        ? 'The release being deployed is not served anywhere yet and commits no built output, so its client bundle was not scanned (the check reads the live sandbox when it runs the same commit)'
        : 'No candidate release to scan: no live sandbox and no release tree', imageNote])};
    }
  }
  const anon = scan.supabase.anonKeys.size;
  const note = anon ? `${anon} Supabase anon/publishable key(s) in the output: public by design, not a finding; they are the input to the RLS check` : null;
  if (scan.findings.length) {
    return { supabase: scan.supabase, crawl: useSandbox ? scan : null, check: check('served_secrets', 'fail', [
      `${label}: ${scan.findings.length}${scan.truncated ? '+' : ''} credential(s) shipped to browsers (prefix and length shown, never the value)`,
      ...scan.findings.slice(0, 10).map((f) => `${f.file}:${f.line} (${f.rule}, ${f.preview})`),
      note,
    ], { scanned: scan.scanned.length }) };
  }
  if (scan.truncated) return { supabase: scan.supabase, crawl: useSandbox ? scan : null, check: check('served_secrets', 'warn', [`${label}: scanned ${scan.scanned.length} file(s) before a limit; the rest were not checked`, note]) };
  const what = useSandbox ? (scan.html ? 'the page, its scripts, styles and source maps, and the .env paths' : 'the root (not an HTML page) and the .env paths') : 'files';
  return { supabase: scan.supabase, crawl: useSandbox ? scan : null, check: check('served_secrets', 'pass', [`${label}: scanned ${scan.scanned.length} file(s) (${what}), no credential found`, note], { scanned: scan.scanned.length }) };
}

const SUPABASE_URL_ENV = /SUPABASE.*URL/i;
const SUPABASE_ANON_ENV = /SUPABASE.*(?:ANON|PUBLISHABLE)/i;

async function supabaseFromEnv(db, app, into) {
  const { resolveStoredEnv } = await import('./secretRefs.js');
  for (const env of ['production', 'sandbox']) {
    const rows = db.prepare('SELECT key, value_encrypted FROM env_vars WHERE app_id = ? AND env = ?').all(app.id, env)
      .filter((r) => SUPABASE_URL_ENV.test(r.key) || SUPABASE_ANON_ENV.test(r.key));
    if (!rows.length) continue;
    const { values } = await resolveStoredEnv(app, env, rows);
    for (const [k, v] of Object.entries(values || {})) {
      if (typeof v !== 'string') continue;
      const url = /^https:\/\/([a-z0-9]{20})\.supabase\.(?:co|in)\/?$/.exec(v.trim());
      if (SUPABASE_URL_ENV.test(k) && url) into.refs.add(url[1]);
      if (SUPABASE_ANON_ENV.test(k) && isPublicByDesign(v.trim())) into.anonKeys.set(v.trim(), jwtPayload(v.trim())?.ref ?? null);
    }
  }
}

async function supabaseRlsCheck(db, app, fullPolicy, supabase) {
  try { await supabaseFromEnv(db, app, supabase); } catch { /* an unreadable env adds no project */ }
  const projects = new Map();
  const refs = [...supabase.refs];
  for (const [key, ref] of supabase.anonKeys) {
    const target = ref && refs.includes(ref) ? ref : (!ref && refs.length === 1 ? refs[0] : ref);
    if (target && !projects.has(target)) projects.set(target, key);
  }
  if (!projects.size) {
    return check('supabase_rls', 'pass', [refs.length
      ? `Supabase project(s) ${refs.join(', ')} referenced, but no anon key for them in the served output or env, so nothing was probed`
      : 'No Supabase project with an anon key in the served output or env'], { applicable: false });
  }
  if (!fullPolicy.probe_supabase_rls) {
    return check('supabase_rls', 'warn', [
      `Supabase project(s) ${[...projects.keys()].join(', ')} reached with an anon key, but the RLS probe is off (platform policy probe_supabase_rls), so whether anon can read their tables is not known`,
    ], { probed: false });
  }
  const fails = [];
  const warns = [];
  const passes = [];
  for (const [ref, key] of [...projects].slice(0, 3)) {
    const baseUrl = deps?.supabaseBaseUrl ? deps.supabaseBaseUrl(ref) : supabaseUrlForRef(ref);
    if (!baseUrl) { warns.push(`${ref}: not a Supabase project ref, not probed`); continue; }
    let r;
    try {
      r = await probeSupabaseRls({ baseUrl, anonKey: key, tables: [...supabase.tables], ...(deps?.supabaseFetch ? { fetchImpl: deps.supabaseFetch } : {}) });
    } catch (e) {
      warns.push(`${ref}: the probe did not run (${e.message})`);
      continue;
    }
    if (!r.ok) { warns.push(`${ref}: ${r.error}; RLS not verified`); continue; }
    const readable = r.tables.filter((t) => t.status === 'readable').map((t) => t.name);
    const errored = r.tables.filter((t) => t.status === 'error').map((t) => t.name);
    if (readable.length) fails.push(`${ref}: ${readable.length} table(s) return rows to the anon key (RLS off or a policy that lets anon read): ${readable.join(', ')}`);
    if (errored.length) warns.push(`${ref}: ${errored.length} table(s) gave no usable answer: ${errored.join(', ')}`);
    if (r.truncated) warns.push(`${ref}: more tables than the probe limit; the rest were not probed`);
    if (!readable.length) passes.push(`${ref}: ${r.tables.length} table(s) probed as anon (listed from ${r.listed_from.join(' + ')}), none returned a row`);
  }
  const anonNote = `Probed read-only with the anon key ${[...projects.values()].map(redact).join(', ')}: GET select=*&limit=1, row contents not kept`;
  if (fails.length) return check('supabase_rls', 'fail', [...fails, ...warns, anonNote], { probed: true });
  if (warns.length) return check('supabase_rls', 'warn', [...warns, ...passes, anonNote], { probed: true });
  return check('supabase_rls', 'pass', [...passes, anonNote], { probed: true });
}

async function unauthEndpointsCheck(db, app, fullPolicy, { sandbox, releaseDir, commit, crawl }) {
  if (await ingressType(db, app) === 'tcp') return check('unauth_endpoints', 'pass', ['TCP app: no HTTP routes to probe'], { applicable: false });
  if (!sandboxIsCandidate(app, { sandbox, releaseDir, commit })) {
    return check('unauth_endpoints', 'warn', [sandbox
      ? 'The live sandbox runs a different commit from the release being deployed, so its routes were not probed (production is never probed)'
      : 'No live sandbox to probe (production is never probed), so whether the app answers without identity is not known'], { probed: false });
  }
  const label = `Live sandbox release #${sandbox.id}`;
  const probeWrites = !!fullPolicy.probe_unauth_writes;
  let r;
  try {
    r = await withTimeout(Promise.resolve((deps?.probeUnauth || probeUnauthEndpoints)({
      baseUrl: `http://localhost:${getPortsForSlot(app.slot).sand_be}`, routes: crawl?.routes, probeWrites,
    })), 45_000, 'The unauthenticated-endpoint probe');
  } catch (e) {
    return check('unauth_endpoints', 'warn', [`${label}: ${e.message}; routes not probed`], { probed: false });
  }
  if (!r.ok) return check('unauth_endpoints', 'warn', [`${label}: ${r.error}; routes not probed`], { probed: false });
  const open = r.reads.filter((x) => x.verdict === 'records');
  const empty = r.reads.filter((x) => x.verdict === 'empty_list');
  const accepted = r.writes.filter((x) => x.verdict === 'accepted');
  const errored = r.reads.filter((x) => x.verdict === 'error');
  const findings = [...open, ...accepted].map((x) => ({ method: x.method, path: x.path, status: x.status, ...(x.shape ? { shape: x.shape } : {}) }));
  const extra = { probed: true, routes: r.reads.length, requests: r.requests, findings, writes_probed: probeWrites };
  const how = 'sent straight to the container port with no Cookie, Authorization, API key or X-AppCrane-* header (the SSO gate is not in this path, so this tests the app\'s own auth)';
  const where = `${r.reads.length} route(s) probed with GET${r.openapi ? `, ${r.discovered.openapi} listed by ${r.openapi}` : ''}`;
  const writeNote = !r.write_candidates.length ? null : probeWrites
    ? `${r.writes.length} write route(s) sent one POST with an empty JSON body`
    : `${r.write_candidates.length} write route(s) found but not sent a write (platform policy probe_unauth_writes is off; OPTIONS only)`;
  const fails = [
    open.length ? `${label}: ${open.length} route(s) return records to a caller with no identity (keys shown, never values)` : null,
    ...open.slice(0, 10).map((x) => `GET ${x.path} ${x.status}: ${x.shape}`),
    accepted.length ? `${label}: ${accepted.length} route(s) accept a write with no identity` : null,
    ...accepted.slice(0, 10).map((x) => `POST ${x.path} ${x.status}`),
  ].filter(Boolean);
  const warns = [
    empty.length ? `${empty.length} route(s) answer an empty list with no identity; whether they would return records is not known: ${empty.slice(0, 5).map((x) => x.path).join(', ')}` : null,
    errored.length ? `${errored.length} route(s) gave no answer: ${errored.slice(0, 5).map((x) => x.path).join(', ')}` : null,
    r.truncated ? 'a route, request or time limit was reached; the rest were not probed' : null,
  ].filter(Boolean);
  if (fails.length) return check('unauth_endpoints', 'fail', [...fails, ...warns, writeNote, `Requests ${how}`], extra);
  if (warns.length) return check('unauth_endpoints', 'warn', [`${label}: ${where}`, ...warns, writeNote, `Requests ${how}`], extra);
  return check('unauth_endpoints', 'pass', [`${label}: ${where}, none returned records without identity`, writeNote, `Requests ${how}`], extra);
}

function manifestRuleCount(dir) {
  if (!dir) return 0;
  const p = join(dir, 'deployhub.json');
  if (!regularFileInside(dir, p)) return 0;
  try { return (parseAccessRules(JSON.parse(readFileSync(p, 'utf8')).access) || []).length; } catch { return 0; }
}

function accessRulesCheck(db, app, policy, level, dir) {
  const prod = effectiveRules(db, app.id, 'production').length;
  const manifest = manifestRuleCount(dir);
  const sandboxManifest = db.prepare("SELECT rules_json FROM app_access_rules WHERE app_id = ? AND env = 'sandbox' AND source = 'manifest'").get(app.id);
  const sb = sandboxManifest ? JSON.parse(sandboxManifest.rules_json).length : 0;
  const total = Math.max(prod, manifest, sb);
  if (!policy.require_access_rules) {
    return check('access_rules', 'pass', [total ? `${total} path rule(s) in place` : `Not required for ${level} apps`]);
  }
  if (total) return check('access_rules', 'pass', [`${total} path rule(s) in place (required for ${level} apps)`]);
  return check('access_rules', 'fail', [`${level} apps must declare path access rules (deployhub.json "access" or the dashboard Access rules card) before production`]);
}

function ssoCheck(app, policy, level) {
  const bypass = [];
  if (app.auth_mode === 'headless') bypass.push('auth_mode is headless: nothing is checked at the gate');
  let paths = [];
  try { paths = app.auth_bypass_paths ? JSON.parse(app.auth_bypass_paths) : []; } catch { paths = app.auth_bypass_paths ? [String(app.auth_bypass_paths)] : []; }
  if (Array.isArray(paths) && paths.length && app.auth_mode !== 'headless') bypass.push(`${paths.length} auth bypass path(s)`);
  if (app.domain && String(app.domain).trim()) bypass.push(`custom domain ${String(app.domain).trim()} is served without the SSO gate`);
  const isPublic = app.visibility === 'public' || app.public_access === 1;
  const fails = [];
  const notes = [];
  for (const b of bypass) (policy.allow_sso_bypass ? notes : fails).push(b);
  if (isPublic) (policy.allow_public_visibility ? notes : fails).push('visibility is public');
  if (fails.length) return check('sso_gate', 'fail', [`Not allowed for ${level} apps:`, ...fails]);
  if (notes.length) return check('sso_gate', 'pass', [`Allowed for ${level} apps:`, ...notes]);
  return check('sso_gate', 'pass', ['Every request passes the SSO gate']);
}

function sandboxHealthCheck(db, app, sandbox, trigger) {
  if (!sandbox) {
    return check('sandbox_health', trigger === 'promote' ? 'fail' : 'warn', ['No live sandbox release: production is not shipping a release that ran in sandbox']);
  }
  const h = db.prepare("SELECT is_down, last_status, last_check_at FROM health_state WHERE app_id = ? AND env = 'sandbox'").get(app.id);
  if (h?.is_down) return check('sandbox_health', 'fail', [`Sandbox release #${sandbox.id} is failing its health check`]);
  return check('sandbox_health', 'pass', [`Sandbox release #${sandbox.id}${sandbox.version ? ` (v${sandbox.version})` : ''} is live${h?.last_status === 200 ? ' and healthy' : ''}`]);
}

export function activeExceptions(db, appId) {
  return db.prepare(`SELECT e.*, u.name AS created_by_name FROM release_check_exceptions e LEFT JOIN users u ON u.id = e.created_by
    WHERE e.app_id = ? AND e.revoked_at IS NULL AND e.expires_at > datetime('now') ORDER BY e.id DESC`).all(appId);
}

export function resolveMode(db, level) {
  const policy = getClassificationPolicy(db);
  return policy.release_check_mode === 'by_classification' ? policy.levels[level].release_check : policy.release_check_mode;
}

/**
 * Run and store one release check. Never throws for a failed check; see
 * assertProductionRelease for the refusal.
 * @param {{ db?: object, app: object, userId?: number|null, trigger: string, releaseDir?: string|null,
 *           commit?: string|null, deploymentId?: number|null }} ctx
 */
export async function runReleaseCheck(ctx) {
  const db = ctx.db || getDb();
  const app = db.prepare('SELECT * FROM apps WHERE id = ?').get(ctx.app.id) || ctx.app;
  const { level } = getClassification(db, app.id);
  const policyLevel = releaseCheckLevel(db, app.id, level);
  const fullPolicy = getClassificationPolicy(db);
  const policy = fullPolicy.levels[policyLevel];
  const mode = resolveMode(db, policyLevel);
  const sandbox = sandboxRelease(db, app);
  const dir = ctx.releaseDir || sandbox?.dir || null;
  const candidate = ctx.releaseDir
    ? `release being deployed${ctx.commit ? ` @ ${String(ctx.commit).slice(0, 12)}` : ''}`
    : (sandbox ? `sandbox release #${sandbox.id}${sandbox.commit_hash ? ` @ ${String(sandbox.commit_hash).slice(0, 12)}` : ''}` : 'none');

  const checks = [intakeCheck(db, app)];
  if (mode !== 'off') {
    // Only a run no person started may ask for the delta comparison.
    const delta = ctx.mode === AUTO_PATCH_DELTA && ctx.userId == null ? (ctx.delta || {}) : null;
    checks.push(await dependencyCheck(db, app, { releaseDir: ctx.releaseDir || null, commit: ctx.commit || null, sandbox, delta }));
    checks.push(secretsCheck(app, dir));
    const served = await servedSecretsCheck(db, app, { sandbox, releaseDir: ctx.releaseDir || null, commit: ctx.commit || null, image: ctx.image || null, manifest: ctx.manifest || null });
    checks.push(served.check);
    checks.push(await supabaseRlsCheck(db, app, fullPolicy, served.supabase));
    checks.push(await unauthEndpointsCheck(db, app, fullPolicy, { sandbox, releaseDir: ctx.releaseDir || null, commit: ctx.commit || null, crawl: served.crawl }));
    checks.push(accessRulesCheck(db, app, policy, policyLevel, dir));
    checks.push(ssoCheck(app, policy, policyLevel));
    checks.push(sandboxHealthCheck(db, app, sandbox, ctx.trigger));
    checks.push(licensePolicyCheck(app, sandbox ? sbomForDeployment(db, app.id, sandbox.id) : null));
  }
  const exceptions = activeExceptions(db, app.id);
  for (const c of checks) {
    if (c.status !== 'fail' || c.id === 'intake') continue;
    const ex = exceptions.find((e) => e.check_id === c.id);
    if (ex) {
      c.status = 'excepted';
      c.exception = { id: ex.id, reason: ex.reason, expires_at: ex.expires_at, created_by: ex.created_by_name || ex.created_by };
    }
  }
  const intakeFailed = checks[0].status === 'fail';
  const failed = checks.filter((c) => c.status === 'fail' && c.id !== 'intake');
  const result = intakeFailed || failed.length ? 'fail'
    : mode === 'off' ? 'skipped'
      : checks.some((c) => c.status === 'warn') ? 'warn' : 'pass';
  const isVulnFail = (c) => c.id === 'dependencies' && c.fixable > 0;
  const blocked = intakeFailed
    || (fullPolicy.block_vulnerable_dependencies && failed.some(isVulnFail))
    || (mode === 'enforce' && failed.some((c) => !isVulnFail(c)));

  const info = db.prepare(`INSERT INTO release_checks (app_id, env, deployment_id, trigger, candidate, data_classification, mode, result, blocked, checks_json, created_by)
    VALUES (?, 'production', ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(app.id, ctx.deploymentId ?? null, String(ctx.trigger || 'deploy').slice(0, 32),
    candidate, level, mode, result, blocked ? 1 : 0, JSON.stringify(checks), ctx.userId ?? null);
  const record = { id: Number(info.lastInsertRowid), app: app.slug, trigger: ctx.trigger, candidate, data_classification: level, mode, result, blocked, checks };

  if (result === 'fail' || result === 'warn') {
    recordEvent({
      kind: 'release_check', severity: blocked ? 'warning' : 'info', appId: app.id, userId: ctx.userId ?? null,
      summary: `Release check ${blocked ? 'blocked' : result === 'fail' ? 'failed (not enforced)' : 'passed with warnings'} for production (${level}, ${mode})`,
      refTable: 'release_checks', refId: record.id,
      data: { failed: checks.filter((c) => c.status === 'fail').map((c) => c.id), mode },
    });
  }
  return record;
}

export function refusalMessage(record) {
  const failing = record.checks.filter((c) => c.status === 'fail');
  const lines = failing.map((c) => `- ${c.label}: ${c.reasons.join('; ')}`);
  return `Release check refused production for ${record.app} (${record.data_classification}, mode ${record.mode}):\n${lines.join('\n')}`;
}

/**
 * Run the check and throw when it refuses. 403 INTAKE_NOT_APPROVED when intake
 * is the reason, else 409 RELEASE_CHECK_FAILED. err.releaseCheck holds the
 * checklist for the route and MCP responses.
 */
export async function assertProductionRelease(ctx) {
  const record = await runReleaseCheck(ctx);
  if (!record.blocked) return record;
  const intakeFailed = record.checks[0].status === 'fail';
  const e = intakeFailed
    ? new AppError(`${record.checks[0].reasons[0]}\n${refusalMessage(record)}`, 403, 'INTAKE_NOT_APPROVED')
    : new AppError(refusalMessage(record), 409, 'RELEASE_CHECK_FAILED');
  e.releaseCheck = record;
  throw e;
}

/** Express helper: a refusal from assertProductionRelease, with its checklist. */
export function sendReleaseRefusal(res, err) {
  return res.status(err.status).json({ error: { code: err.code, message: err.message }, release_check: err.releaseCheck });
}

/**
 * The in-deploy check, run by deployApp for every production deploy before
 * any container is stopped or started. Rollbacks, and redeploys of the live
 * release by auto-heal or the bulk redeploy, are not new releases and skip it.
 */
export async function enforceReleaseCheckInDeploy({ app, deployId, releaseDir, commit, image = null, manifest = null, opts = {}, appendLog = () => {} }) {
  if (opts.releaseCheck === 'skip') return null;
  const db = getDb();
  const row = db.prepare('SELECT log, deployed_by FROM deployments WHERE id = ?').get(deployId);
  if (/^(auto-heal:|auto-queued after)/.test(row?.log || '')) return null;
  const delta = opts.releaseCheckDelta ? { mode: AUTO_PATCH_DELTA, delta: opts.releaseCheckDelta } : {};
  const record = await runReleaseCheck({ db, app, userId: row?.deployed_by ?? null, trigger: 'deploy', releaseDir, commit, image, manifest, deploymentId: deployId, ...delta });
  appendLog(`Release check #${record.id}: ${record.result} (${record.data_classification}, mode ${record.mode})`);
  for (const c of record.checks) if (c.status !== 'pass') appendLog(`  ${c.status}: ${c.label}: ${c.reasons.join('; ')}`);
  if (record.blocked) {
    const e = new Error(refusalMessage(record));
    e.releaseCheck = record;
    throw e;
  }
  return record;
}

/** The pre-existing findings an auto-patch delta check let through, from its stored record. */
export function preExistingFindings(db, releaseCheckId) {
  if (!releaseCheckId) return [];
  const r = db.prepare('SELECT checks_json FROM release_checks WHERE id = ?').get(releaseCheckId);
  if (!r) return [];
  try { return JSON.parse(r.checks_json).find((c) => c.id === 'dependencies')?.delta?.pre_existing || []; } catch { return []; }
}

export function latestReleaseCheck(db, appId) {
  const r = db.prepare('SELECT * FROM release_checks WHERE app_id = ? ORDER BY id DESC LIMIT 1').get(appId);
  return r ? hydrate(r) : null;
}

export function listReleaseChecks(db, appId, limit = 20) {
  return db.prepare('SELECT * FROM release_checks WHERE app_id = ? ORDER BY id DESC LIMIT ?').all(appId, Math.min(Math.max(Number(limit) || 20, 1), 100)).map(hydrate);
}

function hydrate(r) {
  return { ...r, blocked: !!r.blocked, checks: JSON.parse(r.checks_json), checks_json: undefined };
}

function assertCanManageExceptions(db, app, user) {
  if (isPlatformAdmin(user)) return;
  const { level } = getClassification(db, app.id);
  const policy = getClassificationPolicy(db).levels[level];
  if (policy.exceptions_by === 'platform_admin') {
    throw new AppError(`Only platform admins can record release check exceptions on ${level} apps`, 403, 'FORBIDDEN');
  }
  if (roleForUserOnApp(user, app) !== 'owner') {
    throw new AppError('Only the app owner or a platform admin can record release check exceptions', 403, 'FORBIDDEN');
  }
}

/** Accept the risk on one check, with a reason and an expiry (max 90 days). */
export function addException(db, app, { check_id, reason, expires_at, days }, user) {
  assertCanManageExceptions(db, app, user);
  if (!EXCEPTABLE.includes(check_id)) throw new AppError(`check_id must be one of ${EXCEPTABLE.join(', ')}`, 400, 'VALIDATION');
  const why = typeof reason === 'string' ? reason.trim().slice(0, 1000) : '';
  if (why.length < 10) throw new AppError('An exception needs a reason of at least 10 characters', 400, 'VALIDATION');
  let exp;
  if (expires_at) {
    exp = new Date(expires_at);
  } else {
    const d = Number(days);
    if (!Number.isFinite(d) || d <= 0) throw new AppError('Give expires_at or days', 400, 'VALIDATION');
    exp = new Date(Date.now() + d * 86400_000);
  }
  if (Number.isNaN(exp.getTime())) throw new AppError('expires_at is not a valid date', 400, 'VALIDATION');
  if (exp.getTime() <= Date.now()) throw new AppError('expires_at must be in the future', 400, 'VALIDATION');
  if (exp.getTime() > Date.now() + MAX_EXCEPTION_DAYS * 86400_000) throw new AppError(`An exception can last at most ${MAX_EXCEPTION_DAYS} days`, 400, 'VALIDATION');
  const expSql = exp.toISOString().slice(0, 19).replace('T', ' ');
  const id = Number(db.prepare('INSERT INTO release_check_exceptions (app_id, check_id, reason, expires_at, created_by) VALUES (?, ?, ?, ?, ?)')
    .run(app.id, check_id, why, expSql, user.id).lastInsertRowid);
  logAudit(user.id, app.id, 'release-check-exception-add', { id, check_id, reason: why, expires_at: expSql });
  recordEvent({ kind: 'release_check.exception', severity: 'warning', appId: app.id, userId: user.id,
    summary: `Release check exception on '${check_id}' until ${expSql}`, refTable: 'release_check_exceptions', refId: id,
    data: { check_id, expires_at: expSql } });
  return db.prepare('SELECT * FROM release_check_exceptions WHERE id = ?').get(id);
}

export function revokeException(db, app, id, user) {
  assertCanManageExceptions(db, app, user);
  const row = db.prepare('SELECT * FROM release_check_exceptions WHERE id = ? AND app_id = ?').get(id, app.id);
  if (!row) throw new AppError('Exception not found', 404, 'NOT_FOUND');
  db.prepare("UPDATE release_check_exceptions SET revoked_at = datetime('now'), revoked_by = ? WHERE id = ?").run(user.id, id);
  logAudit(user.id, app.id, 'release-check-exception-revoke', { id, check_id: row.check_id });
  recordEvent({ kind: 'release_check.exception', severity: 'info', appId: app.id, userId: user.id,
    summary: `Release check exception on '${row.check_id}' revoked`, refTable: 'release_check_exceptions', refId: id });
  return { id, revoked: true };
}
