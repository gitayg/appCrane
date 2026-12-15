// Image auto-patch: an app that runs a prebuilt image (source_type 'image')
// whose latest scan has a fixable advisory that classifyAdvisory() makes
// eligible (remote code execution, or high or critical severity) is moved to a
// newer tag of the same image (imageTags.js), sandbox first, then production,
// under the auto-patch policy (effectiveForApp, the per-app opt-out). Before
// this, every such app was listed for a person.
//
// The move, in order; the first step that does not hold ends the run:
//   1. Pick the tag: the newest tag in the same style (imageTags.pickNewerTag),
//      or the same tag when the registry has a newer image under it. Nothing
//      newer: the run waits (deferred) for upstream. A digest already tried by
//      this run is not deployed again.
//   2. Snapshot the managed databases the sandbox container uses
//      (managedDbBackup.dumpScope into DATA_DIR/auto-patch/image-runs/<run>,
//      mode 0700). An image migrates its own schema when it starts, and sandbox
//      shares production's database unless Separate sandbox database is on,
//      so the sandbox deploy is the first thing that can change production's
//      data. A production database sandbox does not use is snapshotted right
//      before the promote.
//   3. Deploy sandbox with the new tag (deployApp opts.imageRef). The app row
//      keeps its old tag until the move is applied, so nothing else ever
//      deploys an untested tag.
//   4. Rescan sandbox. At least one of the advisories the run is for must be
//      gone, and no fixable finding production does not have may be RCE or
//      high or critical. New medium and low findings of the newer base are
//      allowed and listed (release check target.allowed_added).
//   5. The release check (target kind 'image'), then promote the exact
//      sandbox digest (promoteApp), wait, health-check production.
//   6. Applied: apps.image_ref becomes the new tag and the snapshot is removed.
// Any failure after step 3 rolls sandbox (and production, if it changed) back
// to the deployment it ran, then restores the snapshot with the app stopped
// (managedDbRestoreGuard.runWithAppStopped); the state just before that restore
// is dumped next to the snapshot first, so a restore never loses data for good.
//
// Dual approval for production: the run files a promotion request
// (source 'image-patch') and ends awaiting_approval. With a database sandbox
// shares with production it does not start at all: the sandbox deploy would
// change production's database long before anyone approved.
//
// OS packages (v2.174.0): when no newer tag exists, or the newer tag a run
// already deployed did not fix the advisories, the eligible findings that sit
// in alpine, debian or ubuntu packages with a published fix are fixed with a
// package layer on the digest that runs (packageLayer.js), built and verified
// before the sandbox deploy, then the same steps 2-6 with every advisory the
// layer was for required gone. Applied: the layer becomes active for that
// digest (packageLayerStore.js), apps.image_ref is unchanged. Reverted: the
// layer is retired. A tag move that is applied retires the app's layers on
// other digests; the next scan of the new base decides whether a new layer is
// needed.
//
// No live production release: sandbox only (sandboxOnly.js), 'applied_sandbox'.
// Owners get one e-mail per run outcome (imageMail.js), as for dependency runs.
// One run per app at a time (partial unique index), and one run per
// (app, advisory set, image the environment ran).

import { createHash } from 'crypto';
import { mkdir, rm } from 'fs/promises';
import { join, resolve } from 'path';
import { getDb } from '../../db.js';
import log from '../../utils/logger.js';
import { logAudit } from '../../middleware/audit.js';
import { sendImagePatchMail } from './imageMail.js';
import { trackJob, jobStarted, setJobDetail } from '../jobHealth.js';
import { classifyAdvisory } from './classify.js';
import { effectiveForApp, POLICY_NAME } from './policy.js';
import { AUTO_PATCH_DELTA } from '../releaseCheck.js';
import { NO_PRODUCTION, liveDeployment, productionAppeared } from './sandboxOnly.js';
import { normalizeRef } from './runtimeImages.js';
import { UnsupportedRegistry } from './runtimeRegistry.js';
import { pickNewerTag, withTag } from './imageTags.js';
import { managedDbScopeFor } from '../sandboxDb.js';
import { planPackageUpgrades, layerKey, LayerRefused } from './packageLayer.js';
import * as layers from './packageLayerStore.js';

export const ACTOR = 'AppCrane image patch';
export const SWEEP_MS = 60 * 60 * 1000;
const RETRY_SOON_MS = 60 * 60 * 1000;
const WAIT_FOR_UPSTREAM_MS = 24 * 60 * 60 * 1000;
const MAX_PER_SWEEP = 3;
const CLASSIFY_TTL_MS = 6 * 60 * 60 * 1000;

const defaults = {
  now: () => Date.now(),
  pollMs: 5000,
  deployTimeoutMs: 30 * 60 * 1000,
  healthSettleMs: 5 * 60 * 1000,
  latestScan: async (db, appId, env) => (await import('../appScan.js')).latestScan(db, appId, env),
  scanApp: async (db, app, env, source) => (await import('../appScan.js')).scanApp(db, app, env, source),
  fetchAdvisories: async (ids) => (await import('../appScan.js')).fetchAdvisories(ids),
  listTags: async (ref) => (await import('./imageTags.js')).listTags(ref),
  currentDigest: async (ref) => (await import('./runtimeRegistry.js')).currentDigest(ref),
  deployApp: async (...a) => (await import('../deployer.js')).deployApp(...a),
  promoteApp: async (...a) => (await import('../deployer.js')).promoteApp(...a),
  rollbackApp: async (...a) => (await import('../deployer.js')).rollbackApp(...a),
  runReleaseCheck: async (ctx) => (await import('../releaseCheck.js')).runReleaseCheck(ctx),
  productionBaseline: async (db, app) => (await import('../releaseCheck.js')).productionBaseline(db, app),
  refuseDeployForMemory: async (ctx) => (await import('../deployer.js')).refuseDeployForMemory(ctx),
  assessRisk: async (ctx) => (await import('../redeployRisk.js')).assessRedeployRisk(ctx),
  restoreInProgress: async (slug) => (await import('../managedDbRestoreGuard.js')).restoreInProgress(slug),
  ports: async (slot) => (await import('../portAllocator.js')).getPortsForSlot(slot),
  dualApprovalOn: async (db, appId) => (await import('../productionApproval.js')).dualApprovalOn(db, appId),
  requestPromotion: async (a) => (await import('../productionApproval.js')).requestPromotion(a),
  dbRows: async (scope) => (await import('../managedDbBackup.js')).rowsForScope(scope.appId, scope.tenant),
  dumpScope: async (scope, dir, base) => (await import('../managedDbBackup.js')).dumpScope(scope, dir, base),
  snapshotDir: async (name) => {
    const dir = join(resolve(process.env.DATA_DIR || './data'), 'auto-patch', 'image-runs', String(name));
    await mkdir(dir, { recursive: true, mode: 0o700 });
    return dir;
  },
  removeDir: async (dir) => rm(dir, { recursive: true, force: true }),
  buildLayer: async (a) => (await import('./packageLayer.js')).buildPackageLayer(a),
  removeImage: async (ref) => {
    const { execFile } = await import('child_process');
    await new Promise((res) => execFile('docker', ['rmi', ref], { timeout: 60_000 }, () => res()));
  },
  restoreDbs: async ({ app, snapshot }) => {
    const { runWithAppStopped, envsForRestore } = await import('../managedDbRestoreGuard.js');
    const { restoreDatabase, dumpScope } = await import('../managedDbBackup.js');
    const tenants = [...new Set(snapshot.dumps.map((x) => x.tenant || ''))];
    const envs = envsForRestore(app.id, { tenants });
    await runWithAppStopped({ app, envs }, async () => {
      for (const t of tenants) await dumpScope({ appId: app.id, tenant: t || null }, snapshot.dir, `before-restore${t ? '-sandbox' : ''}`);
      for (const x of snapshot.dumps) {
        await restoreDatabase({ appId: app.id, tenant: x.tenant || '', engine: x.engine, expectDbName: x.db_name }, x.file);
      }
    });
  },
};

let testDeps = null;
/** Test seam: replaces any of the defaults above. */
export function _setImagePatchDepsForTests(d) { testDeps = d; classified.clear(); }
const dep = () => ({ ...defaults, ...(testDeps || {}) });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sqlTime = (ms) => new Date(ms).toISOString().slice(0, 19).replace('T', ' ');
const digestOf = (ref) => { const at = String(ref || '').indexOf('@'); return at >= 0 ? String(ref).slice(at + 1) : null; };
const findingKeys = (f) => (f.ids || []).map((id) => `${f.ecosystem}|${f.name}|${id}`);

class Outcome extends Error {
  constructor(status, reason, extra = {}) { super(reason); this.status = status; this.reason = reason; this.extra = extra; }
}
const fallback = (reason) => new Outcome('fallback', reason);
const defer = (reason, retryAfterMs = RETRY_SOON_MS) => new Outcome('deferred', reason, { retryAfterMs });

// advisory id -> { eligible, kind, at }
const classified = new Map();

// Trivy's rating, from the scan's findings, for an id OSV has no record of
// (most distribution package CVEs): CRITICAL or HIGH is eligible.
function trivySeverity(id, findings) {
  for (const f of findings || []) { const s = f?.severities?.[id]; if (s) return s; }
  return null;
}

/**
 * Classify advisory ids through OSV: { eligible: Map<id, kind>, unknown: id[] }.
 * Trivy's severity in `findings` rates only an id OSV answered with a definite
 * HTTP 404 (it has no record). An id OSV could not be asked about (timeout,
 * 5xx, a bad body) stays unknown whatever Trivy says: a lower Trivy rating must
 * never let addedFindings allow what it would otherwise refuse.
 */
async function classifyIds(ids, d, findings = []) {
  const now = d.now();
  const misses = ids.filter((id) => { const c = classified.get(id); return !c || now - c.at > CLASSIFY_TTL_MS; });
  const unknown = [];
  const notFound = new Set();
  if (misses.length) {
    const { records, failures } = await d.fetchAdvisories(misses);
    for (const id of misses) {
      const rec = records?.get(id);
      if (!rec) {
        unknown.push(id);
        if (failures?.get?.(id) === 'HTTP 404') notFound.add(id);
        continue;
      }
      const c = classifyAdvisory(rec);
      classified.set(id, { eligible: c.eligible, kind: c.kind, at: now });
    }
    if (failures?.length) log.warn(`[image-patch] ${failures.length} advisory record(s) could not be read`);
  }
  const eligible = new Map();
  const still = [];
  for (const id of ids) {
    const c = classified.get(id);
    if (c) { if (c.eligible) eligible.set(id, c.kind); continue; }
    const sev = notFound.has(id) ? trivySeverity(id, findings) : null;
    if (sev === 'CRITICAL' || sev === 'HIGH') eligible.set(id, 'high-severity');
    else if (!sev || sev === 'UNKNOWN') still.push(id);
  }
  return { eligible, unknown: unknown.filter((id) => still.includes(id)) };
}

function personReason(db, app, row) {
  if (!app.image_ref) return 'the app has no image tag on record';
  const n = normalizeRef(app.image_ref);
  if (!n.tag) return `the app is pinned to a digest (${app.image_ref}), so there is no tag to move: pick a newer image by hand`;
  if (!row.from_image) return `deployment #${row.deployment_id} has no image digest recorded: redeploy it once so the running image is known`;
  const eff = effectiveForApp(db, app);
  if (!eff.enabled) return `auto-patch is off: ${eff.reason}`;
  return null;
}

/**
 * Every image app whose latest scan of production (or of sandbox, with no
 * production release) has a fixable eligible advisory. Rows:
 * { app_id, slug, env, sandbox_only, image_ref, from_image, deployment_id,
 *   advisories, kind, findings, handling: 'auto'|'person', why }.
 */
export async function surveyImages(db = getDb(), d = dep()) {
  const rows = [];
  for (const app of db.prepare("SELECT * FROM apps WHERE source_type = 'image' ORDER BY id").all()) {
    const prod = liveDeployment(db, app.id, 'production');
    const env = prod ? 'production' : 'sandbox';
    const live = prod || liveDeployment(db, app.id, 'sandbox');
    if (!live) continue;
    const scan = await d.latestScan(db, app.id, env);
    const since = live.finished_at || live.started_at;
    if (!scan || scan.status !== 'findings' || !scan.findings_json || (since && scan.scanned_at < since)) continue;
    let findings;
    try { findings = JSON.parse(scan.findings_json); } catch { continue; }
    const ids = [...new Set(findings.filter((f) => f.fixed).flatMap((f) => f.ids || []))];
    if (!ids.length) continue;
    let cls;
    try { cls = await classifyIds(ids, d, findings); } catch (e) { log.warn(`[image-patch] ${app.slug}: advisories could not be read (${e.message})`); continue; }
    if (!cls.eligible.size) continue;
    const advisories = [...cls.eligible.keys()].sort();
    const row = {
      app_id: app.id, slug: app.slug, env, sandbox_only: !prod, image_ref: app.image_ref, from_image: live.image_ref || null,
      deployment_id: live.id, scan_id: scan.id, advisories, kind: [...cls.eligible.values()].includes('rce') ? 'rce' : 'high-severity', findings,
    };
    const why = personReason(db, app, row);
    rows.push({ ...row, handling: why ? 'person' : 'auto', why: why || (prod ? 'AppCrane moves sandbox, then production, to a newer tag of the image, or upgrades its OS packages when no tag fixes them' : `AppCrane moves sandbox to a newer tag of the image, or upgrades its OS packages; ${NO_PRODUCTION}`) });
  }
  return rows;
}

function update(db, run, fields) {
  const cols = Object.keys(fields);
  if (!cols.length) return run;
  db.prepare(`UPDATE image_patch_runs SET ${cols.map((c) => `${c} = ?`).join(', ')} WHERE id = ?`).run(...cols.map((c) => fields[c]), run.id);
  Object.assign(run, fields);
  return run;
}

export function advisoryKey(advisories) {
  return createHash('sha256').update([...advisories].sort().join(',')).digest('hex').slice(0, 32);
}

function beginRun(db, app, row, now) {
  const key = advisoryKey(row.advisories);
  const existing = db.prepare('SELECT * FROM image_patch_runs WHERE app_id = ? AND advisory_key = ? AND from_image = ?').get(app.id, key, row.from_image);
  try {
    if (existing) {
      if (existing.status !== 'deferred' || (existing.retry_after && existing.retry_after > sqlTime(now))) return null;
      const r = db.prepare(`UPDATE image_patch_runs SET status = 'running', started_at = datetime('now'), finished_at = NULL, retry_after = NULL
        WHERE id = ? AND status = 'deferred'`).run(existing.id);
      return r.changes ? db.prepare('SELECT * FROM image_patch_runs WHERE id = ?').get(existing.id) : null;
    }
    const id = db.prepare(`INSERT INTO image_patch_runs (app_id, advisory_key, advisories_json, advisory_kind, env, from_ref, from_image, status)
      VALUES (?, ?, ?, ?, ?, ?, ?, 'running')`).run(app.id, key, JSON.stringify(row.advisories), row.kind, row.env, app.image_ref, row.from_image).lastInsertRowid;
    return db.prepare('SELECT * FROM image_patch_runs WHERE id = ?').get(id);
  } catch (e) {
    if (String(e.code || '').startsWith('SQLITE_CONSTRAINT')) return null;
    throw e;
  }
}

const advisoriesOf = (run) => { try { return JSON.parse(run.advisories_json || '[]'); } catch { return []; } };
const snapshotOf = (run) => { try { return run.db_snapshot_json ? JSON.parse(run.db_snapshot_json) : null; } catch { return null; } };

/** The open request for this app and image, created when there is none. */
export function ensureRequest(db, app, run) {
  if (run.request_id) return run.request_id;
  const prior = db.prepare(`SELECT p.request_id FROM image_patch_runs p JOIN enhancement_requests r ON r.id = p.request_id
    WHERE p.app_id = ? AND p.advisory_key = ? AND p.request_id IS NOT NULL AND r.status != 'done' ORDER BY p.id DESC LIMIT 1`).get(app.id, run.advisory_key);
  if (prior) return update(db, run, { request_id: prior.request_id }).request_id;
  const ids = advisoriesOf(run);
  const message = [
    run.method === 'packages'
      ? `Upgrade the OS packages of ${run.from_ref} (${ids.length} advisor${ids.length === 1 ? 'y' : 'ies'})`
      : `Move ${run.from_ref} to a newer image (${ids.length} advisor${ids.length === 1 ? 'y' : 'ies'})`, '',
    `${app.slug} runs ${run.from_ref}, whose image has ${run.advisory_kind === 'rce' ? 'a remote-code-execution flaw' : 'flaws rated high or critical severity'} with a published fix: ${ids.slice(0, 10).join(', ')}${ids.length > 10 ? `, and ${ids.length - 10} more` : ''}.`,
    run.to_ref ? `- ${run.method === 'packages' ? 'Fix' : 'Newer image'}: ${run.to_ref}` : null,
  ].filter((l) => l !== null).join('\n');
  const id = Number(db.prepare(`INSERT INTO enhancement_requests (app_slug, user_id, user_name, message, status, kind)
    VALUES (?, NULL, ?, ?, 'new', 'image-patch')`).run(app.slug, ACTOR, message).lastInsertRowid);
  return update(db, run, { request_id: id }).request_id;
}

function addNote(db, requestId, body, resolved) {
  if (!requestId) return;
  try {
    db.prepare(`INSERT INTO enhancement_comments (enhancement_id, type, body, author_user_id, author_name, status, resolved_at)
      VALUES (?, 'note', ?, NULL, ?, ?, ?)`).run(requestId, body.slice(0, 8000), ACTOR, resolved ? 'resolved' : 'open', resolved ? sqlTime(Date.now()) : null);
  } catch (e) {
    log.warn(`[image-patch] note on request #${requestId} failed: ${e.message}`);
  }
}

function finish(db, app, run, outcome, now = Date.now()) {
  const status = outcome.status;
  if (status === 'deferred') {
    update(db, run, { status, reason: outcome.reason, finished_at: sqlTime(now), retry_after: sqlTime(now + (outcome.extra.retryAfterMs || RETRY_SOON_MS)) });
    return run;
  }
  update(db, run, { status, reason: outcome.reason || null, finished_at: sqlTime(Date.now()) });
  if (status === 'ineligible') return run;
  ensureRequest(db, app, run);
  logAudit(null, app.id, status === 'applied' || status === 'rolled_back' ? 'change.auto_approved' : status === 'applied_sandbox' ? 'change.auto_patch_sandbox_only' : status === 'awaiting_approval' ? 'change.auto_patch_awaiting_approval' : 'change.auto_patch_fallback', {
    actor: ACTOR, policy: POLICY_NAME, outcome: status, kind: 'image', advisory_kind: run.advisory_kind, advisories: advisoriesOf(run),
    from_ref: run.from_ref, from_image: run.from_image, to_ref: run.to_ref, to_image: run.to_image,
    sandbox_deployment_id: run.sandbox_deployment_id, production_deployment_id: run.production_deployment_id,
    release_check_id: run.release_check_id, request_id: run.request_id, run_id: run.id, reason: run.reason || null,
    method: run.method || 'tag', layer_id: run.layer_id || null,
  }, 'system');
  const head = status === 'applied'
    ? `${ACTOR} moved ${run.from_ref} to ${run.to_ref} under "${POLICY_NAME}" (sandbox #${run.sandbox_deployment_id}, production #${run.production_deployment_id}).${run.reason ? ` ${run.reason}` : ''}`
    : status === 'applied_sandbox'
      ? `${ACTOR} moved sandbox from ${run.from_ref} to ${run.to_ref} under "${POLICY_NAME}": ${run.reason}`
      : status === 'rolled_back'
        ? `${ACTOR} promoted ${run.to_ref} to production (#${run.production_deployment_id}) and it did not stay healthy: ${run.reason} Over to a person.`
        : status === 'awaiting_approval'
          ? `${ACTOR} moved sandbox to ${run.to_ref}: ${run.reason} Production changes when both have approved on the app's page.`
          : `${ACTOR} did not ${run.method === 'packages' ? 'upgrade the OS packages of this app' : 'move this app to a newer image'}: ${run.reason} A person must act.`;
  const done = status === 'applied' || status === 'applied_sandbox';
  addNote(db, run.request_id, head, done);
  if (done) {
    db.prepare("UPDATE enhancement_requests SET status = 'done', done_note = ? WHERE id = ? AND status != 'done'")
      .run(`Closed automatically: ${status === 'applied' ? 'production' : 'sandbox'} now runs ${run.to_ref}${status === 'applied' ? '' : `; ${NO_PRODUCTION}`}.`, run.request_id);
  }
  sendImagePatchMail(db, app, run);
  return run;
}

async function waitForDeployment(db, id, d) {
  const deadline = d.now() + d.deployTimeoutMs;
  for (;;) {
    const row = db.prepare('SELECT id, status, image_ref, finished_at FROM deployments WHERE id = ?').get(id);
    if (row && ['live', 'failed', 'rolled_back'].includes(row.status)) return row;
    if (d.now() > deadline) return row || { id, status: 'timeout' };
    await sleep(d.pollMs);
  }
}

async function productionHealthy(db, app, deployment, d) {
  const deadline = d.now() + d.healthSettleMs;
  const since = deployment.finished_at || sqlTime(d.now());
  for (;;) {
    const h = db.prepare("SELECT is_down, last_check_at FROM health_state WHERE app_id = ? AND env = 'production'").get(app.id);
    if (h && h.last_check_at && h.last_check_at >= since) return !h.is_down;
    if (d.now() > deadline) return !(h && h.is_down);
    await sleep(d.pollMs);
  }
}

async function transientBlock(db, app, d) {
  if (await d.restoreInProgress(app.slug)) return 'a database restore is running';
  const inflight = db.prepare(`SELECT id, env FROM deployments WHERE app_id = ? AND status IN ('pending','building','deploying')
    AND started_at > datetime('now', '-30 minutes') LIMIT 1`).get(app.id);
  if (inflight) return `deployment #${inflight.id} (${inflight.env}) is in progress`;
  if (db.prepare("SELECT 1 FROM auto_patch_runs WHERE app_id = ? AND status = 'running'").get(app.id)) return 'a dependency auto-patch is running on this app';
  if (db.prepare("SELECT 1 FROM runtime_patch_runs WHERE app_id = ? AND status = 'running'").get(app.id)) return 'a runtime rebuild is running on this app';
  return null;
}

async function stillAllowed(db, app, d) {
  const eff = effectiveForApp(db, app);
  if (!eff.enabled) return `auto-patch was turned off while this run was in progress (${eff.reason})`;
  if (await d.restoreInProgress(app.slug)) return 'a database restore started while this run was in progress';
  return null;
}

/** Dump the managed databases of `scope` into the run's snapshot. Returns the dump count. */
async function snapshot(db, run, scope, label, d) {
  const rows = await d.dbRows(scope);
  if (!rows.length) return 0;
  const snap = snapshotOf(run) || { dir: await d.snapshotDir(`${run.id}-${d.now()}`), dumps: [] };
  const dumps = await d.dumpScope(scope, snap.dir, label);
  snap.dumps.push(...dumps.map((x) => ({ ...x, tenant: x.tenant || '', taken_at: sqlTime(d.now()) })));
  update(db, run, { db_snapshot_json: JSON.stringify(snap) });
  return dumps.length;
}

/**
 * Put the app back where the run found it: roll the environments it changed
 * back to the deployment they ran, then restore the database snapshot. Never
 * throws; returns what happened, for the run's reason.
 */
async function revert(db, app, run, d, { sandboxTo = null, productionTo = null } = {}) {
  const parts = [];
  const fresh = db.prepare('SELECT * FROM apps WHERE id = ?').get(app.id) || app;
  for (const [env, to] of [['production', productionTo], ['sandbox', sandboxTo]]) {
    if (!to) continue;
    const now = liveDeployment(db, app.id, env);
    if (now?.id === to) continue;
    try {
      const r = await d.rollbackApp(fresh, env, to, null);
      const back = await waitForDeployment(db, Number(r.deployment_id), d);
      parts.push(back.status === 'live' ? `${env} was rolled back to deployment #${to} (#${r.deployment_id})` : `the ${env} rollback to #${to} ended ${back.status}; a person must check ${env}`);
    } catch (e) {
      parts.push(`the ${env} rollback to #${to} failed (${e.message}); a person must check ${env}`);
    }
  }
  const snap = snapshotOf(run);
  if (snap?.dumps?.length) {
    try {
      await d.restoreDbs({ app: fresh, snapshot: snap });
      const dbs = snap.dumps.map((x) => `${x.engine} ${x.db_name}`).join(', ');
      parts.push(`the database${snap.dumps.length > 1 ? 's' : ''} (${dbs}) ${snap.dumps.length > 1 ? 'were' : 'was'} restored from the snapshot taken at ${snap.dumps[0].taken_at} UTC; what was there just before the restore is kept in ${snap.dir}`);
    } catch (e) {
      parts.push(`the database restore failed (${e.message}); the snapshot taken before the move is in ${snap.dir} and a person must restore it`);
    }
  }
  return parts.length ? parts.join('; ') : 'nothing had changed';
}

async function cleanup(run, d) {
  const snap = snapshotOf(run);
  if (snap?.dir) { try { await d.removeDir(snap.dir); } catch (e) { log.warn(`[image-patch] could not remove ${snap.dir}: ${e.message}`); } }
}

/** The tag to move to: { toRef, digest } or throws an Outcome. */
async function chooseTarget(app, run, row, d) {
  const tag = normalizeRef(app.image_ref).tag;
  let tags;
  try {
    tags = await d.listTags(app.image_ref);
  } catch (e) {
    if (e instanceof UnsupportedRegistry) throw fallback(`${e.message}; a person must pick a newer image.`);
    throw defer(`the registry could not list the tags of ${app.image_ref} (${e.message}); will retry`);
  }
  const pick = pickNewerTag(tag, tags);
  const toRef = pick ? withTag(app.image_ref, pick.tag) : app.image_ref;
  let digest;
  try {
    digest = await d.currentDigest(toRef);
  } catch (e) {
    if (e instanceof UnsupportedRegistry) throw fallback(`${e.message}; a person must pick a newer image.`);
    throw defer(`the registry could not be asked about ${toRef} (${e.message}); will retry`);
  }
  if (!pick && digest === digestOf(row.from_image)) {
    return { toRef: null, why: `no newer tag of ${app.image_ref} in the same style, and ${tag} still points at the image that runs (${String(digest).slice(0, 19)})` };
  }
  if (run.to_image && digestOf(run.to_image) === digest && run.method !== 'packages') {
    return { toRef: null, why: `${toRef} is still ${String(digest).slice(0, 19)}, which this run already tried and which did not fix the advisories` };
  }
  return { toRef, digest };
}

/**
 * What a run deploys: the newer tag when there is one, otherwise a package
 * layer for the eligible findings in OS packages. Throws an Outcome when
 * neither applies.
 */
async function chooseFix(app, run, row, d) {
  const choice = await chooseTarget(app, run, row, d);
  if (choice.toRef) {
    return { method: 'tag', toRef: choice.toRef, label: choice.toRef, advisories: advisoriesOf(run), requireAll: false };
  }
  const plan = planPackageUpgrades(row.findings, row.advisories);
  if (plan.reason) throw defer(`${choice.why}, and ${plan.reason}; waiting for upstream`, WAIT_FOR_UPSTREAM_MS);
  const names = plan.packages.map((p) => `${p.name} ${p.fixed}`);
  return {
    method: 'packages', plan, toRef: app.image_ref, advisories: plan.advisories, requireAll: true, why: choice.why,
    label: `${app.image_ref} with ${names.length > 4 ? `${names.slice(0, 4).join(', ')} and ${names.length - 4} more` : names.join(', ')}`,
  };
}

/** Build (or reuse) the layer for a run; returns the layer row. Throws an Outcome. */
async function prepareLayer(db, app, row, run, fix, d) {
  const { plan } = fix;
  const key = layerKey(row.from_image, plan.distro, plan.packages);
  let layer = run.layer_id ? layers.layerById(db, run.layer_id) : null;
  if (!layer || layer.layer_key !== key || layer.status !== 'candidate') {
    layer = layers.recordCandidate(db, { appId: app.id, runId: run.id, baseRef: row.from_image, distro: plan.distro, packages: plan.packages, layerKey: key });
    update(db, run, { layer_id: layer.id });
  }
  try {
    const built = await d.buildLayer({ slug: app.slug, baseRef: row.from_image, distro: plan.distro, packages: plan.packages });
    layers.recordBuilt(db, layer.id, built);
  } catch (e) {
    layers.retire(db, layer.id, e.message);
    if (e instanceof LayerRefused || e?.code === 'LAYER_REFUSED') throw fallback(`${fix.why}; the OS-package layer was not used: ${e.message} Nothing was changed.`);
    throw defer(`${fix.why}; the OS-package layer could not be built (${e.message}); will retry`);
  }
  return layers.layerById(db, layer.id);
}

/** Classify the fixable findings `after` has and `before` does not: { bad: names, allowed: keys }. */
async function addedFindings(before, after, d) {
  const known = new Set(before.flatMap(findingKeys));
  const added = after.filter((f) => f.fixed && findingKeys(f).some((k) => !known.has(k)));
  const ids = [...new Set(added.flatMap((f) => f.ids || []))];
  if (!ids.length) return { bad: [], allowed: [] };
  const { eligible, unknown } = await classifyIds(ids, d, after);
  const bad = [];
  const allowed = [];
  for (const f of added) {
    for (const id of f.ids || []) {
      const k = `${f.ecosystem}|${f.name}|${id}`;
      if (known.has(k)) continue;
      if (eligible.has(id) || unknown.includes(id)) bad.push(`${f.name}@${f.version} (${id}${unknown.includes(id) ? ', could not be read' : ''})`);
      else allowed.push(k);
    }
  }
  return { bad, allowed };
}

async function execute(db, app, row, run, d) {
  const sandboxOnly = !!row.sandbox_only;
  const base = liveDeployment(db, app.id, sandboxOnly ? 'sandbox' : 'production');
  if (!base || base.image_ref !== row.from_image) throw defer(`${row.env} changed since its scan; looked at again after the next scan`);
  const prevSandbox = liveDeployment(db, app.id, 'sandbox');

  const fix = await chooseFix(app, run, row, d);
  const toRef = fix.label;
  // A retried run starts a new snapshot; the previous one (and the state it
  // kept before its restore) stays on disk.
  update(db, run, { to_ref: toRef, method: fix.method, db_snapshot_json: null, fixed_json: null, remaining_json: null });

  const late = await transientBlock(db, app, d);
  if (late) throw defer(`${late}; will retry`);
  for (const env of sandboxOnly ? ['sandbox'] : ['sandbox', 'production']) {
    const risk = await d.assessRisk({ db, app, env });
    if (risk?.at_risk) throw fallback(`a redeploy of ${env} would lose data (${risk.summary}); that needs a person to acknowledge it.`);
  }
  try {
    await d.refuseDeployForMemory({ db, app, env: 'sandbox', userId: null });
  } catch (e) {
    throw fallback(`the sandbox deploy was refused (${e.message}).`);
  }
  const stop = await stillAllowed(db, app, d);
  if (stop) throw fallback(`${stop}; nothing was changed.`);

  const sbScope = managedDbScopeFor(db, app, 'sandbox');
  const shared = !sbScope.tenant && (await d.dbRows(sbScope)).length > 0;
  if (!sandboxOnly && shared && await d.dualApprovalOn(db, app.id)) {
    throw fallback('production releases of this app need two approvals, and sandbox shares production\'s database, so moving sandbox first would change production\'s database before anyone approved; turn on Separate sandbox database for this app, or move the image by hand. Nothing was changed.');
  }
  let deployOpts = { imageRef: toRef };
  if (fix.method === 'packages') {
    const layer = await prepareLayer(db, app, row, run, fix, d);
    deployOpts = { imageRef: row.from_image, packageLayerId: layer.id };
  }
  try {
    await snapshot(db, run, sbScope, 'before-sandbox', d);
  } catch (e) {
    throw fallback(`the database snapshot before the move could not be taken (${e.message}); nothing was changed.`);
  }

  const sandboxId = Number(db.prepare(`INSERT INTO deployments (app_id, env, status, deployed_by, log)
    VALUES (?, 'sandbox', 'pending', NULL, ?)`).run(app.id, fix.method === 'packages'
    ? `${ACTOR}: upgrade OS packages of ${app.image_ref}: ${toRef} (${fix.advisories.length} advisories)`
    : `${ACTOR}: move ${app.image_ref} to ${toRef} (${advisoriesOf(run).length} advisories)`).lastInsertRowid);
  update(db, run, { sandbox_deployment_id: sandboxId });
  const fresh = db.prepare('SELECT * FROM apps WHERE id = ?').get(app.id);
  await Promise.resolve(d.deployApp(sandboxId, fresh, 'sandbox', await d.ports(fresh.slot), deployOpts))
    .catch((e) => log.warn(`[image-patch] sandbox deploy ${sandboxId}: ${e.message}`));
  const sb = await waitForDeployment(db, sandboxId, d);
  if (sb.image_ref) update(db, run, { to_image: sb.image_ref });
  const sbHealth = db.prepare("SELECT is_down FROM health_state WHERE app_id = ? AND env = 'sandbox'").get(app.id);
  const back = (why) => revert(db, app, run, d, { sandboxTo: prevSandbox?.id || null }).then((how) => fallback(`${why}; ${how}.`));
  if (sb.status !== 'live' || sbHealth?.is_down) {
    throw await back(`sandbox deployment #${sandboxId} (${toRef}) ${sb.status === 'live' ? 'is failing its health check' : `ended ${sb.status}`}`);
  }

  const scan = await d.scanApp(db, fresh, 'sandbox', 'auto-patch');
  if (!scan || !['ok', 'findings'].includes(scan.status)) {
    throw await back(`the scan of sandbox #${sandboxId} did not complete (${scan?.error || scan?.status || 'no result'})`);
  }
  const after = scan.findings_json ? JSON.parse(scan.findings_json) : [];
  const present = new Set(after.flatMap((f) => f.ids || []));
  const target = fix.advisories;
  const gone = target.filter((id) => !present.has(id));
  update(db, run, { fixed_json: JSON.stringify(gone), remaining_json: JSON.stringify(target.filter((id) => present.has(id))) });
  let added;
  try { added = await addedFindings(row.findings, after, d); } catch (e) { throw await back(`the advisories ${toRef} adds could not be classified (${e.message})`); }
  if (added.bad.length) {
    throw await back(`${toRef} brings ${added.bad.length} fixable finding(s) rated RCE, high or critical that ${row.env} does not have: ${added.bad.slice(0, 5).join('; ')}`);
  }
  if (fix.requireAll && gone.length < target.length) {
    const left = target.filter((id) => present.has(id));
    throw await back(`the OS-package layer passed its own version check, but the scan of sandbox #${sandboxId} still reports ${left.length} of its ${target.length} advisories (${left.slice(0, 5).join(', ')})`);
  }
  if (!gone.length) {
    const how = await revert(db, app, run, d, { sandboxTo: prevSandbox?.id || null });
    throw defer(`none of the ${target.length} advisories is gone in ${toRef}; ${how}; waiting for a newer image`, WAIT_FOR_UPSTREAM_MS);
  }
  const summary = `${gone.length} of ${target.length} advisories are gone${added.allowed.length ? `, ${added.allowed.length} new medium or low finding(s) came with the newer base` : ''}`;

  if (sandboxOnly) {
    const prod = productionAppeared(db, app.id);
    if (prod) throw await back(`production deployment #${prod.id} (${prod.status}) appeared while this run was in progress`);
    recordApplied(db, app, run, sb);
    await cleanup(run, d);
    return new Outcome('applied_sandbox', `${summary}, fixed in sandbox #${sandboxId}; ${NO_PRODUCTION}.`);
  }

  const delta = {
    baseline: await d.productionBaseline(db, fresh),
    target: { kind: 'image', from_ref: run.from_ref, to_ref: toRef, advisories: target, allowed_added: added.allowed },
  };
  const rc = await d.runReleaseCheck({ db, app: fresh, userId: null, trigger: 'image-patch', mode: AUTO_PATCH_DELTA, delta });
  update(db, run, { release_check_id: rc.id });
  if (rc.blocked || rc.result === 'fail') {
    const failing = (rc.checks || []).filter((c) => c.status === 'fail').map((c) => `${c.label}: ${c.reasons.join('; ')}`).join(' | ');
    throw await back(`release check #${rc.id} did not pass (${failing})`);
  }
  const stop2 = await stillAllowed(db, app, d);
  const prodNow = liveDeployment(db, app.id, 'production');
  const why = stop2 || (!prodNow || prodNow.id !== base.id ? `production changed while this run was in progress (it now runs deployment #${prodNow?.id ?? 'none'})` : null);
  if (why) throw await back(`${why}; nothing was promoted`);

  if (await d.dualApprovalOn(db, app.id)) {
    let filed;
    try {
      filed = await d.requestPromotion({ db, app: fresh, user: null, source: 'image-patch', sourceRunId: run.id, promoteOpts: { releaseCheckDelta: delta }, expectSandboxDeploymentId: sandboxId });
    } catch (e) {
      throw fallback(`the promotion request could not be filed (${e.message}); ${toRef} is live in sandbox #${sandboxId} and production was not touched.`);
    }
    update(db, run, { promotion_request_id: filed.request.id });
    return new Outcome('awaiting_approval', `${summary}; ${toRef} is live and healthy in sandbox #${sandboxId}; production releases of this app need approval from an app owner and a platform admin, so promotion request #${filed.request.id} is waiting for them.`);
  }

  const prodScope = managedDbScopeFor(db, app, 'production');
  if (sbScope.tenant) {
    try {
      await snapshot(db, run, prodScope, 'before-production', d);
    } catch (e) {
      throw await back(`the production database snapshot before the promote could not be taken (${e.message})`);
    }
  }
  let promoted;
  try {
    promoted = await d.promoteApp(fresh, null, { expectSandboxDeploymentId: sandboxId, releaseCheckDelta: delta });
  } catch (e) {
    throw await back(`promote was refused: ${e.message}`);
  }
  return afterPromote(db, app, run, Number(promoted.deployment_id), d, { prodBase: base.id, sandboxBase: prevSandbox?.id || null, summary });
}

/**
 * After production was promoted: wait, health-check (reverting everything when
 * it fails), then record the new tag on the app. Shared by the worker's own
 * promote and a promotion request approved later (settleApprovedRun).
 */
async function afterPromote(db, app, run, prodId, d, { prodBase = null, sandboxBase = null, summary = null } = {}) {
  update(db, run, { production_deployment_id: prodId });
  const prod = await waitForDeployment(db, prodId, d);
  if (prod.status !== 'live') {
    const how = await revert(db, app, run, d, { sandboxTo: sandboxBase });
    throw new Outcome('rolled_back', `production deployment #${prodId} ended ${prod.status}; the deploy health gate kept the previous release running; ${how}.`);
  }
  if (!(await productionHealthy(db, app, prod, d))) {
    const stop = await stillAllowed(db, app, d);
    if (stop) throw fallback(`production deployment #${prodId} failed its health check after going live, and the automatic rollback did not run because ${stop}; a person must roll production back.`);
    const how = await revert(db, app, run, d, { productionTo: prodBase, sandboxTo: sandboxBase });
    throw new Outcome('rolled_back', `production deployment #${prodId} failed its health check after going live; ${how}.`);
  }
  recordApplied(db, app, run, prod);
  await cleanup(run, d);
  return new Outcome('applied', summary ? `${summary}.` : null);
}

/**
 * The fix is applied. A tag move records the new tag on the app and retires
 * the app's package layers on other digests; a layer becomes the one plain
 * deploys of its digest get.
 */
function recordApplied(db, app, run, deployment) {
  if (run.method === 'packages') {
    layers.activate(db, run.layer_id);
    return;
  }
  db.prepare('UPDATE apps SET image_ref = ? WHERE id = ?').run(run.to_ref, app.id);
  const n = deployment?.image_ref ? layers.retireOtherBases(db, app.id, deployment.image_ref, `the app moved to ${run.to_ref}`) : 0;
  if (n) log.info(`[image-patch] ${app.slug}: ${n} package layer(s) on the previous image retired`);
}

/**
 * A run left 'awaiting_approval' whose promotion request ended. Promoted: the
 * same post-promote steps as the worker's own promote. Anything else: back to
 * a person (sandbox keeps the new image; its database is not production's).
 */
export async function settleApprovedRun(db, runId, request) {
  const d = dep();
  const run = db.prepare('SELECT * FROM image_patch_runs WHERE id = ?').get(runId);
  if (!run || run.status !== 'awaiting_approval') return null;
  const app = db.prepare('SELECT * FROM apps WHERE id = ?').get(run.app_id);
  if (!app) return null;
  let outcome;
  if (request.status !== 'promoted' || !request.result_deployment_id) {
    outcome = fallback(`promotion request #${request.id} ended ${request.status}${request.decision_note ? ` (${request.decision_note})` : ''}; production was not changed and sandbox keeps ${run.to_ref}.`);
  } else {
    try {
      outcome = await afterPromote(db, app, run, Number(request.result_deployment_id), d);
    } catch (e) {
      outcome = e instanceof Outcome ? e : fallback(`unexpected error after the approved promote: ${e.message}`);
    }
  }
  finish(db, app, run, outcome, d.now());
  return outcome;
}

/** Act on one survey row. Returns { action, reason, run_id? }. Never throws. */
export async function processApp(db, row) {
  const d = dep();
  let app;
  try {
    app = db.prepare('SELECT * FROM apps WHERE id = ?').get(row.app_id);
    if (!app) return { action: 'skip', reason: 'app not found' };
    const why = personReason(db, app, row);
    if (why) return { action: 'skip', reason: why };
    if (row.sandbox_only && liveDeployment(db, app.id, 'production')) return { action: 'skip', reason: 'the app has a production release since the check; looked at again on the next sweep' };
    const blocked = await transientBlock(db, app, d);
    if (blocked) return { action: 'skip', reason: blocked };
  } catch (e) {
    return { action: 'skip', reason: e.message };
  }
  const run = beginRun(db, app, row, d.now());
  if (!run) return { action: 'skip', reason: 'already handled for this image and advisory set, or another run is in progress' };
  let outcome;
  try {
    outcome = await execute(db, app, row, run, d);
  } catch (e) {
    outcome = e instanceof Outcome ? e : fallback(`unexpected error: ${e.message}`);
  }
  if (run.layer_id && !['applied', 'applied_sandbox', 'awaiting_approval'].includes(outcome.status)) {
    const layer = layers.layerById(db, run.layer_id);
    if (layer && layer.status !== 'active') {
      layers.retire(db, layer.id, outcome.reason);
      if (layer.layer_ref && !db.prepare('SELECT 1 FROM deployments WHERE package_layer_id = ? AND status = \'live\'').get(layer.id)) {
        await d.removeImage(layer.layer_ref).catch(() => {});
      }
    }
  }
  try {
    finish(db, app, run, outcome, d.now());
  } catch (e) {
    log.error(`[image-patch] ${app.slug} run #${run.id}: could not record the outcome: ${e.message}`);
  }
  log.info(`[image-patch] ${app.slug}: ${outcome.status}${outcome.reason ? ` (${outcome.reason})` : ''}`);
  return { action: outcome.status, reason: outcome.reason, run_id: run.id };
}

/** Mark runs a restart interrupted as fallbacks, so their lock does not outlive the process. */
export function recoverInterruptedRuns(db) {
  const rows = db.prepare("SELECT * FROM image_patch_runs WHERE status = 'running'").all();
  for (const run of rows) {
    const app = db.prepare('SELECT * FROM apps WHERE id = ?').get(run.app_id);
    const snap = snapshotOf(run);
    if (app) finish(db, app, run, fallback(`AppCrane restarted while this move was running; check the app's sandbox and production before acting${snap?.dir ? ` (the database snapshot taken before the move is in ${snap.dir})` : ''}.`));
  }
  return rows.length;
}

const RUN_COLUMNS = `p.id, p.env, p.status, p.reason, p.from_ref, p.to_ref, COALESCE(p.method, 'tag') AS method, p.advisory_kind,
  p.advisories_json, p.fixed_json, p.remaining_json, p.started_at, p.finished_at`;
const viewRun = ({ advisories_json, fixed_json, remaining_json, ...r }) => {
  const ids = (j) => { try { const v = JSON.parse(j || 'null'); return Array.isArray(v) ? v : null; } catch { return null; } };
  return { ...r, advisories: ids(advisories_json) || [], fixed: ids(fixed_json), remaining: ids(remaining_json) };
};

export function recentImageRuns(db, limit = 20) {
  return db.prepare(`SELECT ${RUN_COLUMNS}, a.slug FROM image_patch_runs p JOIN apps a ON a.id = p.app_id
    WHERE p.status != 'ineligible' ORDER BY p.id DESC LIMIT ?`).all(limit).map(viewRun);
}

/** The app's recent image runs, for its Manage page. */
export function appImageRuns(db, appId, limit = 10) {
  return db.prepare(`SELECT ${RUN_COLUMNS} FROM image_patch_runs p
    WHERE p.app_id = ? AND p.status != 'ineligible' ORDER BY p.id DESC LIMIT ?`).all(appId, limit).map(viewRun);
}

let lastSurvey = { at: null, rows: [] };
export const latestSurvey = () => lastSurvey;

let running = false;
export async function runImagePatchSweep(db = getDb()) {
  if (running) return { skipped: 'a sweep is already running' };
  running = true;
  try {
    const d = dep();
    const rows = await surveyImages(db, d);
    lastSurvey = { at: new Date(d.now()).toISOString(), rows: rows.map(({ findings, ...r }) => r) };
    const results = [];
    for (const row of rows.filter((r) => r.handling === 'auto')) {
      if (results.filter((r) => r.action !== 'skip').length >= MAX_PER_SWEEP) break;
      results.push({ app: row.slug, ...(await processApp(db, row)) });
    }
    setJobDetail('image-patch', {
      severity: rows.length ? 'warning' : 'ok',
      affected: lastSurvey.rows.map(({ advisories, ...r }) => ({ ...r, advisories: advisories.length })),
      last: results.slice(-5),
    });
    return { rows, results };
  } finally {
    running = false;
  }
}

let timer = null;
export function startImagePatchWorker() {
  if (timer) return;
  try { recoverInterruptedRuns(getDb()); } catch (e) { log.warn(`[image-patch] recovery failed: ${e.message}`); }
  jobStarted('image-patch', { cadenceMs: SWEEP_MS });
  const tick = () => trackJob('image-patch', () => runImagePatchSweep()).catch((e) => log.error(`[image-patch] sweep failed: ${e.message}`));
  setTimeout(tick, 4 * 60_000).unref?.();
  timer = setInterval(tick, SWEEP_MS);
  timer.unref?.();
  log.info('[image-patch] worker started');
}

export function stopImagePatchWorker() {
  if (timer) { clearInterval(timer); timer = null; }
}
