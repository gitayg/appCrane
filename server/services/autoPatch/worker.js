// Auto-patch: the policy that approves, in place of a person, a dependency
// bump fixing a remote-code-execution advisory, or one rated high or critical
// (classify.js), on a crane-hosted app. Medium and low stay with people.
//
// Scope: vulnerability requests (vulnRequests.js) still in triage, on managed
// apps whose repository is on this host. GitHub-backed, upload and image apps
// are never touched. Every guardrail below must hold; the first one that does
// not hands the request back to the human flow with the reason as a note, and
// nothing further happens. A guardrail that only time can satisfy (cooldown,
// an unreachable OSV or registry) defers the request instead.
//
// An app with no live production release is fixed in sandbox only
// (sandboxOnly.js): the branch tip must be exactly the commit live in sandbox,
// and the run ends 'applied_sandbox', never a promote or a promotion request.
//
// One run per app at a time: a partial unique index on auto_patch_runs allows
// one 'running' row per app, so the lock holds across processes too.

import { getDb } from '../../db.js';
import log from '../../utils/logger.js';
import { logAudit } from '../../middleware/audit.js';
import { trackJob, jobStarted, setJobDetail } from '../jobHealth.js';
import { classifyAdvisory } from './classify.js';
import { effectiveForApp, POLICY_NAME } from './policy.js';
import { verifyNpmBump, NPM_HELPER_MEMORY_MB } from './npmBump.js';
import { vetChain } from './chainVet.js';
import { lockingNpmProjects } from './npmProjects.js';
import { sendAutoPatchMail, runLockfiles, runClassification } from './mail.js';
import { deploymentCommit, isFullSha } from './commits.js';
import { AUTO_PATCH_DELTA, preExistingFindings, compareSandboxScans } from '../releaseCheck.js';
import { NO_PRODUCTION, liveDeployment, productionAppeared } from './sandboxOnly.js';
import { unsupportedEcosystem, registryName, bareVersion, toolVersion, locateProjects, bumpProjects, describeMoved } from './ecosystemPlan.js';

export const ACTOR = 'AppCrane auto-patch';
export const SWEEP_MS = 15 * 60 * 1000;
const RETRY_SOON_MS = 60 * 60 * 1000;
const MAX_PER_SWEEP = 10;

const defaults = {
  now: () => Date.now(),
  pollMs: 5000,
  deployTimeoutMs: 30 * 60 * 1000,
  healthSettleMs: 5 * 60 * 1000,
  fetchAdvisories: async (ids) => (await import('../appScan.js')).fetchAdvisories(ids),
  queryOsv: async (pkgs) => (await import('../appScan.js')).queryOsv(pkgs),
  versionInfo: async (name, version, ecosystem = 'npm') => (ecosystem === 'npm'
    ? (await import('./registry.js')).npmVersionInfo(name, version)
    : (await import('./ecoRegistry.js')).versionInfoFor(ecosystem, name, version)),
  versionList: async (name, ecosystem = 'npm', opts = {}) => (ecosystem === 'npm'
    ? (await import('./registry.js')).npmVersionList(name)
    : (await import('./ecoRegistry.js')).versionListFor(ecosystem, name, opts)),
  runBump: async (a) => (await import('./npmBump.js')).runNpmBump(a),
  runGoBump: async (a) => (await import('./goBump.js')).runGoBump(a),
  runCargoBump: async (a) => (await import('./cargoBump.js')).runCargoBump(a),
  branchHead: async (app, branch) => (await import('../managedRepo.js')).localBranchHeadSha(app, branch),
  readFile: async (app, path, branch) => (await import('../managedRepo.js')).readManagedRepoFile(app, path, { branch }),
  listDir: async (app, dir, branch) => (await import('../managedRepo.js')).listManagedRepoDir(app, dir, { branch }),
  push: async (app, files, opts) => (await import('../managedRepo.js')).pushFilesToManagedRepo(app, files, opts),
  deployApp: async (...a) => (await import('../deployer.js')).deployApp(...a),
  promoteApp: async (...a) => (await import('../deployer.js')).promoteApp(...a),
  rollbackApp: async (...a) => (await import('../deployer.js')).rollbackApp(...a),
  runReleaseCheck: async (ctx) => (await import('../releaseCheck.js')).runReleaseCheck(ctx),
  productionBaseline: async (db, app) => (await import('../releaseCheck.js')).productionBaseline(db, app),
  sandboxBaseline: async (db, app) => (await import('../releaseCheck.js')).sandboxBaseline(db, app),
  admitHelper: async (ctx) => (await import('../memoryAdmission.js')).admitContainer(ctx),
  refuseDeployForMemory: async (ctx) => (await import('../deployer.js')).refuseDeployForMemory(ctx),
  assessRisk: async (ctx) => (await import('../redeployRisk.js')).assessRedeployRisk(ctx),
  restoreInProgress: async (slug) => (await import('../managedDbRestoreGuard.js')).restoreInProgress(slug),
  coderState: async (slug) => {
    const { getContainer } = await import('../builder/appContainer.js');
    const c = getContainer(slug);
    if (!c) return { live: false };
    if (c.busy) return { live: true, busy: true };
    const { listWorkspaceChanges } = await import('../builder/gitOps.js');
    return { live: true, dirty: listWorkspaceChanges(c.workspaceDir).length > 0 };
  },
  usesLocalRepo: async (app) => (await import('../managedRepo.js')).usesLocalRepo(app),
  resolveCommit: async (slug, hash) => (await import('./commits.js')).resolveCommitExact(slug, hash),
  dualApprovalOn: async (db, appId) => (await import('../productionApproval.js')).dualApprovalOn(db, appId),
  requestPromotion: async (a) => (await import('../productionApproval.js')).requestPromotion(a),
};

let testDeps = null;
/** Test seam: replaces any of the defaults above. */
export function _setAutoPatchDepsForTests(d) { testDeps = d; }
const dep = () => ({ ...defaults, ...(testDeps || {}) });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sqlTime = (ms) => new Date(ms).toISOString().slice(0, 19).replace('T', ' ');

export function parseVulnKey(key) {
  const v = JSON.parse(key);
  if (!Array.isArray(v) || v.length !== 4) throw new Error('not a vulnerability request key');
  return { appId: Number(v[0]), ecosystem: String(v[1]), name: String(v[2]), advisoryId: String(v[3]) };
}

class Outcome extends Error {
  constructor(status, reason, extra = {}) { super(reason); this.status = status; this.reason = reason; this.extra = extra; }
}
const fallback = (reason, extra) => new Outcome('fallback', reason, extra);
const defer = (reason, retryAfterMs) => new Outcome('deferred', reason, { retryAfterMs });
const ineligible = (reason, extra) => new Outcome('ineligible', reason, extra);

/** Requests the worker may look at now. */
export function candidateRequests(db, now = Date.now()) {
  return db.prepare(`
    SELECT r.id, r.app_slug, r.vuln_key FROM enhancement_requests r
    WHERE r.vuln_key IS NOT NULL AND r.status = 'new' AND r.validated_at IS NULL
      AND NOT EXISTS (
        SELECT 1 FROM auto_patch_runs p WHERE p.request_id = r.id
          AND NOT (p.status = 'deferred' AND (p.retry_after IS NULL OR p.retry_after <= ?)))
    ORDER BY r.id
  `).all(sqlTime(now));
}

function findFinding(db, appId, ecosystem, name, advisoryId, firstEnv) {
  const rows = db.prepare(`
    SELECT s.env, s.findings_json FROM app_vuln_scans s
    WHERE s.app_id = ? AND s.id = (
      SELECT id FROM app_vuln_scans WHERE app_id = s.app_id AND env = s.env AND status IN ('ok', 'findings')
      ORDER BY scanned_at DESC, id DESC LIMIT 1)
    ORDER BY CASE s.env WHEN ? THEN 0 ELSE 1 END
  `).all(appId, firstEnv);
  for (const r of rows) {
    for (const f of r.findings_json ? JSON.parse(r.findings_json) : []) {
      if (f.ecosystem === ecosystem && f.name === name && (f.ids || []).includes(advisoryId)) return { ...f, env: r.env };
    }
  }
  return null;
}

async function transientBlock(db, app, d) {
  if (await d.restoreInProgress(app.slug)) return 'a database restore is running';
  const inflight = db.prepare(`SELECT id, env FROM deployments WHERE app_id = ? AND status IN ('pending','building','deploying')
    AND started_at > datetime('now', '-30 minutes') LIMIT 1`).get(app.id);
  if (db.prepare("SELECT 1 FROM runtime_patch_runs WHERE app_id = ? AND status = 'running'").get(app.id)) return 'a runtime rebuild is running on this app';
  if (db.prepare("SELECT 1 FROM image_patch_runs WHERE app_id = ? AND status = 'running'").get(app.id)) return 'an image move is running on this app';
  if (inflight) return `deployment #${inflight.id} (${inflight.env}) is in progress`;
  let coder;
  try { coder = await d.coderState(app.slug); } catch (e) { return `could not read the coder workspace (${e.message})`; }
  if (coder?.busy) return 'a coder session is working on this app';
  if (coder?.dirty) return 'a coder session has uncommitted work on this app';
  return null;
}

function beginRun(db, app, req, key) {
  const existing = db.prepare('SELECT * FROM auto_patch_runs WHERE request_id = ?').get(req.id);
  try {
    if (existing) {
      const r = db.prepare(`UPDATE auto_patch_runs SET status = 'running', started_at = datetime('now'), finished_at = NULL, retry_after = NULL, lockfiles_json = NULL, also_moved = NULL
        WHERE id = ? AND status = 'deferred'`).run(existing.id);
      return r.changes ? db.prepare('SELECT * FROM auto_patch_runs WHERE id = ?').get(existing.id) : null;
    }
    const id = db.prepare(`INSERT INTO auto_patch_runs (app_id, request_id, advisory_id, ecosystem, package, status)
      VALUES (?, ?, ?, ?, ?, 'running')`).run(app.id, req.id, key.advisoryId, key.ecosystem, key.name).lastInsertRowid;
    return db.prepare('SELECT * FROM auto_patch_runs WHERE id = ?').get(id);
  } catch (e) {
    if (String(e.code || '').startsWith('SQLITE_CONSTRAINT')) return null;
    throw e;
  }
}

function update(db, run, fields) {
  const cols = Object.keys(fields);
  if (!cols.length) return run;
  db.prepare(`UPDATE auto_patch_runs SET ${cols.map((c) => `${c} = ?`).join(', ')} WHERE id = ?`).run(...cols.map((c) => fields[c]), run.id);
  Object.assign(run, fields);
  return run;
}

function addNote(db, requestId, body, resolved) {
  if (!requestId) return;
  try {
    const id = db.prepare(`INSERT INTO enhancement_comments (enhancement_id, type, body, author_user_id, author_name, status, resolved_at)
      VALUES (?, 'note', ?, NULL, ?, ?, ?)`).run(requestId, body.slice(0, 8000), ACTOR, resolved ? 'resolved' : 'open', resolved ? sqlTime(Date.now()) : null).lastInsertRowid;
    return id;
  } catch (e) {
    log.warn(`[auto-patch] note on request #${requestId} failed: ${e.message}`);
  }
}

function approvalDetail(db, run, outcome) {
  const preExisting = preExistingFindings(db, run.release_check_id);
  return {
    actor: ACTOR, policy: POLICY_NAME, outcome, advisory: run.advisory_id, advisory_kind: runClassification(run)?.kind || null,
    why: runClassification(run)?.why || null, ecosystem: run.ecosystem, package: run.package,
    from_version: run.from_version, to_version: run.to_version, commit: run.commit_sha,
    sandbox_deployment_id: run.sandbox_deployment_id, production_deployment_id: run.production_deployment_id,
    release_check_id: run.release_check_id, request_id: run.request_id, run_id: run.id, reason: run.reason || null,
    ...(runLockfiles(run).length ? { lockfiles: runLockfiles(run) } : {}),
    ...(run.also_moved ? { also_moved: run.also_moved } : {}),
    ...(preExisting.length ? { pre_existing_findings: preExisting } : {}),
  };
}

function finish(db, app, run, outcome, now = Date.now()) {
  const status = outcome.status;
  if (status === 'deferred') {
    const firstDefer = !run.reason || run.reason !== outcome.reason;
    update(db, run, { status, reason: outcome.reason, finished_at: sqlTime(now), retry_after: sqlTime(now + (outcome.extra.retryAfterMs || RETRY_SOON_MS)) });
    if (firstDefer && outcome.extra.note) addNote(db, run.request_id, `${ACTOR}: ${outcome.reason}`, false);
    return run;
  }
  update(db, run, { status, reason: outcome.reason || null, finished_at: sqlTime(Date.now()), ...(outcome.extra.fields || {}) });
  if (status === 'ineligible') return run;

  if (status === 'applied' || status === 'rolled_back') {
    logAudit(null, app.id, 'change.auto_approved', approvalDetail(db, run, status), 'system');
  } else if (status === 'applied_sandbox') {
    logAudit(null, app.id, 'change.auto_patch_sandbox_only', approvalDetail(db, run, status), 'system');
  } else if (status === 'awaiting_approval') {
    logAudit(null, app.id, 'change.auto_patch_awaiting_approval', { ...approvalDetail(db, run, status), promotion_request_id: run.promotion_request_id }, 'system');
  } else {
    logAudit(null, app.id, 'change.auto_patch_fallback', approvalDetail(db, run, status), 'system');
  }
  const head = status === 'applied'
    ? `${ACTOR} applied ${run.package} ${run.from_version} → ${run.to_version}${runLockfiles(run).length ? ` in ${runLockfiles(run).join(', ')}` : ''} under "${POLICY_NAME}" (commit ${String(run.commit_sha).slice(0, 12)}, sandbox #${run.sandbox_deployment_id}, production #${run.production_deployment_id}). This request closes itself when the next scan no longer finds the advisory.`
    : status === 'applied_sandbox'
    ? `${ACTOR} applied ${run.package} ${run.from_version} → ${run.to_version}${runLockfiles(run).length ? ` in ${runLockfiles(run).join(', ')}` : ''} in sandbox only under "${POLICY_NAME}" (commit ${String(run.commit_sha).slice(0, 12)}, sandbox #${run.sandbox_deployment_id}): ${run.reason} This request closes itself when no environment's latest scan finds the advisory.`
    : status === 'rolled_back'
      ? `${ACTOR} promoted ${run.package} ${run.from_version} → ${run.to_version} to production (#${run.production_deployment_id}); it failed its health check and production was rolled back. ${run.reason || ''} Over to a person.`
      : status === 'awaiting_approval'
        ? `${ACTOR} prepared ${run.package} ${run.from_version} → ${run.to_version} (commit ${String(run.commit_sha).slice(0, 12)}): ${run.reason} Production changes when both have approved on the app's page.`
        : `${ACTOR} did not apply this fix: ${run.reason} The request is back on the human flow.`;
  const moved = run.also_moved && run.commit_sha ? ` The resolver also moved what the fixed version requires: ${run.also_moved}.` : '';
  addNote(db, run.request_id, head + moved, status === 'applied' || status === 'applied_sandbox');
  sendAutoPatchMail(db, app, run);
  return run;
}

async function waitForDeployment(db, id, d) {
  const deadline = d.now() + d.deployTimeoutMs;
  for (;;) {
    const row = db.prepare('SELECT id, status, commit_hash, commit_sha, finished_at FROM deployments WHERE id = ?').get(id);
    if (row && ['live', 'failed', 'rolled_back'].includes(row.status)) return row;
    if (d.now() > deadline) return row || { id, status: 'timeout' };
    await sleep(d.pollMs);
  }
}

// Commits are compared as full 40-hex SHAs and nothing else (commits.js).
const exactCommit = (a, b) => isFullSha(a) && a === b;

async function readJson(d, app, path, branch) {
  try { return (await d.readFile(app, path, branch)).content; } catch (e) {
    if (e.code === 'FILE_NOT_FOUND' || e.status === 404) return null;
    throw e;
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

/**
 * Null when the run may still act on production; otherwise why not. Read
 * again right before a promote or a rollback, because a person can turn the
 * policy off, opt the app out or start a restore while a sandbox build runs.
 */
async function stillAllowed(db, app, d) {
  const eff = effectiveForApp(db, app);
  if (!eff.enabled) return `auto-patch was turned off while this run was in progress (${eff.reason})`;
  if (await d.restoreInProgress(app.slug)) return 'a database restore started while this run was in progress';
  return null;
}

async function revertCommit(d, app, branch, commit, files, run, why = 'sandbox deploy failed') {
  return (await pushRevert(d, app, branch, commit, files, run, why)).note;
}

async function pushRevert(d, app, branch, commit, files, run, why) {
  try {
    const r = await d.push(app, files, {
      branch, expectParent: commit, deployOnPush: false,
      message: `${ACTOR}: revert ${run.package} ${run.to_version} (${why})`,
    });
    return { sha: r.commit.sha, note: 'the bump commit was reverted' };
  } catch (e) {
    return { sha: null, note: `the bump commit could not be reverted (${e.message}); it is still on the branch` };
  }
}

async function deploySandbox(db, d, app, run, commit, message, opts) {
  const id = Number(db.prepare(`INSERT INTO deployments (app_id, env, status, commit_hash, commit_message, deployed_by, log)
    VALUES (?, 'sandbox', 'pending', ?, ?, NULL, ?)`).run(app.id, commit, message, `${ACTOR}: ${run.advisory_id}`).lastInsertRowid);
  if (!opts) update(db, run, { sandbox_deployment_id: id });
  const { getPortsForSlot } = await import('../portAllocator.js');
  const fresh = db.prepare('SELECT * FROM apps WHERE id = ?').get(app.id);
  await Promise.resolve(d.deployApp(id, fresh, 'sandbox', getPortsForSlot(fresh.slot), opts)).catch((e) => log.warn(`[auto-patch] sandbox deploy ${id}: ${e.message}`));
  const row = await waitForDeployment(db, id, d);
  const down = !!db.prepare("SELECT is_down FROM health_state WHERE app_id = ? AND env = 'sandbox'").get(app.id)?.is_down;
  return { id, row, fresh, healthy: row.status === 'live' && !down };
}

/**
 * The undo of a sandbox-only run. Sandbox is the only place the app runs, so
 * the reverted commit is deployed there too, which also leaves the branch tip
 * and sandbox on the same commit for the next fix.
 */
async function revertAndRedeploy(db, d, app, branch, commit, files, run) {
  const { sha, note } = await pushRevert(d, app, branch, commit, files, run, 'the fix did not pass in sandbox');
  if (!sha) return `${note}, so sandbox was not redeployed; a person must check sandbox`;
  if (await d.restoreInProgress(app.slug)) return `${note}, but sandbox was not redeployed because a database restore is running; a person must redeploy sandbox`;
  const back = await deploySandbox(db, d, app, run, sha, `revert ${run.package} to ${run.from_version}`, { targetCommit: sha });
  return back.healthy
    ? `${note} and sandbox was redeployed without it (#${back.id})`
    : `${note}, but redeploying sandbox without it (#${back.id}) ${back.row.status === 'live' ? 'is failing its health check' : `ended ${back.row.status}`}; a person must check sandbox`;
}

async function execute(db, app, req, run, key, d) {
  const prodLive = liveDeployment(db, app.id, 'production');
  const sandboxOnly = !prodLive;
  const finding = findFinding(db, app.id, key.ecosystem, key.name, key.advisoryId, sandboxOnly ? 'sandbox' : 'production');
  if (!finding) throw ineligible('no environment\'s latest scan still reports this advisory');
  update(db, run, { from_version: finding.version, to_version: finding.fixed || null });

  const { records, failures } = await d.fetchAdvisories([key.advisoryId]);
  if (failures?.size || !records?.get(key.advisoryId)) throw defer('the OSV advisory could not be read; will retry', RETRY_SOON_MS);
  const cls = classifyAdvisory(records.get(key.advisoryId));
  update(db, run, { classification_json: JSON.stringify(cls) });
  if (!cls.eligible) throw ineligible(cls.reason);

  const eco = key.ecosystem;
  const unsupported = unsupportedEcosystem(eco);
  if (unsupported) throw fallback(unsupported);
  if (!finding.fixed) throw fallback('OSV publishes no fixed version for this advisory.');
  if (eco === 'Go' && /\+incompatible$/.test(String(finding.version))) throw fallback(`${key.name} ${finding.version} is a +incompatible (pre-modules) version; a person must apply this fix.`);
  // Versions in OSV's form for the registry and the pick (Go without "v"),
  // in the tool's form for the bump, the scan and the record (Go "v1.2.3").
  const bare = (v) => bareVersion(eco, v);
  const tool = (v) => toolVersion(eco, v);
  const fixed = bare(finding.fixed);
  const registry = registryName(eco);
  const queryOsv = async (pkgs) => {
    const r = await d.queryOsv(pkgs.map((p) => ({ ...p, ecosystem: eco, version: tool(p.version) })));
    return r?.ok ? { ...r, findings: r.findings.map((f) => ({ ...f, version: bare(f.version) })) } : r;
  };

  const q = await queryOsv([{ name: key.name, version: fixed }]);
  if (!q.ok) throw defer(`OSV could not be asked about ${key.name}@${tool(fixed)}; will retry`, RETRY_SOON_MS);

  const cooldownMs = effectiveForApp(db, app).policy.cooldown_hours * 3600_000;
  let published, deprecated;
  try { ({ published, deprecated } = await d.versionInfo(key.name, fixed, eco)); } catch (e) {
    if (/not on the npm registry/.test(e.message) || e.notPublished) throw fallback(e.message);
    throw defer(`${registry} did not say when ${key.name}@${tool(fixed)} was published; will retry`, RETRY_SOON_MS);
  }
  let target = fixed;
  // A fix its own maintainers withdrew is not shipped (lodash 4.18.0: "Bad
  // release. Please use lodash@4.17.21 instead."); the next clean release in
  // the same major is, when OSV and the cooldown allow it. The same goes for a
  // fix with advisories of its own (fastify 5.12.5, vite 6.4.4).
  const advisories = [...new Set(q.findings.flatMap((f) => f.ids))];
  if (deprecated || q.findings.length) {
    let versions;
    try { versions = await d.versionList(key.name, eco, { fixed }); } catch (e) {
      if (e.notPublished) throw fallback(e.message);
      throw defer(`${registry} did not list the releases of ${key.name}; will retry`, RETRY_SOON_MS);
    }
    const { pickReplacementVersion } = await import('./pickVersion.js');
    const pick = await pickReplacementVersion({ name: key.name, fixed, deprecated, advisories, versions, queryOsv, cooldownMs, now: d.now(), ecosystem: key.ecosystem });
    if (!pick.ok && pick.kind === 'person') throw fallback(pick.reason);
    if (!pick.ok) {
      const o = defer(pick.reason, pick.retryAfterMs || RETRY_SOON_MS);
      o.extra.note = !!pick.retryAfterMs;
      throw o;
    }
    target = pick.version;
    published = pick.published;
  }
  target = tool(target);
  update(db, run, { to_version: target });
  const readyAt = published.getTime() + cooldownMs;
  if (d.now() < readyAt) {
    const o = defer(`${key.name}@${target} was published ${published.toISOString()}; the policy waits ${cooldownMs / 3600_000}h, so it is applied after ${new Date(readyAt).toISOString()}.`, readyAt - d.now());
    o.extra.note = true;
    throw o;
  }

  const branch = app.branch || 'main';
  const tip = await d.branchHead(app, branch);
  // The bump is built on the branch tip and promoted, so everything on the tip
  // reaches production with it. Only a tip that IS production may be patched:
  // a commit a person released to sandbox but never promoted is unreviewed for
  // production, and auto-patch must not be the thing that ships it.
  // With no production release the same holds for sandbox: only a tip sandbox
  // already runs, so nothing undeployed rides along with the bump.
  const baseEnv = sandboxOnly ? 'sandbox' : 'production';
  const base = prodLive || liveDeployment(db, app.id, 'sandbox');
  if (!base) throw fallback(`${NO_PRODUCTION} and no live sandbox release either, so there is nothing auto-patch may build on; a person must deploy the app first.`);
  if (!(base.commit_sha || base.commit_hash)) {
    throw fallback(`${baseEnv} deployment #${base.id} is live but has no commit recorded, so auto-patch cannot prove what ${baseEnv} runs${sandboxOnly ? ` (${NO_PRODUCTION})` : ''}; a person must redeploy ${baseEnv} first.`);
  }
  const baseSha = await deploymentCommit(app.slug, base, d.resolveCommit);
  if (!baseSha) {
    throw fallback(`${baseEnv} deployment #${base.id} records commit ${base.commit_hash}, which does not name exactly one commit in the repository (missing or ambiguous); a person must check ${baseEnv}.`);
  }
  if (sandboxOnly && !exactCommit(tip, baseSha)) {
    throw fallback(`the branch has changes that are not live in sandbox (${branch} is at ${String(tip).slice(0, 12)}, sandbox deployment #${base.id} runs ${baseSha.slice(0, 12)}); a person must deploy them to sandbox first.`);
  }
  if (!exactCommit(tip, baseSha)) {
    throw fallback(`the branch has changes that are not in production (${branch} is at ${String(tip).slice(0, 12)}, production deployment #${base.id} runs ${baseSha.slice(0, 12)}); a person must promote them first.`);
  }
  const locate = eco === 'npm' ? lockingNpmProjects : (a) => locateProjects({ ...a, ecosystem: eco, target });
  const found = await locate({
    name: key.name, version: finding.version,
    read: (path) => readJson(d, app, path, branch),
    list: async (dir) => { try { return await d.listDir(app, dir, branch); } catch (e) { if (e.code === 'FILE_NOT_FOUND' || e.status === 404) return null; throw e; } },
  });
  if (!found.ok) throw fallback(found.reason);
  const projects = found.projects;
  update(db, run, { lockfiles_json: JSON.stringify(projects.map((p) => p.lockPath)) });

  const before = sandboxOnly ? await d.sandboxBaseline(db, app) : null;
  if (before && !before.ok) throw defer(`sandbox could not be scanned before the fix (${before.error}); will retry`, RETRY_SOON_MS);

  const admit = async (memoryMb, tool = 'npm') => {
    try {
      await d.admitHelper({ name: 'appcrane-auto-patch', memoryMb, cpus: 1, kind: 'auto-patch', slug: app.slug, appId: app.id, automatic: true, what: 'auto-patch', onWarn: 'silent' });
    } catch (e) {
      throw defer(`the server has no room for the ${tool} helper right now (${e.message}); will retry`, RETRY_SOON_MS);
    }
  };
  const bumped = [];
  let other = null;
  if (eco === 'npm') {
    const chain = new Map();
    for (const p of projects) {
      await admit(NPM_HELPER_MEMORY_MB);
      let after;
      try {
        after = await d.runBump({ packageJson: p.pkgText, packageLock: p.lockText, name: key.name, version: target, mode: p.mode, workspace: p.workspace, from: finding.version });
      } catch (e) {
        throw fallback(`${e.message} (in ${p.lockPath})`);
      }
      const verdict = verifyNpmBump({ before: { packageJson: p.pkgText, packageLock: p.lockText }, after, name: key.name, fromVersion: finding.version, toVersion: target, mode: p.mode, workspace: p.workspace });
      if (!verdict.ok) throw fallback(`the bump of ${p.lockPath} changed more than ${key.name}: ${verdict.problems.slice(0, 5).join('; ')}.`);
      for (const m of verdict.moved) chain.set(`${m.name} ${m.from} ${m.to}`, m);
      bumped.push({ ...p, after });
    }
    // What the fix alone requires moved with it: each moved version passes the
    // fixed version's own checks (chainVet.js) before anything is pushed.
    if (chain.size) {
      const vet = await vetChain({ target: `${key.name}@${target}`, moved: [...chain.values()], queryOsv, versionInfo: (n, v) => d.versionInfo(n, v, 'npm'), cooldownMs, now: d.now() });
      if (!vet.ok && vet.kind === 'person') throw fallback(vet.reason);
      if (!vet.ok) {
        const o = defer(vet.reason, vet.retryAfterMs || RETRY_SOON_MS);
        o.extra.note = !!vet.retryAfterMs;
        throw o;
      }
      update(db, run, { also_moved: describeMoved([...chain.values()].map((m) => ({ module: m.name, from: m.from, to: m.to }))) });
    }
  } else {
    other = await bumpProjects({
      ecosystem: eco, projects, name: key.name, from: finding.version, to: target,
      admit: (mb) => admit(mb, eco === 'Go' ? 'Go' : 'Cargo'), runGoBump: d.runGoBump, runCargoBump: d.runCargoBump,
    });
    if (!other.ok) throw fallback(other.reason);
    if (other.moved.length) update(db, run, { also_moved: describeMoved(other.moved) });
  }

  const late = await transientBlock(db, app, d);
  if (late) throw defer(`${late}; will retry`, RETRY_SOON_MS);
  for (const env of sandboxOnly ? ['sandbox'] : ['sandbox', 'production']) {
    const risk = await d.assessRisk({ db, app, env });
    if (risk?.at_risk) throw fallback(`a redeploy of ${env} would lose data (${risk.summary}); that needs a person to acknowledge it.`);
  }

  // Sandbox is where this run ends, so the switch, the opt-out and a restore
  // are read again before it rather than before a promote.
  if (sandboxOnly) {
    const stop = await stillAllowed(db, app, d);
    if (stop) throw fallback(`${stop}; nothing was changed.`);
  }

  const files = other ? other.files : [];
  const original = other ? other.original : [];
  for (const p of bumped) {
    files.push({ path: p.lockPath, content: p.after.packageLock });
    original.push({ path: p.lockPath, content: p.lockText });
    if (p.mode === 'direct' || p.after.packageJson !== p.pkgText) {
      files.push({ path: p.pkgPath, content: p.after.packageJson });
      original.push({ path: p.pkgPath, content: p.pkgText });
    }
    for (const m of p.after.manifests || []) { files.push({ path: m.path, content: m.content }); original.push({ path: m.path, content: m.before }); }
  }
  let pushed;
  try {
    pushed = await d.push(app, files, {
      branch, expectParent: tip, deployOnPush: false, actorId: null,
      message: `${ACTOR}: bump ${key.name} ${finding.version} -> ${target} (${key.advisoryId})\n\nIn ${runLockfiles(run).join(', ')}.\n${run.also_moved ? `Also moved by the resolver: ${run.also_moved}.\n` : ''}Approved by ${POLICY_NAME}.`,
    });
  } catch (e) {
    if (e.code === 'BRANCH_MOVED') throw defer(`the branch moved while the bump was prepared (${e.message}); will retry`, 10 * 60 * 1000);
    throw e;
  }
  const commit = pushed.commit.sha;
  update(db, run, { commit_sha: commit });

  try {
    await d.refuseDeployForMemory({ db, app, env: 'sandbox', userId: null });
  } catch (e) {
    const note = await revertCommit(d, app, branch, commit, original, run);
    throw fallback(`the sandbox deploy was refused (${e.message}); ${note}.`);
  }
  const untouched = sandboxOnly ? NO_PRODUCTION : 'production was not touched';
  const { id: sandboxId, row: sb, fresh, healthy } = await deploySandbox(db, d, app, run, commit, `bump ${key.name} to ${target}`);
  if (!healthy) {
    const note = sandboxOnly ? await revertAndRedeploy(db, d, app, branch, commit, original, run) : await revertCommit(d, app, branch, commit, original, run);
    throw fallback(`sandbox deployment #${sandboxId} ${sb.status === 'live' ? 'is failing its health check' : `ended ${sb.status}`}; ${untouched} and ${note}.`);
  }
  if (!exactCommit(await deploymentCommit(app.slug, sb, d.resolveCommit), commit)) throw fallback(`sandbox deployment #${sandboxId} built ${sb.commit_hash}, not the bump commit ${commit.slice(0, 12)} (another push landed); ${untouched}.`);

  const fixTarget = { kind: 'npm', ecosystem: key.ecosystem, name: key.name, advisory: key.advisoryId, version: finding.version };
  if (sandboxOnly) {
    const verdict = await compareSandboxScans(before, await d.sandboxBaseline(db, fresh), fixTarget);
    if (!verdict.ok) {
      const note = await revertAndRedeploy(db, d, app, branch, commit, original, run);
      throw fallback(`the scan of sandbox #${sandboxId} after the fix did not pass (${verdict.why}); ${untouched} and ${note}.`);
    }
    const prod = productionAppeared(db, app.id);
    if (prod) throw fallback(`production deployment #${prod.id} (${prod.status}) appeared while this run was in progress; nothing was promoted. The fix is live in sandbox #${sandboxId} and on ${branch}; a person must promote it.`);
    return new Outcome('applied_sandbox', `fixed in sandbox #${sandboxId}; ${NO_PRODUCTION}.`);
  }

  const delta = { baseline: await d.productionBaseline(db, fresh), target: fixTarget };
  const rc = await d.runReleaseCheck({ db, app: fresh, userId: null, trigger: 'auto-patch', mode: AUTO_PATCH_DELTA, delta });
  update(db, run, { release_check_id: rc.id });
  if (rc.blocked || rc.result === 'fail') {
    const failing = rc.checks.filter((c) => c.status === 'fail').map((c) => `${c.label}: ${c.reasons.join('; ')}`).join(' | ');
    throw fallback(`release check #${rc.id} did not pass (${failing}); the fix is live in sandbox #${sandboxId} and production was not touched.`);
  }

  const stop = await stillAllowed(db, app, d);
  const prodNow = liveDeployment(db, app.id, 'production');
  const why = stop || (!prodNow || !exactCommit(await deploymentCommit(app.slug, prodNow, d.resolveCommit), tip)
    ? `production changed while this run was in progress (it now runs deployment #${prodNow?.id ?? 'none'})` : null);
  if (why) {
    const note = await revertCommit(d, app, branch, commit, original, run, 'not promoted');
    throw fallback(`${why}; nothing was promoted (the fix is live in sandbox #${sandboxId}) and ${note}.`);
  }

  // Dual approval for production: this policy approves for no one. The fix
  // waits in sandbox for an app owner and a platform admin; the request
  // carries the same pin and release-check delta the promote below would use.
  if (await d.dualApprovalOn(db, app.id)) {
    let filed;
    try {
      filed = await d.requestPromotion({ db, app: fresh, user: null, source: 'auto-patch', sourceRunId: run.id, promoteOpts: { releaseCheckDelta: delta }, expectSandboxDeploymentId: sandboxId });
    } catch (e) {
      throw fallback(`the promotion request could not be filed (${e.message}); the fix is live in sandbox #${sandboxId} and production was not touched.`);
    }
    update(db, run, { promotion_request_id: filed.request.id });
    return new Outcome('awaiting_approval', `the fix is live and healthy in sandbox #${sandboxId}; production releases of this app need approval from an app owner and a platform admin, so promotion request #${filed.request.id} is waiting for them.`);
  }

  let promoted;
  try {
    promoted = await d.promoteApp(fresh, null, { expectSandboxDeploymentId: sandboxId, releaseCheckDelta: delta });
  } catch (e) {
    throw fallback(`promote was refused: ${e.message}`);
  }
  return afterPromote(db, app, run, Number(promoted.deployment_id), d, fresh);
}

/**
 * Everything after production was promoted: wait for the deploy, health-check
 * it, and roll back when it fails. Shared by the worker's own promote and a
 * promotion request approved later (settleApprovedRun), so both end the same.
 */
async function afterPromote(db, app, run, prodId, d, fresh = app) {
  update(db, run, { production_deployment_id: prodId });
  const prod = await waitForDeployment(db, prodId, d);
  if (prod.status !== 'live') {
    throw new Outcome('rolled_back', `production deployment #${prodId} ended ${prod.status}; the deploy health gate kept the previous release running.`);
  }
  if (!(await productionHealthy(db, app, prod, d))) {
    const stopRollback = await stillAllowed(db, app, d);
    if (stopRollback) {
      throw fallback(`production deployment #${prodId} failed its health check after going live, and the automatic rollback did not run because ${stopRollback}; a person must roll production back.`);
    }
    let how;
    try { const r = await d.rollbackApp(fresh, 'production', null, null); how = `rolled back to deployment #${r.rollback_to} (#${r.deployment_id})`; } catch (e) { how = `the rollback failed: ${e.message}`; }
    throw new Outcome('rolled_back', `production deployment #${prodId} failed its health check after going live; ${how}.`);
  }
  return new Outcome('applied', null);
}

/**
 * A run left 'awaiting_approval' whose promotion request ended. Promoted: the
 * same post-promote steps as the worker's own promote (afterPromote). Anything
 * else: back to the human flow. Recorded with finish(): audit, note, e-mail.
 */
export async function settleApprovedRun(db, runId, request) {
  const d = dep();
  const run = db.prepare('SELECT * FROM auto_patch_runs WHERE id = ?').get(runId);
  if (!run || run.status !== 'awaiting_approval') return null;
  const app = db.prepare('SELECT * FROM apps WHERE id = ?').get(run.app_id);
  if (!app) return null;
  let outcome;
  if (request.status !== 'promoted' || !request.result_deployment_id) {
    outcome = fallback(`promotion request #${request.id} ended ${request.status}${request.decision_note ? ` (${request.decision_note})` : ''}; production was not changed.`);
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

/** Look at one request. Returns { action, reason, run_id? }. Never throws. */
export async function processRequest(db, req) {
  const d = dep();
  let key, app;
  try {
    key = parseVulnKey(req.vuln_key);
    app = db.prepare('SELECT * FROM apps WHERE id = ?').get(key.appId);
    if (!app || app.slug !== req.app_slug) return { action: 'skip', reason: 'app not found' };
    let local = false;
    try { local = await d.usesLocalRepo(app); } catch (_) { local = false; }
    if (!local) return { action: 'skip', reason: 'not a crane-hosted (local repository) app' };
    const eff = effectiveForApp(db, app);
    if (!eff.enabled) return { action: 'skip', reason: `auto-patch is off: ${eff.reason}` };
    const blocked = await transientBlock(db, app, d);
    if (blocked) return { action: 'skip', reason: blocked };
  } catch (e) {
    return { action: 'skip', reason: e.message };
  }
  const run = beginRun(db, app, req, key);
  if (!run) return { action: 'skip', reason: 'another auto-patch is running on this app' };
  let outcome;
  try {
    outcome = await execute(db, app, req, run, key, d);
  } catch (e) {
    outcome = e instanceof Outcome ? e : fallback(`unexpected error: ${e.message}`);
  }
  try {
    finish(db, app, run, outcome, d.now());
  } catch (e) {
    log.error(`[auto-patch] ${app.slug} run #${run.id}: could not record the outcome: ${e.message}`);
  }
  log.info(`[auto-patch] ${app.slug} request #${req.id}: ${outcome.status}${outcome.reason ? ` (${outcome.reason})` : ''}`);
  return { action: outcome.status, reason: outcome.reason, run_id: run.id };
}

/** Mark runs a restart interrupted as fallbacks, so their lock does not outlive the process. */
export function recoverInterruptedRuns(db) {
  const rows = db.prepare("SELECT * FROM auto_patch_runs WHERE status = 'running'").all();
  for (const run of rows) {
    const app = db.prepare('SELECT * FROM apps WHERE id = ?').get(run.app_id);
    if (!app) continue;
    finish(db, app, run, fallback('AppCrane restarted while this auto-patch was running; check the app\'s sandbox and production before acting.'));
  }
  return rows.length;
}

let running = false;
export async function runAutoPatchSweep(db = getDb()) {
  if (running) return { skipped: 'a sweep is already running' };
  running = true;
  const results = [];
  try {
    const seen = new Set();
    for (const req of candidateRequests(db, dep().now())) {
      if (results.filter((r) => r.action !== 'skip').length >= MAX_PER_SWEEP) break;
      if (seen.has(req.app_slug)) continue;
      const r = await processRequest(db, req);
      results.push({ request_id: req.id, app: req.app_slug, ...r });
      if (r.action !== 'skip' && r.action !== 'ineligible') seen.add(req.app_slug);
    }
    setJobDetail('auto-patch', { looked_at: results.length, last: results.slice(-5) });
    return { results };
  } finally {
    running = false;
  }
}

let timer = null;
export function startAutoPatchWorker() {
  if (timer) return;
  try { recoverInterruptedRuns(getDb()); } catch (e) { log.warn(`[auto-patch] recovery failed: ${e.message}`); }
  jobStarted('auto-patch');
  const tick = () => trackJob('auto-patch', () => runAutoPatchSweep()).catch((e) => log.error(`[auto-patch] sweep failed: ${e.message}`));
  setTimeout(tick, 60_000).unref?.();
  timer = setInterval(tick, SWEEP_MS);
  timer.unref?.();
  log.info('[auto-patch] worker started');
}

export function stopAutoPatchWorker() {
  if (timer) { clearInterval(timer); timer = null; }
}
