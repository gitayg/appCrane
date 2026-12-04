import { existsSync, readFileSync, readdirSync } from 'fs';
import { join, resolve } from 'path';
import { execFileSync } from 'child_process';
import { getDb } from '../../db.js';
import { decrypt } from '../encryption.js';
import { tokenGitEnv } from '../githubGitAuth.js';
import { githubApiBase } from '../githubApp.js';
import { planEnhancement } from './planner.js';
import { generateCode, cloneForBuild, cleanupWorkspace } from './generator.js';
import { ensureCodebaseContext } from './contextBuilder.js';
import { enqueue as enqueueWork, PRIORITY } from '../builder/appQueue.js';
import { formatToolBreadcrumb } from './toolBreadcrumb.js';
import {
  studioGit, stagedFiles, studioNpm, studioNpmCacheDir, dirsWithBuildScript, assertTopDir, pushWorkspaceCommits,
} from './workspacePush.js';
import {
  usesLocalRepo, refuseLocalRepoPhase, checkoutForAnalysis, removeAnalysisCheckout, recordAnalysisAsRequest,
} from './localAnalysis.js';
import { regularFileInside } from '../../utils/paths.js';
import { helperSandboxArgs } from '../builder/helperSandbox.js';
import { runtimeRunArgs } from '../containerRuntime.js';
import log from '../../utils/logger.js';

const POLL_MS          = parseInt(process.env.APPSTUDIO_POLL_MS || '5000', 10);
const MAX_PLAN_PARALLEL = parseInt(process.env.APPSTUDIO_MAX_PLAN_PARALLEL || '3', 10);

// formatToolBreadcrumb moved to ./toolBreadcrumb.js so the coder pipeline
// (generator.js) can use the same formatting as the planner pipeline.

let _running       = false;
let _activePlans   = 0;  // concurrent plan/revise_plan jobs (read-only, safe to parallelize)
let _activeCodeJob = false; // only one code/build/open_pr job at a time

function recoverOrphanedJobs() {
  const db = getDb();
  const stuck = db.prepare("SELECT * FROM enhancement_jobs WHERE status = 'running'").all();
  if (!stuck.length) return;

  // Get all live studio container names in one docker ps call
  let liveContainers = new Set();
  try {
    const out = execFileSync('docker', ['ps', '--format', '{{.Names}}', '--filter', 'label=appcrane.container.type=job'], { stdio: 'pipe', timeout: 8000 });
    out.toString().split('\n').forEach(n => { if (n.trim()) liveContainers.add(n.trim()); });
  } catch (_) {}

  const phaseEnhStatus = { plan: 'planning', revise_plan: 'planning', code: 'plan_approved', build: 'pushing', open_pr: 'sandbox_ready' };

  for (const job of stuck) {
    const containerName = `appcrane-studio-${job.id}`;
    if (liveContainers.has(containerName)) continue; // still running, leave it

    const enhStatus = phaseEnhStatus[job.phase] || 'planning';
    db.prepare("UPDATE enhancement_jobs SET status = 'queued', started_at = NULL, error_message = 'Recovered from orphan on restart' WHERE id = ?").run(job.id);
    db.prepare('UPDATE enhancement_requests SET status = ? WHERE id = ?').run(enhStatus, job.enhancement_id);
    log.warn(`AppStudio: orphaned job #${job.id} (phase=${job.phase}) reset to queued — container ${containerName} not found`);
  }
}

export function startWorker() {
  if (_running) return;
  _running = true;
  log.info('AppStudio worker started');
  recoverOrphanedJobs();
  tick();
}

export function stopWorker() {
  _running = false;
}

async function tick() {
  if (!_running) return;
  try {
    // Drain plan queue — run up to MAX_PLAN_PARALLEL concurrently (fire-and-forget per job)
    while (_activePlans < MAX_PLAN_PARALLEL) {
      const job = claimJob(['plan', 'revise_plan']);
      if (!job) break;
      _activePlans++;
      runJob(job).finally(() => { _activePlans--; }).catch(err => log.error(`AppStudio plan job error: ${err.message}`));
    }

    // Run at most one code/build/open_pr job at a time
    if (!_activeCodeJob) {
      const job = claimJob(['code', 'build', 'open_pr']);
      if (job) {
        _activeCodeJob = true;
        runJob(job).finally(() => { _activeCodeJob = false; }).catch(err => log.error(`AppStudio code job error: ${err.message}`));
      }
    }
  } catch (err) {
    log.error(`AppStudio worker tick error: ${err.message}`);
  }
  if (_running) setTimeout(tick, POLL_MS);
}

function claimJob(phases) {
  const db = getDb();
  const placeholders = phases.map(() => '?').join(',');
  return db.transaction(() => {
    const job = db.prepare(`
      SELECT * FROM enhancement_jobs
      WHERE status = 'queued' AND phase IN (${placeholders})
      ORDER BY id ASC LIMIT 1
    `).get(...phases);
    if (!job) return null;
    db.prepare(`
      UPDATE enhancement_jobs SET status = 'running', started_at = datetime('now') WHERE id = ?
    `).run(job.id);
    return job;
  })();
}

async function runJob(job) {
  log.info(`AppStudio job #${job.id} phase=${job.phase} enh=${job.enhancement_id}`);
  try {
    switch (job.phase) {
      case 'plan':
      case 'revise_plan':
        await handlePlan(job);
        break;
      case 'code':
        await handleCode(job);
        break;
      case 'build':
        await handleBuild(job);
        break;
      case 'open_pr':
        await handleOpenPr(job);
        break;
      default:
        throw new Error(`Unknown phase: ${job.phase}`);
    }
    finishJob(job.id, 'done', null);
  } catch (err) {
    log.error(`AppStudio job #${job.id} failed: ${err.message}`);
    finishJob(job.id, 'failed', err.message);
    getDb().prepare("UPDATE enhancement_requests SET status = 'auto_failed' WHERE id = ?")
      .run(job.enhancement_id);
  }
}

function finishJob(id, status, error) {
  getDb().prepare(`
    UPDATE enhancement_jobs SET status = ?, error_message = ?, finished_at = datetime('now')
    WHERE id = ?
  `).run(status, error, id);
}

function getEnhancement(id) {
  return getDb().prepare('SELECT * FROM enhancement_requests WHERE id = ?').get(id);
}

function getApp(slug) {
  return getDb().prepare('SELECT * FROM apps WHERE slug = ?').get(slug);
}

function getAgentContext(slug) {
  const dataDir = resolve(process.env.DATA_DIR || './data');
  const ctxPath = join(dataDir, 'apps', slug, 'agent-context.md'); // nosemgrep: path-join-resolve-traversal — slug is DB-validated regex ^[a-z0-9][a-z0-9-]*$
  return existsSync(ctxPath) ? readFileSync(ctxPath, 'utf8') : ''; // host-read-ok: DATA_DIR/apps/<slug>/agent-context.md, never mounted
}

function getRepoDir(app) {
  const dataDir = resolve(process.env.DATA_DIR || './data');
  const prodDir = join(dataDir, 'apps', app.slug, 'production'); // nosemgrep: path-join-resolve-traversal — slug is DB-validated
  const current = join(prodDir, 'current');
  if (existsSync(current)) return current;

  // Recovery: deploys are supposed to end with `production/current` pointing
  // at the just-shipped release. If the symlink is missing but exactly ONE
  // release directory exists under `production/releases/`, use it — this is
  // the "deployed but symlink lost" case (a deploy crashed between unpacking
  // and the symlink-flip step). Multiple releases or zero releases stay a
  // hard fail so we don't silently pick a stale one.
  try {
    const releasesDir = join(prodDir, 'releases');
    if (existsSync(releasesDir)) {
      const candidates = readdirSync(releasesDir).filter(n => !n.startsWith('.'));
      if (candidates.length === 1) {
        const guess = join(releasesDir, candidates[0]);
        if (existsSync(join(guess, 'package.json')) || existsSync(join(guess, 'deployhub.json'))) {
          log.warn(`AppStudio: ${app.slug} has no production/current symlink — falling back to the single release ${candidates[0]}`);
          return guess;
        }
      }
    }
  } catch (err) {
    log.warn(`AppStudio: getRepoDir recovery probe failed for ${app.slug}: ${err.message}`);
  }
  return null;
}

async function handlePlan(job) {
  const db = getDb();
  const enh = getEnhancement(job.enhancement_id);
  if (!enh) throw new Error(`Enhancement ${job.enhancement_id} not found`);
  const app = enh.app_slug ? getApp(enh.app_slug) : null;

  // A local-repo app is analyzed from its branch tip, not from a deployed
  // release, and the result becomes a new request (./localAnalysis.js).
  const local = app && usesLocalRepo(app) ? await checkoutForAnalysis(app, job.id) : null;

  const repoDir = local ? local.dir : (app ? getRepoDir(app) : null);
  if (!repoDir) {
    throw new Error(
      `No deployed code found for ${enh.app_slug}. Expected a directory at production/current ` +
      `(or exactly one release under production/releases/). Either the app has never been ` +
      `deployed, or its last deploy failed before publishing — check the deployments page.`
    );
  }

  const agentContext = enh.app_slug ? getAgentContext(enh.app_slug) : '';
  const priorComments = enh.user_comments || enh.admin_comments || null;

  // Streaming activity: tool-use breadcrumbs the UI shows below the
  // working spinner ("📖 Reading foo.ts / 🔍 Grepping 'X'") so the user
  // sees what the agent is doing during the long pause between started
  // and the first plan-text chunk. Capped at 30 entries to keep the
  // output_json blob small.
  const activity = [];
  let lastText = '';
  let lastWriteMs = 0;
  const flush = (force = false) => {
    const now = Date.now();
    if (!force && now - lastWriteMs < 600) return;
    db.prepare('UPDATE enhancement_jobs SET output_json = ? WHERE id = ?')
      .run(JSON.stringify({ streaming: true, text: lastText, activity }), job.id);
    lastWriteMs = now;
  };
  const onChunk = (fullText) => { lastText = fullText; flush(); };
  const onTool  = (ev) => {
    const line = formatToolBreadcrumb(ev);
    if (!line) return;
    activity.push(line);
    if (activity.length > 30) activity.splice(0, activity.length - 30);
    flush(true); // immediate so the user sees the breadcrumb without waiting for the next chunk
  };

  const onTokens = (total) => {
    db.prepare('UPDATE enhancement_jobs SET cost_tokens = ? WHERE id = ?').run(total, job.id);
  };

  let result;
  try {
    result = await planEnhancement({
      appSlug:       enh.app_slug,
      enhancementId: enh.id,
      request:       enh.message,
      repoDir,
      agentContext,
      priorComments,
      onChunk,
      onTokens,
      onTool,
    });
  } finally {
    if (local) removeAnalysisCheckout(local.dir);
  }

  if (local) {
    const newId = recordAnalysisAsRequest({ job, enh, app, result, head: local.head, branch: local.branch });
    log.info(`AppStudio: enh #${enh.id} for local-repo app ${app.slug} analyzed and filed as request #${newId} ($${result.costUsd.toFixed(4)})`);
    return;
  }

  const costCents = Math.ceil(result.costUsd * 100);
  db.transaction(() => {
    db.prepare(`
      UPDATE enhancement_requests
      SET status = 'pending_user_review_plan',
          ai_plan_json = ?,
          ai_cost_estimate = ?,
          cost_tokens = cost_tokens + ?,
          cost_usd_cents = cost_usd_cents + ?,
          ai_log = COALESCE(ai_log, '') || ?
      WHERE id = ?
    `).run(
      JSON.stringify(result.plan),
      JSON.stringify({ tokensIn: result.tokensIn, tokensOut: result.tokensOut, costUsd: result.costUsd }),
      result.tokensIn + result.tokensOut,
      costCents,
      `\n[${new Date().toISOString()}] Plan generated ($${result.costUsd.toFixed(4)}, ${result.tokensIn + result.tokensOut} tokens)\n${result.summary}\n`,
      job.enhancement_id,
    );
    db.prepare('UPDATE enhancement_jobs SET output_json = ?, cost_tokens = ?, cost_usd_cents = ? WHERE id = ?')
      .run(JSON.stringify(result.plan), result.tokensIn + result.tokensOut, costCents, job.id);
  })();

  log.info(`AppStudio plan ready for enh #${job.enhancement_id} ($${result.costUsd.toFixed(4)})`);
}

async function handleCode(job) {
  const db = getDb();
  const enh = getEnhancement(job.enhancement_id);
  if (!enh) throw new Error(`Enhancement ${job.enhancement_id} not found`);
  const app = enh.app_slug ? getApp(enh.app_slug) : null;
  if (!app) throw new Error(`App ${enh.app_slug} not found`);
  refuseLocalRepoPhase(app, 'code');

  const plan = JSON.parse(enh.ai_plan_json || 'null');
  if (!plan) throw new Error('No approved plan');

  db.prepare("UPDATE enhancement_requests SET status = 'coding' WHERE id = ?").run(enh.id);

  const agentContext = getAgentContext(app.slug);

  // Pre-built codebase context — lets the coder skip orientation grepping and saves tokens per run.
  // Falls back to the DB cache when the prod clone isn't on disk yet.
  let contextDoc = null;
  try {
    const repoDir = join(resolve(process.env.DATA_DIR || './data'), 'apps', app.slug, 'production', 'current');
    if (existsSync(repoDir)) {
      const result = await ensureCodebaseContext(app.slug, repoDir);
      contextDoc = result.contextDoc || null;
    } else {
      const cached = db.prepare('SELECT context_doc FROM app_codebase_context WHERE app_slug = ?').get(app.slug);
      contextDoc = cached?.context_doc || null;
    }
  } catch (_) {}

  const logLines = [];
  let codeOutputTokens = 0;
  let codeLastInputTokens = 0;

  const onLog = (line) => {
    logLines.push(line);

    // Parse Claude Code stream-json events for real-time token tracking
    try {
      const evt = JSON.parse(line);
      if (evt.type === 'result' && evt.usage) {
        const tokens = (evt.usage.input_tokens || 0) + (evt.usage.output_tokens || 0);
        const cents = evt.total_cost_usd ? Math.ceil(evt.total_cost_usd * 100) : 0;
        db.prepare('UPDATE enhancement_jobs SET cost_tokens = ?, cost_usd_cents = ? WHERE id = ?')
          .run(tokens, cents, job.id);
      } else if (evt.type === 'assistant' && evt.message?.usage) {
        const u = evt.message.usage;
        codeOutputTokens += (u.output_tokens || 0);
        codeLastInputTokens = u.input_tokens || 0;
        db.prepare('UPDATE enhancement_jobs SET cost_tokens = ? WHERE id = ?')
          .run(codeLastInputTokens + codeOutputTokens, job.id);
      }
    } catch (_) {}

    if (logLines.length % 20 === 0) {
      db.prepare('UPDATE enhancement_jobs SET output_json = ? WHERE id = ?')
        .run(JSON.stringify({ log: logLines.slice(-100) }), job.id);
    }
  };

  // Branch name is deterministic per (enh.id, app.slug) for the FIRST
  // attempt — so the operator can see the canonical name in the UI
  // without a database round-trip. On retries, a -rN suffix is added
  // so the new attempt doesn't clash with a still-open PR pointing at
  // the previous branch (the v1.27.69 safety net would otherwise
  // refuse to re-code).
  //
  // Retry count = number of prior code jobs for this enhancement, NOT
  // including the current one. So job #1 → bare name, job #2 → -r2,
  // job #3 → -r3, etc. The /recode endpoint nulls branch_name and
  // queues a new code job; that gets the next suffix here.
  const priorCodeJobs = db.prepare(
    `SELECT COUNT(*) as n FROM enhancement_jobs WHERE enhancement_id = ? AND phase = 'code' AND id < ?`,
  ).get(enh.id, job.id)?.n || 0;
  const baseBranchName = `appstudio/${enh.id}-${app.slug}`;
  const branchName     = priorCodeJobs > 0 ? `${baseBranchName}-r${priorCodeJobs + 1}` : baseBranchName;
  const commitMsg  = `appstudio: ${(plan?.summary || enh.message).slice(0, 72)}`;
  let pushConflict = false;
  let noChanges = false;
  if (priorCodeJobs > 0) onLog(`[studio:git] Retry #${priorCodeJobs + 1} — using new branch name ${branchName} (avoids the previous attempt's PR)`);

  const onCodingDone = async (workspaceDir, _branch) => {
    // Every git and npm below runs in a helper container, never on the host:
    // the workspace is the agent's, .git/ and every package.json included
    // (appstudio/workspacePush.js has the whole story).
    const git = (args, opts = {}) => studioGit(workspaceDir, args, opts);
    const npmCache = studioNpmCacheDir(app.slug);

    onLog('[studio:git] Staging all file changes…');
    git(['add', '-A']);

    let changedFiles = [];
    try { changedFiles = stagedFiles(workspaceDir); } catch (_) {}

    if (changedFiles.length === 0) {
      onLog('[studio:git] No file changes detected — enhancement may already be implemented');
      noChanges = true;
      return;
    }

    // Regenerate package-lock.json when package.json was modified so npm ci
    // inside the Docker build doesn't abort due to a stale lock file.
    // --ignore-scripts, and in a helper on the isolated app network.
    if (changedFiles.includes('package.json')) {
      onLog('[studio:git] package.json modified — regenerating package-lock.json…');
      try {
        await studioNpm(workspaceDir, ['install', '--package-lock-only', '--ignore-scripts'], {
          cacheDir: npmCache, sandbox: await helperSandboxArgs({ slug: app.slug, kind: 'npm' }), timeout: 120000,
        });
        git(['add', '--', 'package-lock.json']);
        onLog('[studio:git] package-lock.json updated and staged');
      } catch (err) {
        onLog(`[studio:git] Warning: could not regenerate package-lock.json: ${err.message}`);
      }
    }

    // Rebuild any frontend sub-workspace whose source files were touched, so a
    // checked-in dist/ stays in sync with src/. Detection: any top-level dir
    // referenced by changedFiles that has its own package.json with `scripts.build`.
    // Common case: monorepo with `client/` (React/Vue/Svelte) and a checked-in
    // `client/dist/`. Without this step, AppStudio merges src changes but the
    // deployed bundle stays stale.
    //
    // The install and the build run the agent's package.json scripts, so they
    // run in a helper container (H1) with the app's runtime: the install on the
    // isolated app network (the registry, not the databases), the build with
    // no network at all.
    const touchedTopDirs = new Set();
    for (const f of changedFiles) {
      const slash = f.indexOf('/');
      if (slash > 0) touchedTopDirs.add(f.slice(0, slash));
    }
    let rebuiltAny = false;
    const buildDirs = touchedTopDirs.size ? dirsWithBuildScript(workspaceDir, [...touchedTopDirs]) : [];
    for (const dir of buildDirs) {
      onLog(`[studio:build] ${dir}/ has a build script — running npm install && npm run build`);
      try {
        await studioNpm(workspaceDir, ['install', '--prefix', assertTopDir(dir), '--prefer-offline', '--no-audit', '--no-fund'], {
          cacheDir: npmCache, sandbox: await helperSandboxArgs({ slug: app.slug, kind: 'npm' }),
        });
        await studioNpm(workspaceDir, ['run', '--prefix', assertTopDir(dir), 'build'], {
          cacheDir: npmCache, sandbox: [...await runtimeRunArgs(app.slug), '--network', 'none'],
        });
        onLog(`[studio:build] ${dir}/ built successfully`);
        rebuiltAny = true;
      } catch (err) {
        const detail = (err.stderr?.toString() || err.stdout?.toString() || err.message || '').trim();
        onLog(`[studio:build] ${dir}/ build FAILED: ${detail.slice(0, 500)}`);
        throw new Error(`Frontend build failed in ${dir}/: ${detail.slice(0, 200)}`);
      }
    }
    if (rebuiltAny) {
      git(['add', '-A']);
      try {
        const again = stagedFiles(workspaceDir);
        changedFiles = again.length ? again : changedFiles;
      } catch (_) {}
      onLog(`[studio:git] Re-staged after build — ${changedFiles.length} file(s) total`);
    }

    onLog(`[studio:git] ${changedFiles.length} file(s) staged:\n` + changedFiles.map(f => `  + ${f}`).join('\n'));
    onLog(`[studio:git] Committing: "${commitMsg}"`);
    git(['commit', '-m', commitMsg]);
    onLog('[studio:git] Commit created');

    onLog(`[studio:git] Pushing branch ${branchName} to GitHub…`);
    // No --force fallback (v1.27.69). cloneForCode now clones FROM the
    // existing remote branch when one exists (and refuses outright if a
    // PR is already open), so this push fast-forwards in the normal
    // continuation case. Genuine divergence (someone else pushed to the
    // same branch between clone and push) is rare; treat it as a
    // re-plan signal so the operator can re-evaluate, NOT silently
    // overwrite the conflicting commits.
    //
    // The push is made from a host repo AppCrane creates for it, to
    // app.github_url — not from the workspace and not to its `origin`, which
    // the agent could have rewritten (workspacePush.pushWorkspaceCommits). The
    // credential rides in that host git's env only.
    let pushToken = null;
    let pushEnv = null;
    if (app.github_token_encrypted) {
      try {
        pushToken = decrypt(app.github_token_encrypted);
        pushEnv = tokenGitEnv(app.github_url, pushToken);
      } catch (_) { pushEnv = null; }
    }
    try {
      pushWorkspaceCommits({ workspaceDir, url: app.github_url, branchName, gitEnv: pushEnv });
      onLog(`[studio:git] Branch ${branchName} pushed`);
    } catch (_) {
      pushConflict = true;
      onLog('[studio:git] Push conflict — branch has diverged, will re-plan');
      return;
    }

    // Update DB immediately — container may still be running at this point
    db.transaction(() => {
      db.prepare('UPDATE enhancement_jobs SET output_json = ? WHERE id = ?')
        .run(JSON.stringify({ log: logLines.slice(-200), branchName }), job.id);
      db.prepare(`
        UPDATE enhancement_requests
        SET status = 'pushing', branch_name = ?, fix_version = ?,
            ai_log = COALESCE(ai_log, '') || ?
        WHERE id = ?
      `).run(
        branchName, branchName,
        `\n[${new Date().toISOString()}] Code generated and pushed to branch ${branchName}\n`,
        enh.id,
      );
    })();
    onLog(`[studio:git] Enhancement #${enh.id} status → pushing`);
  };

  // Route through the per-app queue so Improve work blocks Builder turns
  // while it's running, and any Builder turn already queued waits behind us.
  // Improve > Builder priority; FIFO within Improve.
  try {
    await enqueueWork(app.slug, {
      priority:   PRIORITY.IMPROVE,
      sourceType: 'improve',
      sourceId:   String(enh.id),
      label:      `Improve #${enh.id}: ${(plan.summary || enh.message || '').slice(0, 60)}`,
      run: () => generateCode({
        jobId: job.id,
        app,
        enhancementId: enh.id,
        plan,
        summary: plan.summary || enh.message,
        agentContext,
        contextDoc,
        enhancementMessage: enh.message,
        onLog,
        onCodingDone,
        branchName,  // pass the suffixed -rN name from handleCode (v1.27.86)
      }),
    });
  } finally {
    cleanupWorkspace(job.id);
  }

  if (noChanges) {
    const note = `\n[${new Date().toISOString()}] Claude made no file changes — enhancement appears already implemented or no action needed.\n`;
    db.prepare(`
      UPDATE enhancement_requests
      SET status = 'no_changes_needed',
          ai_log = COALESCE(ai_log, '') || ?
      WHERE id = ?
    `).run(note, enh.id);
    log.info(`AppStudio: enh #${enh.id} → no_changes_needed (no files modified by Claude)`);
    finishJob(job.id, 'done', null);
    return;
  }

  if (pushConflict) {
    const note = `\n[${new Date().toISOString()}] Push rejected — branch ${branchName} already has remote changes. Re-planning with updated context.\n`;
    db.prepare(`
      UPDATE enhancement_requests
      SET status = 'planning', ai_plan_json = NULL,
          admin_comments = COALESCE(admin_comments, '') || ?,
          ai_log = COALESCE(ai_log, '') || ?
      WHERE id = ?
    `).run(
      `\n[${new Date().toISOString()}] Note: branch ${branchName} has existing remote changes — review and incorporate if needed.`,
      note,
      enh.id,
    );
    db.prepare('INSERT INTO enhancement_jobs (enhancement_id, phase) VALUES (?, ?)').run(enh.id, 'revise_plan');
    log.info(`AppStudio: push conflict on enh #${enh.id}, re-queued for replanning`);
    finishJob(job.id, 'done', null);
    return;
  }

  db.transaction(() => {
    db.prepare('INSERT INTO enhancement_jobs (enhancement_id, phase) VALUES (?, ?)').run(enh.id, 'build');

    // Auto-replan any enhancements for the same app whose plan is now stale
    if (enh.app_slug) {
      const stale = db.prepare(`
        SELECT id FROM enhancement_requests
        WHERE app_slug = ? AND status = 'pending_user_review_plan' AND id != ?
      `).all(enh.app_slug, enh.id);
      for (const s of stale) {
        db.prepare(`
          UPDATE enhancement_requests
          SET status = 'planning', ai_plan_json = NULL,
              ai_log = COALESCE(ai_log, '') || ?
          WHERE id = ?
        `).run(`\n[${new Date().toISOString()}] Plan invalidated — new code committed for ${enh.app_slug} (enh #${enh.id}). Re-planning…\n`, s.id);
        db.prepare('INSERT INTO enhancement_jobs (enhancement_id, phase) VALUES (?, ?)').run(s.id, 'plan');
        log.info(`AppStudio: stale plan re-queued for enh #${s.id} after code commit on ${enh.app_slug}`);
      }
    }
  })();
}

async function handleBuild(job) {
  const db = getDb();
  const enh = getEnhancement(job.enhancement_id);
  if (!enh) throw new Error(`Enhancement ${job.enhancement_id} not found`);
  const app = enh.app_slug ? getApp(enh.app_slug) : null;
  if (!app) throw new Error(`App ${enh.app_slug} not found`);
  refuseLocalRepoPhase(app, 'build');

  const branchName = enh.branch_name;
  if (!branchName) throw new Error('No branch from code phase');

  db.prepare("UPDATE enhancement_requests SET status = 'building' WHERE id = ?").run(enh.id);

  const workspace = cloneForBuild(job.id, app, branchName);

  // Trigger AppCrane deploy from the workspace
  const { deployApp } = await import('../deployer.js');
  const { getPortsForSlot } = await import('../portAllocator.js');
  const ports = getPortsForSlot(app.slot);

  const deployResult = db.prepare(`
    INSERT INTO deployments (app_id, env, status, log, commit_hash)
    VALUES (?, 'sandbox', 'pending', ?, ?)
  `).run(app.id, `AppStudio enhancement #${enh.id}`, enh.branch_name || 'appstudio');

  await deployApp(deployResult.lastInsertRowid, app, 'sandbox', ports, {
    preExtractedDir: workspace,
    commitHash: enh.branch_name || 'appstudio',
  });

  db.prepare(`
    UPDATE enhancement_requests
    SET status = 'sandbox_ready', sandbox_deploy_id = ?,
        ai_log = COALESCE(ai_log, '') || ?
    WHERE id = ?
  `).run(
    deployResult.lastInsertRowid,
    `\n[${new Date().toISOString()}] Sandbox deploy #${deployResult.lastInsertRowid} triggered\n`,
    enh.id,
  );

  try { cleanupWorkspace(`build-${job.id}`); } catch (_) {}
  log.info(`AppStudio: sandbox deploy queued for enh #${enh.id}`);

  if (enh.mode === 'auto') {
    db.prepare('INSERT INTO enhancement_jobs (enhancement_id, phase) VALUES (?, ?)').run(enh.id, 'open_pr');
    log.info(`AppStudio: auto-queuing open_pr for auto-mode enh #${enh.id}`);
  }
}

export function deployedPackageVersion(slug) {
  const current = join(resolve(process.env.DATA_DIR || './data'), 'apps', slug, 'production', 'current');
  const pkgPath = join(current, 'package.json');
  // A committed symlink would put a value from a host file in the request (utils/paths.js).
  if (!regularFileInside(current, pkgPath)) return null;
  return JSON.parse(readFileSync(pkgPath, 'utf8')).version || null; // host-read-ok: production/current, a release dir AppCrane deployed
}

async function handleOpenPr(job) {
  const db = getDb();
  const enh = getEnhancement(job.enhancement_id);
  if (!enh) throw new Error(`Enhancement ${job.enhancement_id} not found`);
  const app = enh.app_slug ? getApp(enh.app_slug) : null;
  if (app) refuseLocalRepoPhase(app, 'open_pr');
  if (!app?.github_url || !enh.branch_name) throw new Error('Missing GitHub URL or branch');

  // Capture logs into the job's output_json so the UI detail panel shows PR and deploy progress.
  const logLines = [];
  const onLog = (line) => {
    if (!line) return;
    logLines.push(line);
    log.info(`AppStudio[open_pr]: ${line}`);
    try {
      db.prepare('UPDATE enhancement_jobs SET output_json = ? WHERE id = ?')
        .run(JSON.stringify({ log: logLines.slice(-200) }), job.id);
    } catch (_) {}
  };

  const plan = JSON.parse(enh.ai_plan_json || '{}');

  let token = null;
  if (app.github_token_encrypted) {
    try { token = decrypt(app.github_token_encrypted); } catch (_) {}
  }

  const m = app.github_url.match(/github\.com[/:]([^/]+)\/([^/]+?)(?:\.git)?$/);
  if (!m) throw new Error('Could not parse GitHub URL');
  const [, owner, repo] = m;

  const headers = {
    Accept: 'application/vnd.github.v3+json',
    'User-Agent': 'AppCrane-AppStudio',
    'Content-Type': 'application/json',
  };
  if (token) headers.Authorization = `token ${token}`;

  const prBody = [
    `## ${plan.summary || enh.message}`,
    '',
    '### Files changed',
    ...(plan.files_to_change || []).map(f => `- \`${f.path}\` (${f.action}): ${f.rationale}`),
    '',
    '### Test plan',
    plan.test_plan || 'Manual verification in sandbox.',
    '',
    `Generated by AppStudio (enhancement #${enh.id})`,
  ].join('\n');

  const { openPullRequest } = await import('../githubPullRequest.js');
  const pr = await openPullRequest({
    owner, repo, token,
    head: enh.branch_name,
    base: app.branch || 'main',
    title: `appstudio: ${plan.summary?.slice(0, 60) || enh.message.slice(0, 60)}`,
    body: prBody,
    userAgent: 'AppCrane-AppStudio',
  });
  if (pr.reused) onLog?.('[studio:git] PR already exists for this branch — looking it up…');
  if (pr.reused) onLog?.(`[studio:git] Reusing existing PR #${pr.number}: ${pr.html_url}`);
  const prUrl = pr.html_url;
  const prNumber = pr.number;
  log.info(`AppStudio: PR #${prNumber} opened for enh #${enh.id}: ${prUrl}`);

  db.prepare(`
    UPDATE enhancement_requests
    SET status = 'pr_open', pr_url = ?,
        ai_log = COALESCE(ai_log, '') || ?
    WHERE id = ?
  `).run(prUrl, `\n[${new Date().toISOString()}] PR opened: ${prUrl}\n`, enh.id);

  // Merge the PR on GitHub
  const mergeRes = await fetch(`${githubApiBase()}/repos/${owner}/${repo}/pulls/${prNumber}/merge`, {
    method: 'PUT',
    headers,
    body: JSON.stringify({
      commit_title: `appstudio: ${plan.summary?.slice(0, 60) || enh.message.slice(0, 60)}`,
      commit_message: `Merged by AppCrane AppStudio (enhancement #${enh.id})`,
      merge_method: 'squash',
    }),
  });
  const mergeData = await mergeRes.json();

  if (!mergeRes.ok) {
    throw new Error(`GitHub PR merge failed: ${mergeData.message || mergeRes.status}`);
  }

  db.prepare(`
    UPDATE enhancement_requests
    SET status = 'merged',
        ai_log = COALESCE(ai_log, '') || ?
    WHERE id = ?
  `).run(`\n[${new Date().toISOString()}] PR #${prNumber} merged: ${mergeData.sha || ''}\n`, enh.id);

  log.info(`AppStudio: PR #${prNumber} merged for enh #${enh.id}`);
  onLog?.(`[studio] ✅ Merged — triggering production deploy…`);

  try {
    const { closeRequest } = await import('../github/issuesMirror.js');
    closeRequest(app, { id: enh.id, status: 'merged' }, { resolution: `Resolved by AppStudio.`, prUrl }).catch(() => {});
  } catch (_) {}

  // Dual approval for production: the merge does not ship. Production waits
  // for a promotion request that an app owner and a platform admin approve.
  const { dualApprovalOn } = await import('../productionApproval.js');
  if (dualApprovalOn(db, app.id)) {
    log.info(`AppStudio: enh #${enh.id} merged; production not deployed (dual approval is on for ${app.slug})`);
    onLog?.(`[studio] Merged. Production releases of this app need approval from an app owner and a platform admin: deploy to sandbox and request a promotion from the dashboard.`);
    return;
  }

  // Auto-deploy to production from the default branch after merge
  try {
    const { deployApp } = await import('../deployer.js');
    const { getPortsForSlot } = await import('../portAllocator.js');
    const ports = getPortsForSlot(app.slot);
    const deployResult = db.prepare(`
      INSERT INTO deployments (app_id, env, status, log, commit_hash)
      VALUES (?, 'production', 'pending', ?, ?)
    `).run(app.id, `AppStudio enhancement #${enh.id} — auto deploy after merge`, mergeData.sha || 'appstudio');
    await deployApp(deployResult.lastInsertRowid, app, 'production', ports);
    onLog?.(`[studio] ✅ Deployed to production (${app.slug})`);

    // Capture the released version from the deployed package.json so the UI can
    // show "v1.2.3" instead of a dead branch name after merge.
    let releasedVersion = null;
    try {
      const version = deployedPackageVersion(app.slug);
      if (version) {
        releasedVersion = `v${version}`;
        db.prepare('UPDATE enhancement_requests SET fix_version = ? WHERE id = ?').run(releasedVersion, enh.id);
      }
      // Fallback to short SHA if no package.json version exists
      if (!releasedVersion && mergeData.sha) {
        releasedVersion = mergeData.sha.slice(0, 7);
        const cur = db.prepare('SELECT fix_version FROM enhancement_requests WHERE id = ?').get(enh.id);
        if (!cur?.fix_version || cur.fix_version.startsWith('appstudio/')) {
          db.prepare('UPDATE enhancement_requests SET fix_version = ? WHERE id = ?').run(releasedVersion, enh.id);
        }
      }
    } catch (verr) {
      log.warn(`AppStudio: could not capture fix_version for enh #${enh.id}: ${verr.message}`);
    }

    if (releasedVersion) onLog?.(`[studio] 📦 Released as ${releasedVersion} — live on production`);
    onLog?.(`[studio] 🔄 Refresh this panel to see the final status`);
  } catch (err) {
    log.warn(`AppStudio: auto production deploy failed for enh #${enh.id}: ${err.message}`);
    onLog?.(`[studio] ⚠️ Production deploy failed: ${err.message} — deploy manually from the dashboard`);
  }
}
