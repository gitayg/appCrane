import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'fs';
import { execFileSync } from 'child_process';
import { join } from 'path';
import { fileURLToPath } from 'url';

// Every code path that can start a production release must answer to dual
// approval (services/productionApproval.js). deployApp refuses a production
// deploy that is not an approved promotion or a redeploy of the live release,
// so a forgotten path fails rather than ships; this test makes the forgetting
// visible earlier. Every server file (tracked, or new and not ignored) that calls deployApp( or
// promoteApp( must be listed here, with the gate call it makes or the reason
// it is exempt. A new caller fails this test until it is classified.

const REPO = fileURLToPath(new URL('..', import.meta.url));

const CALLERS = {
  'server/services/productionApproval.js': { gate: ['approvedPromotionId'], why: 'the gate itself: promotes only an approved request, pinned to its sandbox deployment' },
  'server/services/deployer.js': { gate: ['assertPromotionApproved', 'assertProductionDeployApproved'], why: 'promoteApp and deployApp check every production release; rollbackApp passes rollback: true' },
  'server/routes/deploy.js': { gate: ['assertDirectProductionAllowed', 'dualApprovalOn', 'requestPromotion'], why: 'POST /deploy/production and /deploy/upload refuse; POST /promote creates a request' },
  'server/services/mcpTools.js': { gate: ['assertDirectProductionAllowed', 'requestPromotion'], min: { assertDirectProductionAllowed: 4 }, why: 'appcrane_deploy, appcrane_deploy_artifact and appcrane_push_staged_file (outside /data) refuse production; appcrane_promote creates a request' },
  'server/services/artifactDeploy.js': { gate: ['assertDirectProductionAllowed'], why: 'shared by the upload route and appcrane_deploy_artifact' },
  'server/services/deployTrigger.js': { gate: ['dualApprovalOn'], why: 'deploy-on-push (GitHub webhook, GitHub App, local managed push) skips production' },
  'server/services/autoPatch/worker.js': { gate: ['dualApprovalOn', 'requestPromotion'], why: 'files a promotion request instead of promoting' },
  'server/services/autoPatch/runtimeWorker.js': { gate: ['dualApprovalOn', 'requestPromotion'], why: 'files a promotion request instead of promoting' },
  'server/services/autoPatch/imageWorker.js': { gate: ['dualApprovalOn', 'requestPromotion'], why: 'files a promotion request instead of promoting; the sandbox deploy is sandbox only' },
  'server/services/appstudio/worker.js': { gate: ['dualApprovalOn'], why: 'the post-merge production deploy is skipped' },
  'server/services/appRename.js': { gate: ['dualApprovalOn', 'restorePlan'], why: 'production is redeployed from its live release, not the branch tip' },
  'server/services/containerRecovery.js': { gate: ["releaseCheck: 'skip'"], why: 'exempt: re-runs the live deployment (auto-heal)' },
  'server/index.js': { gate: ["releaseCheck: 'skip'"], why: 'exempt: boot-time bulk redeploy pinned to the live commit; without one deployApp refuses it' },
  'server/services/previews/index.js': { gate: ["'sandbox'"], why: 'sandbox only; deployApp also refuses production for a preview' },
  'server/services/builder/githubRelease.js': { gate: ["'sandbox'"], why: 'sandbox only' },
};

const CALL = /\b(deployApp|promoteApp)\s*\(/;

function trackedServerFiles() {
  return execFileSync('git', ['ls-files', '--cached', '--others', '--exclude-standard', 'server'], { cwd: REPO, encoding: 'utf8' })
    .split('\n').filter((f) => f.endsWith('.js') && !f.startsWith('server/migrations/'));
}

function callsIn(src) {
  return src.split('\n').filter((l) => {
    const t = l.trim();
    if (t.startsWith('//') || t.startsWith('*') || t.startsWith('/*')) return false;
    return CALL.test(t.replace(/'[^']*'|`[^`]*`/g, ''));
  });
}

test('every server file that starts a deploy or a promote is classified for dual approval', () => {
  const found = trackedServerFiles().filter((f) => callsIn(readFileSync(join(REPO, f), 'utf8')).length);
  const unlisted = found.filter((f) => !CALLERS[f]);
  assert.deepEqual(unlisted, [], `new deployApp/promoteApp caller(s): classify them in CALLERS and gate them (productionApproval.js): ${unlisted.join(', ')}`);
  const stale = Object.keys(CALLERS).filter((f) => !found.includes(f));
  assert.deepEqual(stale, [], `listed but no longer calling deployApp/promoteApp: ${stale.join(', ')}`);
});

test('each classified caller still makes its gate call', () => {
  for (const [file, spec] of Object.entries(CALLERS)) {
    const src = readFileSync(join(REPO, file), 'utf8');
    for (const g of spec.gate) {
      const n = src.split(g).length - 1;
      assert.ok(n >= (spec.min?.[g] ?? 1), `${file} must call ${g} (${spec.why}); found ${n}`);
    }
  }
});
