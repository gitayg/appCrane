import { Router } from 'express';
import { execFile } from 'child_process';
import { rmSync } from 'fs';
import { join, resolve } from 'path';
import { requireAuth } from '../../middleware/auth.js';
import { revokeAllCoderMcpKeys } from '../../services/coderMcpKey.js';
import log from '../../utils/logger.js';
import { proRequiredError } from '../required.js';

// The coder without AppCrane Pro (the fail-closed stub; the real module is the
// overlay's server/pro/features/coder.js, with the same exports). Coder
// sessions, helper containers, Ask, AppStudio agent runs, the Crew app coder,
// per-user Claude tokens, per-app Claude credentials and the platform
// Anthropic key's route are all Pro, so:
//
//   - every coder route answers 402 PRO_REQUIRED behind its usual sign-in
//     (/api/coder, /api/ask, /api/appstudio, /api/me/claude-token,
//     /api/apps/:slug/claude-credentials);
//   - at boot every coder MCP key still open is revoked (routes/mcp.js refuses
//     any that arrives anyway), and the containers AppCrane labels as coder or
//     coder-helper containers (CODER_CONTAINER_TYPES) are removed; no other
//     container is looked at;
//   - no coder container can start: the code that starts them is not here;
//   - nothing stored is deleted: sessions, per-user tokens, per-app
//     credentials, the platform key's ciphertext and the workspaces on disk
//     stay as they are, so installing Pro brings them back.

export const FEATURE = 'coder';
// What public code may use from this feature: the real module must export
// every name here (the registry refuses to load it otherwise).
export const PRO_INTERFACE = Object.freeze([
  'available',
  'coderRouter', 'askRouter', 'appstudioRouter', 'meClaudeTokenRouter', 'appCredentialsRouter',
  'sweepLegacyAskSessions', 'recoverOrphans', 'startAppStudioWorker', 'startCrewAppCoder',
  'refreshCodebaseContext', 'evict', 'isCoderBusy', 'coderState', 'removeCrewTaskHome',
]);
export const available = false;

// The `appcrane.container.type` label of every container the coder side
// starts: the per-app coder container ('app'), Ask, the AppStudio job,
// context and plan agents, the Crew app coder, and the workspace git/npm helper.
export const CODER_CONTAINER_TYPES = Object.freeze(['app', 'ask', 'job', 'context', 'plan', 'crew-coder', 'workspace-helper']);

const defaultDocker = (args) => new Promise((res, rej) => {
  execFile('docker', args, { timeout: 20_000 }, (err, stdout, stderr) => (err ? rej(new Error(String(stderr || '').trim() || err.message)) : res(String(stdout).trim())));
});
let docker = defaultDocker;
/** Test seam. */
export function _setDockerForTests(fn) { docker = fn || defaultDocker; }

const refuse = (req, res, next) => next(proRequiredError(FEATURE));

export const coderRouter = Router();
coderRouter.use(requireAuth, refuse);

export const askRouter = Router();
askRouter.use(requireAuth, refuse);

export const appstudioRouter = Router();
appstudioRouter.use(requireAuth, refuse);

// Mounted behind the public guards (routes/me.js requireMe, routes/apps.js
// requireAuth + requireAppAccess).
export const meClaudeTokenRouter = Router();
meClaudeTokenRouter.use(refuse);

export const appCredentialsRouter = Router({ mergeParams: true });
appCredentialsRouter.use(refuse);

/**
 * Boot: remove the ask-sessions directory earlier versions left, which can
 * hold a tokenized clone URL. A credential on disk is not data to keep, so
 * this runs with or without Pro (the Pro Ask does the same).
 */
export async function sweepLegacyAskSessions() {
  try {
    rmSync(join(resolve(process.env.DATA_DIR || './data'), 'ask-sessions'), { recursive: true, force: true });
  } catch (e) {
    log.warn(`AskClaude: could not remove the old ask-sessions directory: ${e.message}`);
  }
}

/**
 * Boot: revoke every open coder MCP key and remove the coder containers a
 * previous process (with Pro) left. Returns what it did. Never throws.
 */
export async function recoverOrphans() {
  let revoked = 0;
  try { revoked = revokeAllCoderMcpKeys(); } catch (e) { log.warn(`[pro] coder: could not revoke coder MCP keys: ${e.message}`); }
  const removed = [];
  for (const type of CODER_CONTAINER_TYPES) {
    let names = [];
    try {
      names = (await docker(['ps', '-a', '--format', '{{.Names}}', '--filter', `label=appcrane.container.type=${type}`]))
        .split('\n').map((s) => s.trim()).filter(Boolean);
    } catch (_) { continue; }
    for (const n of names) {
      try { await docker(['rm', '-f', n]); removed.push(n); } catch (_) { /* gone already */ }
    }
  }
  if (revoked || removed.length) {
    log.warn(`[pro] coder: AppCrane Pro is not available; revoked ${revoked} coder MCP key(s) and removed ${removed.length} coder container(s) (sessions, tokens and workspaces kept)`);
  }
  return { revoked, removed };
}

export async function startAppStudioWorker() {}

export async function startCrewAppCoder() {}

/** After a production deploy: no AppStudio context agent without Pro. */
export async function refreshCodebaseContext() {}

export async function evict() {}

export async function isCoderBusy() {
  return false;
}

/** Auto-patch: there is no live coder container without Pro. */
export async function coderState() {
  return { live: false };
}

/** A deleted Crew task's coder home: Pro's boot sweep removes any left. */
export async function removeCrewTaskHome() {
  return false;
}
