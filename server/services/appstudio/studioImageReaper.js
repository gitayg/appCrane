// The coder's agent image (appcrane-studio:latest, built by ensureStudioImage
// from infra/studio.Dockerfile) installs @anthropic-ai/claude-code unpinned, so
// the Claude Code in it is whatever was newest when it was built. Nothing ever
// rebuilt it while its version label matched, so a host kept the CLI it first
// built with. Once no container from it has run for the idle window, this
// removes it, and the next coder, plan, Ask or context job rebuilds it with the
// newest Claude Code.
//
// No caller may find the image gone between "ensure" and "docker run":
// ensureStudioImage touches lastInUse first and then waits for a removal that
// is already in flight, and the removal re-reads lastInUse in the same tick it
// starts `docker rmi`. So either the removal sees the touch and skips, or the
// ensure sees the removal and rebuilds. A container created meanwhile makes
// `docker rmi` (never -f) fail, which counts as "in use".

import { execFile } from 'child_process';
import { withPrune } from '../buildGate.js';
import log from '../../utils/logger.js';

export const STUDIO_IMAGE = process.env.APPSTUDIO_IMAGE || 'appcrane-studio:latest';
export const DEFAULT_IDLE_MS = 10 * 60_000;
export const CHECK_EVERY_MS = 60_000;

let lastInUse = Date.now();
let removing = null;
let timer = null;

/** STUDIO_IMAGE_IDLE_MS, default 10 minutes; 0 never removes the image. */
export function idleWindowMs(env = process.env) {
  const raw = env.STUDIO_IMAGE_IDLE_MS;
  if (raw === undefined || String(raw).trim() === '') return DEFAULT_IDLE_MS;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 ? n : DEFAULT_IDLE_MS;
}

/** Mark the image as used now. Every path that runs a container from it calls this (or ensureStudioImage, which does). */
export function touchStudioImage(now = Date.now()) {
  if (now > lastInUse) lastInUse = now;
}

/** Resolves once no removal of the image is in flight. */
export function studioImageRemoval() {
  return removing ? removing.then(() => {}, () => {}) : Promise.resolve();
}

export function runDocker(args, timeout = 60_000) {
  return new Promise((res) => {
    execFile('docker', args, { timeout, maxBuffer: 1024 * 1024 }, (err, stdout, stderr) => {
      res({ code: err ? (typeof err.code === 'number' ? err.code : 1) : 0, stdout: String(stdout || ''), stderr: String(stderr || err?.message || '') });
    });
  });
}

/** true / false, or null when Docker did not answer (then nothing is removed). */
async function studioContainerRunning(run) {
  const r = await run(['ps', '-q', '--filter', `ancestor=${STUDIO_IMAGE}`]);
  if (r.code !== 0) return null;
  return r.stdout.trim() !== '';
}

const IN_USE_RE = /conflict|being used|is using|in use/i;
const ABSENT_RE = /no such image|not found/i;

/** One pass. Returns what it found: disabled | unknown | in-use | recent | absent | removed | failed. */
export async function reapStudioImage({ run = runDocker, now = Date.now, idleMs = idleWindowMs() } = {}) {
  if (!(idleMs > 0)) return 'disabled';
  const busy = await studioContainerRunning(run);
  if (busy === null) return 'unknown';
  if (busy) { touchStudioImage(now()); return 'in-use'; }
  if (now() - lastInUse < idleMs) return 'recent';
  const exists = await run(['image', 'inspect', '--format', '{{.Id}}', STUDIO_IMAGE]);
  if (exists.code !== 0) return 'absent';
  // Never beside an image build: services/buildGate.js.
  return withPrune('studio-image', async () => {
    const again = await studioContainerRunning(run);
    if (again === null) return 'unknown';
    if (again) { touchStudioImage(now()); return 'in-use'; }
    // Read and act in one tick: an ensure that touched before this line is
    // seen here; one that touches after it waits for `removing`.
    if (now() - lastInUse < idleMs) return 'recent';
    removing = run(['rmi', STUDIO_IMAGE]);
    let r;
    try { r = await removing; } finally { removing = null; }
    if (r.code === 0) {
      log.info(`[studio-image] removed ${STUDIO_IMAGE}: no container ran from it for ${Math.round(idleMs / 60_000)} min; the next coder job rebuilds it with the newest Claude Code`);
      return 'removed';
    }
    if (IN_USE_RE.test(r.stderr)) { touchStudioImage(now()); return 'in-use'; }
    if (ABSENT_RE.test(r.stderr)) return 'absent';
    log.warn(`[studio-image] docker rmi ${STUDIO_IMAGE} failed: ${r.stderr.trim().slice(0, 300)}`);
    return 'failed';
  });
}

export async function startStudioImageReaper() {
  if (timer) return;
  // Imported here, so the helpers that touch the image (builder/workspaceRunner.js) do not load the database.
  const { jobStarted, trackJob } = await import('../jobHealth.js');
  if (timer) return;
  jobStarted('studio-image-reaper');
  timer = setInterval(() => {
    trackJob('studio-image-reaper', () => reapStudioImage()).catch((e) => log.warn(`[studio-image] check failed: ${e.message}`));
  }, CHECK_EVERY_MS);
  timer.unref?.();
}

export function _resetStudioImageReaperForTests({ lastInUse: at = Date.now() } = {}) {
  if (timer) clearInterval(timer);
  timer = null;
  removing = null;
  lastInUse = at;
}
