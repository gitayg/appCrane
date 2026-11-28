import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';

// Everything appDisk runs goes through here: execFile with an argv array, never
// a shell. Tests swap the whole object with _setDiskDepsForTests.

export function defaultRun(cmd, args, { timeout = 60_000 } = {}) {
  return new Promise((res) => {
    const child = execFile(cmd, args, { timeout, maxBuffer: 8 * 1024 * 1024 }, (err, stdout, stderr) => {
      const code = err ? (typeof err.code === 'number' ? err.code : null) : 0;
      res({
        code,
        stdout: String(stdout ?? ''),
        stderr: String(stderr ?? ''),
        missing: err?.code === 'ENOENT',
        error: err && code === null ? String(err.message).split('\n')[0] : null,
      });
    });
    child.stdin?.on('error', () => {});
    child.stdin?.end();
  });
}

export const DEFAULT_DISK_DEPS = Object.freeze({
  platform: process.platform,
  uid: typeof process.getuid === 'function' ? process.getuid() : null,
  exists: existsSync,
  run: defaultRun,
  recreate: async (opts) => (await import('../containerRecreate.js')).recreateEnvContainer(opts),
  busy: async (db, app, env) => (await import('../containerRecreate.js')).envBusyReason(db, app, env),
  recreating: async (appId, env) => (await import('../containerRecreate.js')).recreateInFlight(appId, env),
  notify: async (app, env, kind, detail) => (await import('../emailService.js')).notifyDiskLimit(app, env, kind, detail),
});

let current = DEFAULT_DISK_DEPS;

export const deps = () => current;

export function _setDiskDepsForTests(d) {
  current = d ? { ...DEFAULT_DISK_DEPS, ...d } : DEFAULT_DISK_DEPS;
}
