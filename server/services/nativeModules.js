// AppCrane's one compiled dependency is better-sqlite3, and without it the
// server cannot open its database. `npm install` does not rebuild a package that
// is already installed at the locked version, so after the Node major changes
// the old binary stays in node_modules and every boot stops at
// ERR_DLOPEN_FAILED. Ask the `node` on PATH (the one the restart will run),
// not this process, which keeps the runtime it started with.

import { execFileSync } from 'child_process';
import { dirname } from 'path';

const PROBE = "new (require('better-sqlite3'))(':memory:')";

function errText(e) {
  return (e.stderr?.toString?.().trim() || e.stdout?.toString?.().trim() || e.message || String(e)).slice(-2000);
}

// The Node the service runs, from systemd's ExecStart. A host can carry a second
// Node earlier on PATH (seen in production: /usr/local/bin/node 22 ahead of the
// unit's /usr/bin/node 24), and building for that one breaks the next boot. A
// unit that starts a wrapper (safe-boot.sh) picks Node itself; use PATH then.
export function serviceNodeFrom(execStart) {
  const m = String(execStart || '').match(/(?:^|[{;\s])path=([^\s;]+)/);
  return m && /\/node$/.test(m[1]) ? m[1] : null;
}

export function serviceNode({ unit = 'appcrane', read = () => execFileSync('systemctl', ['show', '-p', 'ExecStart', '--value', unit], { stdio: 'pipe', timeout: 10000 }).toString() } = {}) {
  try { return serviceNodeFrom(read()) || 'node'; } catch (_) { return 'node'; }
}

/** PATH with the service Node's directory first, so npm and its build scripts run on it. */
export function pathFor(node, path = process.env.PATH || '') {
  return node.includes('/') ? `${dirname(node)}:${path}` : path;
}

export function probeNativeModules(cwd, { node = 'node' } = {}) {
  try {
    execFileSync(node, ['-e', PROBE], { cwd, stdio: 'pipe', timeout: 60000 });
    return { ok: true };
  } catch (e) {
    return { ok: false, error: errText(e) };
  }
}

/**
 * Load-check the native modules and rebuild them once if they do not load.
 * Returns {ok, rebuilt, error?}; a caller must not restart onto a tree that is not ok.
 */
export function ensureNativeModules(cwd, {
  node = 'node',
  rebuild = () => execFileSync('npm', ['rebuild', 'better-sqlite3'], {
    cwd, stdio: 'pipe', timeout: 600000, env: { ...process.env, PATH: pathFor(node) },
  }),
  onLog = () => {},
} = {}) {
  const first = probeNativeModules(cwd, { node });
  if (first.ok) return { ok: true, rebuilt: false };
  onLog(`better-sqlite3 does not load on this Node, rebuilding it: ${first.error.split('\n')[0]}`);
  try { rebuild(); } catch (e) { return { ok: false, rebuilt: false, error: `npm rebuild better-sqlite3 failed: ${errText(e)}` }; }
  const second = probeNativeModules(cwd, { node });
  return second.ok
    ? { ok: true, rebuilt: true }
    : { ok: false, rebuilt: true, error: `better-sqlite3 still does not load after a rebuild: ${second.error}` };
}
