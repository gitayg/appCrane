// AppCrane's one compiled dependency is better-sqlite3, and without it the
// server cannot open its database. `npm install` does not rebuild a package that
// is already installed at the locked version, so after the Node major changes
// the old binary stays in node_modules and every boot stops at
// ERR_DLOPEN_FAILED. Ask the Node the service runs (the one the restart will
// run), not this process, which keeps the runtime it started with.
//
// Never rewrite the live addon in place. prebuild-install (tar-fs) opens
// better_sqlite3.node with createWriteStream: it truncates and rewrites the same
// inode, which the running server has mapped, and its next query executes the
// other build's code. A production server died twice that way (SIGSEGV) when
// `npm rebuild better-sqlite3` ran beside it under another Node. So the file is
// renamed aside first: the rebuild writes a new inode and the running process
// keeps the one it mapped.

import { execFileSync } from 'child_process';
import { existsSync, renameSync, rmSync } from 'fs';
import { dirname, join } from 'path';

const PROBE = "new (require('better-sqlite3'))(':memory:')";

export const ADDON = join('node_modules', 'better-sqlite3', 'build', 'Release', 'better_sqlite3.node');

function errText(e) {
  return (e.stderr?.toString?.().trim() || e.stdout?.toString?.().trim() || e.message || String(e)).slice(-2000);
}

// The Node the service runs, from systemd's ExecStart. A host can carry a second
// Node earlier on PATH (seen in production: /usr/local/bin/node 22 ahead of the
// unit's /usr/bin/node 24), and building for that one breaks the next boot. A
// unit that starts safe-boot.sh lets the script pick Node (the unit's PATH, then
// AppCrane's own .runtime Node); its --check-runtime mode reports that choice.
export function serviceNodeFrom(execStart) {
  const m = String(execStart || '').match(/(?:^|[{;\s])path=([^\s;]+)/);
  return m && /\/node$/.test(m[1]) ? m[1] : null;
}

function safeBootFrom(execStart) {
  const m = String(execStart || '').match(/(?:^|[{;\s])path=([^\s;]+)/);
  return m && /\/scripts\/safe-boot\.sh$/.test(m[1]) ? m[1] : null;
}

function defaultCheckRuntime(script) {
  return execFileSync('bash', [script, '--check-runtime'], { stdio: 'pipe', timeout: 60000 }).toString();
}

export function serviceNode({
  unit = 'appcrane',
  read = () => execFileSync('systemctl', ['show', '-p', 'ExecStart', '--value', unit], { stdio: 'pipe', timeout: 10000 }).toString(),
  checkRuntime = defaultCheckRuntime,
} = {}) {
  let execStart;
  try { execStart = read(); } catch (_) { return 'node'; }
  const direct = serviceNodeFrom(execStart);
  if (direct) return direct;
  const script = safeBootFrom(execStart);
  if (script) {
    try {
      const p = /^node_path=(\/\S+)$/m.exec(checkRuntime(script))?.[1];
      if (p) return p;
    } catch (_) {}
  }
  return 'node';
}

/** PATH with the service Node's directory first, so npm and its build scripts run on it. */
export function pathFor(node, path = process.env.PATH || '') {
  return node.includes('/') ? `${dirname(node)}:${path}` : path;
}

/**
 * The environment for npm rebuild/install on the service Node: its directory
 * first on PATH, and no npm_config_target/nodedir/runtime left over from the
 * caller, so prebuild-install and node-gyp build for that Node and no other.
 */
export function rebuildEnv(node, env = process.env) {
  const out = { ...env, PATH: pathFor(node, env.PATH || '') };
  for (const k of Object.keys(out)) {
    if (/^npm_config_(target|nodedir|runtime|disturl)$/i.test(k)) delete out[k];
  }
  return out;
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
 * Run step() (an npm rebuild or install that may write the addon) with the live
 * better_sqlite3.node renamed aside, so a running server keeps its mapping. The
 * aside copy is deleted once the new file loads; it is put back when the step
 * throws, writes no file, or writes one that does not load. Returns step()'s result.
 */
export function withAddonAside(cwd, step, {
  node = 'node',
  probe = () => probeNativeModules(cwd, { node }),
  onLog = () => {},
  tag = process.pid,
} = {}) {
  const live = join(cwd, ADDON);
  const aside = `${live}.${tag}.old`;
  const moved = existsSync(live);
  if (moved) renameSync(live, aside);
  const putBack = () => { if (moved && existsSync(aside)) renameSync(aside, live); };
  let out;
  try { out = step(); } catch (e) { putBack(); throw e; }
  if (!moved || !existsSync(aside)) return out;
  if (!existsSync(live)) { putBack(); return out; }
  if (probe().ok) rmSync(aside, { force: true });
  else { onLog('the new better-sqlite3 build does not load; the previous file is back in place'); putBack(); }
  return out;
}

/**
 * Load-check the native modules and rebuild them once if they do not load.
 * Returns {ok, rebuilt, error?}; a caller must not restart onto a tree that is not ok.
 */
export function ensureNativeModules(cwd, {
  node = 'node',
  rebuild = () => execFileSync('npm', ['rebuild', 'better-sqlite3'], {
    cwd, stdio: 'pipe', timeout: 600000, env: rebuildEnv(node),
  }),
  onLog = () => {},
} = {}) {
  const first = probeNativeModules(cwd, { node });
  if (first.ok) return { ok: true, rebuilt: false };
  onLog(`better-sqlite3 does not load on this Node, rebuilding it: ${first.error.split('\n')[0]}`);
  try { withAddonAside(cwd, rebuild, { node, onLog }); } catch (e) { return { ok: false, rebuilt: false, error: `npm rebuild better-sqlite3 failed: ${errText(e)}` }; }
  const second = probeNativeModules(cwd, { node });
  return second.ok
    ? { ok: true, rebuilt: true }
    : { ok: false, rebuilt: true, error: `better-sqlite3 still does not load after a rebuild: ${second.error}` };
}
