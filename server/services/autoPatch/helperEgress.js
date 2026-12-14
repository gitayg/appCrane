// Confined egress for the Go and Cargo auto-patch helpers: the same internal
// network and the same proxy program as the npm helper (egress.js,
// egressProxyServer.cjs), with the proxy's allow list naming that toolchain's
// registry hosts instead of registry.npmjs.org.
//
// The proxy reads its allow list from APPCRANE_EGRESS_ALLOW; proxyRunArgs()
// sets it to the npm registry, so the one argv element is swapped here and the
// rest of the argv (user, caps, read-only root, limits) is egress.js's own.
// Anything that cannot be set up throws HelperEgressError, and the helper never
// runs unconfined.

import { execFile } from 'child_process';
import { mkdtempSync, copyFileSync, chmodSync, rmSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import { randomBytes } from 'crypto';
import { INTERNAL_NETWORK, PROXY_PORT, proxyRunArgs, dockerErrorMessage } from './egress.js';
import { NPM_HELPER_IMAGE } from './npmBump.js';

const PROXY_SOURCE = join(dirname(fileURLToPath(import.meta.url)), 'egressProxyServer.cjs');
const READY_MS = 30_000;
const HOST_PORT = /^[a-z0-9-]+(?:\.[a-z0-9-]+)+:[0-9]{1,5}$/;

// Measured 2026-12-13 through this proxy: `go get` reached only these two
// (module zips and .info from the proxy, go.sum lines checked against the
// checksum database); `cargo update --precise` reached only the sparse index.
export const GO_EGRESS = ['proxy.golang.org:443', 'sum.golang.org:443'];
export const CARGO_EGRESS = ['index.crates.io:443'];

export class HelperEgressError extends Error {
  constructor(tool, message) { super(`the ${tool} helper's network could not be confined to its registry (${message}); nothing ran`); this.code = 'EGRESS_UNCONFINED'; }
}

const defaultDocker = (args, timeout = 60_000) => new Promise((res, rej) => {
  execFile('docker', args, { timeout, maxBuffer: 1024 * 1024 }, (err, stdout, stderr) => (err
    ? rej(Object.assign(new Error(dockerErrorMessage(err, stderr, args)), { code: err.code }))
    : res(String(stdout).trim())));
});
let docker = defaultDocker;
/** Test seam. */
export function _setHelperDockerForTests(fn) { docker = fn || defaultDocker; }

const validList = (l) => Array.isArray(l) && l.length && l.every((h) => typeof h === 'string' && HOST_PORT.test(h));

/**
 * proxyRunArgs() with the allow list replaced. httpAllow (host:80 entries)
 * also lets the proxy relay plain GET/HEAD to those hosts; only the OS-package
 * layer passes it. Asserted by the tests.
 */
export function helperProxyArgs({ name, sourceDir, allow, httpAllow = null }) {
  if (!validList(allow)) throw new Error(`refusing an egress allow list of ${JSON.stringify(allow)}`);
  if (httpAllow !== null && !(validList(httpAllow) && httpAllow.every((h) => h.endsWith(':80')))) {
    throw new Error(`refusing a plain-HTTP allow list of ${JSON.stringify(httpAllow)}`);
  }
  const args = proxyRunArgs({ name, image: NPM_HELPER_IMAGE, sourceDir });
  const i = args.findIndex((a) => typeof a === 'string' && a.startsWith('APPCRANE_EGRESS_ALLOW='));
  if (i < 1 || args[i - 1] !== '-e') throw new Error('the proxy argv no longer sets APPCRANE_EGRESS_ALLOW');
  args[i] = `APPCRANE_EGRESS_ALLOW=${allow.join(',')}`;
  if (httpAllow) args.splice(i + 1, 0, '-e', `APPCRANE_EGRESS_HTTP_ALLOW=${httpAllow.join(',')}`);
  return args;
}

async function ensureInternalNetwork(tool) {
  let internal = null;
  try { internal = await docker(['network', 'inspect', '--format', '{{.Internal}}', INTERNAL_NETWORK]); } catch (_) { internal = null; }
  if (internal === null) {
    try {
      await docker(['network', 'create', '--internal', '--label', 'appcrane.network=auto-patch', INTERNAL_NETWORK]);
    } catch (e) {
      throw new HelperEgressError(tool, `docker network create --internal ${INTERNAL_NETWORK} failed: ${e.message}`);
    }
    try { internal = await docker(['network', 'inspect', '--format', '{{.Internal}}', INTERNAL_NETWORK]); } catch (e) { throw new HelperEgressError(tool, e.message); }
  }
  if (internal !== 'true') throw new HelperEgressError(tool, `network ${INTERNAL_NETWORK} exists but is not internal`);
  return INTERNAL_NETWORK;
}

/** Start a proxy for one helper run. Returns { name, network, url, stop }. */
export async function startHelperProxy({ tool, allow, scratch, httpAllow = null }) {
  const network = await ensureInternalNetwork(tool);
  const name = `appcrane-auto-patch-proxy-${randomBytes(6).toString('hex')}`;
  const sourceDir = mkdtempSync(join(scratch, 'proxy-'));
  let started = false;
  const stop = async () => {
    if (started) { try { await docker(['rm', '-f', name], 30_000); } catch (_) {} }
    rmSync(sourceDir, { recursive: true, force: true });
  };
  try {
    copyFileSync(PROXY_SOURCE, join(sourceDir, 'egressProxyServer.cjs'));
    chmodSync(sourceDir, 0o755);
    chmodSync(join(sourceDir, 'egressProxyServer.cjs'), 0o644);
    await docker(helperProxyArgs({ name, sourceDir, allow, httpAllow }), 180_000);
    started = true;
    await docker(['network', 'connect', network, name]);
    const deadline = Date.now() + READY_MS;
    for (;;) {
      const logs = await docker(['logs', name]).catch(() => '');
      if (logs.includes('appcrane-auto-patch-proxy listening')) break;
      if (Date.now() > deadline) throw new Error('the proxy did not start listening');
      await new Promise((r) => setTimeout(r, 500));
    }
  } catch (e) {
    await stop();
    throw e instanceof HelperEgressError ? e : new HelperEgressError(tool, e.message);
  }
  return { name, network, url: `http://${name}:${PROXY_PORT}`, stop };
}
