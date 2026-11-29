// How a helper container (helperPolicy.js) is placed for egress_coder_mode.
//
//   observe  its usual network (appcrane-apps, default route kept) plus the
//            proxy env pointing at the egress network's gateway, where the
//            proxy (Linux) or the relay (Docker Desktop) listens. Measured: a
//            container on appcrane-apps reaches that address on both.
//   enforce  `--network container:<anchor>`: one anchor per helper container,
//            the app egress anchor (container.js) without publishes or a
//            restart policy. Per container, not per app: the short-lived runs
//            of one app (agent, Ask, Crew, npm) then share no loopback with
//            each other or with the coder. An anchor removed while its
//            container runs leaves that container with loopback only
//            (measured), so anchors go when their container has gone:
//            releaseHelperAnchor where the caller knows, and a sweep for the
//            rest (crash, AppCrane restart).
//
// Measured on a Linux host with ufw's default-deny INPUT: a container on one
// bridge could not reach a port the host listens on at another bridge's
// gateway (connect timeout), so proxy env there broke every proxied request.
// Each plan therefore checks, from the network the container will use, that
// the proxy answers (cached): observe goes without the proxy when it does not,
// enforce refuses the start and names the port to allow.

import crypto from 'crypto';
import { execFile } from 'child_process';
import { getDb } from '../../db.js';
import log from '../../utils/logger.js';
import { HELPER_IMAGE } from '../volumeHelper.js';
import { CPU_APP_FLAG } from '../cpuPriority.js';
import { OOM_APP_FLAG } from '../oomPriority.js';
import { ensureEgressProxy } from './proxy.js';
import {
  ensureEgressNetwork, relayNeeded, ensureRelay, proxyPort, cranePort, awaitAnchor, ANCHOR_SCRIPT, UNROUTABLE_DNS, EGRESS_BRIDGE,
} from './container.js';
import { coderEgressMode, helperToken } from './helperPolicy.js';

export const HELPER_ANCHOR_LABEL = 'appcrane.egress-helper-anchor';
export const HELPER_ANCHOR_PREFIX = 'crane-egress-helper.';
const SWEEP_MS = 60_000;
const SWEEP_GRACE_MS = 120_000;
const PROBE_OK_MS = 5 * 60_000;
const PROBE_FAIL_MS = 60_000;
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,200}$/;

const defaultDocker = (args, timeout = 60_000) => new Promise((res, rej) => {
  execFile('docker', args, { timeout, maxBuffer: 4 * 1024 * 1024 }, (err, stdout, stderr) => (err
    ? rej(new Error(String(stderr || '').trim().split('\n').slice(-2).join(' ') || err.message))
    : res(String(stdout).trim())));
});
let docker = defaultDocker;
/** Test seam. */
export function _setHelperDockerForTests(fn) { docker = fn || defaultDocker; }

export function helperAnchorName(name) {
  if (!NAME_RE.test(String(name))) throw new Error(`invalid helper container name ${JSON.stringify(name)}`);
  return `${HELPER_ANCHOR_PREFIX}${name}`;
}

// Observe leaves out lowercase http_proxy: busybox wget reads it for https
// too, sends `GET https://...` to the proxy and then fails whenever the answer
// takes more than a moment (measured: a stand-in proxy answering after 300 ms
// gives "error getting response"), where it worked on its direct route. The
// cost is that a client reading only that name (curl, git for plain http://)
// goes direct, unseen.
function proxyEnv(url, mode) {
  const noProxy = 'host.docker.internal,localhost,127.0.0.1';
  return {
    HTTP_PROXY: url, HTTPS_PROXY: url, https_proxy: url, ...(mode === 'enforce' ? { http_proxy: url } : {}),
    NO_PROXY: noProxy, no_proxy: noProxy,
    NODE_USE_ENV_PROXY: '1',
  };
}

const probes = new Map();
export function _resetProbesForTests() { probes.clear(); }

/** Whether a container on `network` can open a TCP connection to host:port. Cached. */
export async function proxyReachableFrom(network, host, port) {
  const key = `${network}|${host}|${port}`;
  const c = probes.get(key);
  if (c && Date.now() - c.at < (c.ok ? PROBE_OK_MS : PROBE_FAIL_MS)) return c.ok;
  const ok = await docker(['run', '--rm', '--network', network, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
    '--memory', '16m', '--pids-limit', '16', CPU_APP_FLAG, OOM_APP_FLAG, '--label', 'appcrane.egress-probe=1', HELPER_IMAGE, 'nc', '-w', '3', host, String(port)], 60_000)
    .then(() => true, () => false);
  probes.set(key, { network, host, port, ok, at: Date.now() });
  return ok;
}

/** The last reachability checks, for the settings view. */
export function proxyProbeStatus() {
  return [...probes.values()].map((p) => ({ network: p.network, proxy: `${p.host}:${p.port}`, reachable: p.ok, checked_at: new Date(p.at).toISOString() }));
}

const unreachable = (network, host, port) => `the egress proxy at ${host}:${port} does not answer from the ${network} network; `
  + `a host firewall with a default-deny INPUT policy drops it: allow tcp/${port} in on that network's bridge and on ${EGRESS_BRIDGE}`;

/**
 * null when the mode is off (or observe cannot reach the proxy: observe never
 * stops a start), else { mode, network, gateway, anchor, env }. Throws in
 * enforce when the network, relay or proxy cannot be had or reached.
 */
export async function helperEgressPlan({ slug = null, kind, name = null, appNetwork = 'appcrane-apps' }, db = getDb()) {
  const mode = coderEgressMode(db);
  if (mode === 'off') return null;
  const app = slug ? db.prepare('SELECT id FROM apps WHERE slug = ?').get(slug) : null;
  let gw;
  try {
    const netw = await ensureEgressNetwork();
    const relay = await relayNeeded();
    const port = proxyPort();
    if (relay) await ensureRelay(netw.gateway, [cranePort(), port]);
    await ensureEgressProxy(process.env.APPCRANE_EGRESS_PROXY_HOST || (relay ? '127.0.0.1' : netw.gateway), port);
    gw = netw;
  } catch (e) {
    if (mode === 'enforce') throw new Error(`coder egress is enforced and the egress proxy cannot be set up: ${e.message}`);
    log.warn(`[egress] coder egress observe skipped for a ${kind} container: ${e.message}`);
    return null;
  }
  const from = mode === 'observe' ? appNetwork : gw.name;
  if (!await proxyReachableFrom(from, gw.gateway, proxyPort())) {
    if (mode === 'enforce') throw new Error(`coder egress is enforced and ${unreachable(from, gw.gateway, proxyPort())}`);
    log.warn(`[egress] coder egress observe skipped for a ${kind} container: ${unreachable(from, gw.gateway, proxyPort())}`);
    return null;
  }
  const token = helperToken(app?.id ?? null, kind, db);
  startSweep();
  if (mode === 'observe') {
    return { mode, network: null, gateway: gw.gateway, anchor: null, env: { ...proxyEnv(`http://egress:${token}@${gw.gateway}:${proxyPort()}`, mode), APPCRANE_EGRESS: 'observe' } };
  }
  return {
    mode,
    network: gw.name,
    gateway: gw.gateway,
    anchor: helperAnchorName(name || `${kind}-${crypto.randomBytes(6).toString('hex')}`),
    env: { ...proxyEnv(`http://egress:${token}@host.docker.internal:${proxyPort()}`, mode), APPCRANE_EGRESS: 'enforced' },
  };
}

/** Start the helper's anchor and wait until its namespace has no default route. */
export async function startHelperAnchor(plan, { slug = null, kind }) {
  await docker(['rm', '-f', plan.anchor], 20_000).catch(() => {});
  await docker(['run', '-d', '--name', plan.anchor, '--label', `${HELPER_ANCHOR_LABEL}=1`, '--label', `appcrane.egress-kind=${kind}`,
    ...(slug ? ['--label', `appcrane.slug=${slug}`] : []), '--label', `appcrane.egress-created=${Date.now()}`,
    '--network', plan.network, '--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN',
    '--security-opt', 'no-new-privileges', '--dns', UNROUTABLE_DNS, '--add-host', `host.docker.internal:${plan.gateway}`,
    '--memory', '16m', '--pids-limit', '16', CPU_APP_FLAG, OOM_APP_FLAG, HELPER_IMAGE, 'sh', '-c', ANCHOR_SCRIPT], 120_000);
  await awaitAnchor(plan.anchor, `the ${kind} container`);
}

/** The flags that place a helper container for the plan (null plan: none). */
export function helperEgressFlags(plan) {
  if (!plan) return [];
  const env = Object.entries(plan.env).flatMap(([k, v]) => ['-e', `${k}=${v}`]);
  return plan.anchor ? ['--network', `container:${plan.anchor}`, ...env] : env;
}

/**
 * Docker refuses --add-host (and -p) with `--network container:`; the anchor
 * carries host.docker.internal instead. A no-op for any other argv.
 */
export function fitHelperArgv(argv) {
  const i = argv.indexOf('--network');
  if (i < 0 || !String(argv[i + 1]).startsWith(`container:${HELPER_ANCHOR_PREFIX}`)) return argv;
  const out = [];
  for (let j = 0; j < argv.length; j++) {
    if (argv[j] === '--add-host') { j++; continue; }
    if (typeof argv[j] === 'string' && argv[j].startsWith('--add-host=')) continue;
    out.push(argv[j]);
  }
  return out;
}

/** The anchor an argv joins, or null. */
export function anchorOfArgv(argv) {
  const i = (argv || []).indexOf('--network');
  const v = i >= 0 ? String(argv[i + 1]) : '';
  return v.startsWith(`container:${HELPER_ANCHOR_PREFIX}`) ? v.slice('container:'.length) : null;
}

/** Remove a helper anchor (by anchor name). Never throws. */
export async function releaseHelperAnchor(anchor) {
  if (!anchor || !anchor.startsWith(HELPER_ANCHOR_PREFIX)) return;
  await docker(['rm', '-f', anchor], 20_000).catch(() => {});
}

/** Remove the anchors no container uses any more (older than the start grace). Returns the names removed. */
export async function sweepHelperAnchors({ now = Date.now() } = {}) {
  const out = await docker(['ps', '-a', '--no-trunc', '--filter', `label=${HELPER_ANCHOR_LABEL}=1`,
    '--format', `{{.ID}}|{{.Names}}|{{.Label "appcrane.egress-created"}}`], 20_000);
  const anchors = out.split('\n').filter(Boolean).map((l) => { const [id, name, created] = l.split('|'); return { id, name, created: Number(created) || 0 }; });
  if (!anchors.length) return [];
  const ids = (await docker(['ps', '-q', '--no-trunc'], 20_000)).split('\n').filter(Boolean);
  const used = new Set();
  if (ids.length) {
    // A container that exits between the two calls fails the inspect: remove nothing this round.
    const modes = await docker(['inspect', '--format', '{{.HostConfig.NetworkMode}}', ...ids], 30_000).catch(() => null);
    if (modes === null) return [];
    for (const m of modes.split('\n')) if (m.startsWith('container:')) used.add(m.slice('container:'.length));
  }
  const removed = [];
  for (const a of anchors) {
    if (used.has(a.id) || used.has(a.name) || now - a.created < SWEEP_GRACE_MS) continue;
    await docker(['rm', '-f', a.id], 20_000).catch(() => {});
    removed.push(a.name);
  }
  if (removed.length) log.info(`[egress] removed ${removed.length} unused helper anchor(s): ${removed.join(', ')}`);
  return removed;
}

let sweepTimer = null;
export function startSweep() {
  if (sweepTimer) return;
  sweepTimer = setInterval(() => { sweepHelperAnchors().catch((e) => log.warn(`[egress] helper anchor sweep: ${e.message}`)); }, SWEEP_MS);
  sweepTimer.unref?.();
}
export function stopSweep() { if (sweepTimer) clearInterval(sweepTimer); sweepTimer = null; }
