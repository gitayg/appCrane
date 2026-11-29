// The egress proxy: the only way out of an enforced app's container.
//
// HTTP CONNECT (https and any other TCP protocol) and absolute-form plain-http
// requests. The container authenticates with its per-app, per-environment
// token (Proxy-Authorization: Basic, any user name); the target must be a DNS
// name (no IP literals: that is the direct-IP bypass), on the app's allow-list
// at connection time, and must resolve to a public address (checked on the
// address actually dialled, so an allowed name pointed at 10.x gains nothing).
// Refusals and first use of a host are written to the event store.
//
// A tunnel's first bytes are read before any reach the far end
// (clientHello.js), so an allowed name on a CDN address cannot carry a TLS
// session to another site there (SNI switching). An app's tunnel may carry
// any protocol and a ClientHello without a name; one naming another server,
// hiding its name (ECH) or malformed is refused. A helper container's tunnel
// must open with a ClientHello naming the CONNECT host within 10 s (a non-443
// port of the app's own grant may carry another protocol); observe only logs
// where it went. A Host header differing from the TLS name inside the session
// is not seen (fronting within one CDN customer).
//
// APPCRANE_EGRESS_PRIVATE_HOSTS (comma-separated names, operator environment
// only) lets a named on-prem host resolve to a private address.

import http from 'http';
import https from 'https';
import net from 'net';
import { lookup as dnsLookup } from 'dns/promises';
import log from '../../utils/logger.js';
import { makeGuardedLookup, isBlockedAddress } from '../remoteFetch.js';
import { recordEvent } from '../eventStore.js';
import { resolveEgressToken, allowedHosts, hostAllowed } from './policy.js';
import { resolveHelperToken, coderEgressMode, helperDecision, recordHelperEgress } from './helperPolicy.js';
import { awaitClientHello, helloProblem, sniOf } from './clientHello.js';
import { observeAddressGuard } from './observeAddresses.js';

const IDLE_MS = 10 * 60_000;
let helloMs = 10_000;
/** Test seam: how long a helper's tunnel waits for its first bytes. */
export function _setHelloTimeoutForTests(ms) { helloMs = ms ?? 10_000; }
const HOST_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const HOP_BY_HOP = ['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade'];

let resolveSeam = null;
/** Test seam: resolve(host, opts) -> [{ address, family }]. */
export function _setEgressResolverForTests(fn) { resolveSeam = fn || null; }

function privateHosts() {
  return new Set(String(process.env.APPCRANE_EGRESS_PRIVATE_HOSTS || '').split(',').map((h) => h.trim().toLowerCase()).filter(Boolean));
}

function lookupFor(host, isBlocked = isBlockedAddress) {
  const resolve = resolveSeam || dnsLookup;
  return makeGuardedLookup({ resolve, isBlocked: privateHosts().has(host) ? () => false : isBlocked });
}

/** How an address is judged for who: a helper in observe may reach the private ones its container could. */
async function addressJudge(who) {
  return who.helper && who.mode === 'observe' ? observeAddressGuard() : isBlockedAddress;
}

function tokenOf(req) {
  const m = /^Basic\s+([A-Za-z0-9+/=]+)$/i.exec(String(req.headers['proxy-authorization'] || '').trim());
  if (!m) return null;
  const decoded = Buffer.from(m[1], 'base64').toString('utf8');
  const i = decoded.indexOf(':');
  return i < 0 ? decoded : decoded.slice(i + 1);
}

/** { host, port } from 'host:port' or an absolute URL; null when malformed. */
export function parseTarget(hostPort) {
  const m = /^\[?([^\]]+?)\]?:(\d{1,5})$/.exec(String(hostPort || ''));
  if (!m) return null;
  const port = Number(m[2]);
  if (port < 1 || port > 65535) return null;
  return { host: m[1].toLowerCase().replace(/\.$/, ''), port };
}

const recent = new Map();
function note(who, kind, host, port, reason) {
  if (who.helper) {
    if (who.mode === 'off') return;
    recordHelperEgress({ kind: who.kind, slug: who.app?.slug, host, port, decision: kind === 'egress.refused' ? 'refused' : 'allowed', mode: who.mode, reason: reason || null });
    return;
  }
  const { app } = who;
  const key = `${kind}:${app.id}:${host}:${port}`;
  const ttl = kind === 'egress.allowed' ? 10 * 60_000 : 60_000;
  const last = recent.get(key);
  if (last && Date.now() - last < ttl) return;
  recent.set(key, Date.now());
  recordEvent({
    kind, severity: kind === 'egress.refused' ? 'warning' : 'info', appId: app.id, appSlug: app.slug,
    summary: `${app.slug} egress ${kind === 'egress.refused' ? 'refused' : 'allowed'}: ${host}:${port}${reason ? ` (${reason})` : ''}`,
    data: { host, port, reason: reason || null },
  });
}

export function _resetEgressNotesForTests() { recent.clear(); }

/** The caller of a presented token: an app environment, a helper container (with the coder mode now), or null. */
function whoIs(req) {
  const token = tokenOf(req);
  const app = resolveEgressToken(token);
  if (app) return app;
  const helper = resolveHelperToken(token);
  return helper ? { ...helper, mode: coderEgressMode() } : null;
}

/** null when allowed, else the refusal reason. */
function decide(who, target, isBlocked) {
  if (!target) return 'malformed target';
  if (who.helper) {
    if (!net.isIP(target.host) && !HOST_RE.test(target.host)) return 'malformed host';
    return helperDecision(who, target, who.mode, isBlocked);
  }
  if (net.isIP(target.host)) return 'IP address targets are refused: name the host';
  if (!HOST_RE.test(target.host)) return 'malformed host';
  if (!hostAllowed(allowedHosts(who.app.id), target.host, target.port)) return 'not on this app\'s egress allow-list';
  return null;
}

/** A socket closed once what was written to it is flushed; destroyed, so no descriptor waits out the idle timeout. */
function closeAfterFlush(s) {
  if (s.destroyed) return;
  if (s.writableFinished) return s.destroy();
  s.end(() => s.destroy());
}

function refuseSocket(socket, status, text, extra = '') {
  socket.end(`HTTP/1.1 ${status}\r\nContent-Type: text/plain\r\nConnection: close\r\n${extra}\r\n${text}\n`, () => socket.destroy());
}

/**
 * What a tunnel's first bytes settle: { refuse, host, reason }, host being
 * where the client asked to go (the TLS name when it names one).
 */
export function tunnelCheck(who, target, hello) {
  const reason = helloProblem(hello, target.host);
  const host = sniOf(hello) || target.host;
  if (!reason) return { refuse: false, host, reason };
  if (who.helper) {
    const plainGrant = hello.state === 'not-tls' && target.port !== 443;
    return { refuse: who.mode === 'enforce' && !plainGrant, host, reason };
  }
  const refuse = hello.state === 'malformed' || (hello.state === 'tls' && (hello.ech || !!hello.sni));
  return { refuse, host, reason };
}

async function onConnect(req, socket, head) {
  socket.on('error', () => {});
  const who = whoIs(req);
  if (!who) return refuseSocket(socket, '407 Proxy Authentication Required', 'AppCrane egress proxy: missing or invalid token', 'Proxy-Authenticate: Basic realm="appcrane-egress"\r\n');
  const target = parseTarget(req.url);
  const isBlocked = await addressJudge(who);
  const why = decide(who, target, isBlocked);
  if (why) {
    note(who, 'egress.refused', target?.host || String(req.url).slice(0, 100), target?.port || 0, why);
    return refuseSocket(socket, '403 Forbidden', `AppCrane egress proxy: ${target?.host || 'target'} refused: ${why}`);
  }
  if (socket.destroyed) return;
  const upstream = net.connect({ host: target.host, port: target.port, lookup: lookupFor(target.host, isBlocked) });
  upstream.setTimeout(IDLE_MS, () => upstream.destroy());
  socket.setTimeout(IDLE_MS, () => socket.destroy());
  upstream.once('connect', async () => {
    if (!who.helper) note(who, 'egress.allowed', target.host, target.port);
    socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    upstream.pipe(socket, { end: false });
    upstream.once('end', () => closeAfterFlush(socket));
    let first = head?.length ? head : null;
    if (!(who.helper && who.mode === 'off')) {
      const { hello, buf } = await awaitClientHello(socket, head, who.helper ? helloMs : 0);
      first = buf;
      const v = tunnelCheck(who, target, hello);
      if (v.refuse) {
        note(who, 'egress.refused', v.host, target.port, v.reason);
        socket.destroy();
        return upstream.destroy();
      }
      if (who.helper) note(who, 'egress.allowed', v.host, target.port, v.reason);
      if (hello.state === 'closed') {
        if (first.length) upstream.write(first);
        return upstream.end();
      }
    }
    if (first?.length) upstream.write(first);
    socket.pipe(upstream);
  });
  upstream.on('error', (e) => {
    if (upstream.connecting || !socket.writableEnded) {
      const blocked = e.code === 'EBLOCKEDADDRESS';
      if (blocked) note(who, 'egress.refused', target.host, target.port, 'resolves to a private address');
      if (!socket.destroyed && socket.bytesWritten === 0) {
        return refuseSocket(socket, blocked ? '403 Forbidden' : '502 Bad Gateway', `AppCrane egress proxy: ${blocked ? `${target.host} resolves to a private, loopback or link-local address` : `could not reach ${target.host} (${e.code || 'error'})`}`);
      }
    }
    socket.destroy();
  });
  socket.on('close', () => upstream.destroy());
  upstream.on('close', () => closeAfterFlush(socket));
}

async function onRequest(req, res) {
  const who = whoIs(req);
  if (!who) {
    res.writeHead(407, { 'proxy-authenticate': 'Basic realm="appcrane-egress"', 'content-type': 'text/plain' });
    return res.end('AppCrane egress proxy: missing or invalid token\n');
  }
  let url;
  try { url = new URL(req.url); } catch (_) { url = null; }
  // A helper container may also send `GET https://...` (busybox wget does,
  // and failed with the 400 below in observe, measured): the proxy makes the
  // TLS connection, verifying the certificate as any client would.
  const tls = who.helper && url?.protocol === 'https:';
  if (!url || (url.protocol !== 'http:' && !tls)) {
    res.writeHead(400, { 'content-type': 'text/plain' });
    return res.end('AppCrane egress proxy: send an absolute http:// URL, or CONNECT for https\n');
  }
  const target = { host: url.hostname.replace(/^\[(.*)\]$/, '$1').toLowerCase(), port: Number(url.port) || (tls ? 443 : 80) };
  const isBlocked = await addressJudge(who);
  const why = decide(who, target, isBlocked);
  if (why) {
    note(who, 'egress.refused', target.host, target.port, why);
    res.writeHead(403, { 'content-type': 'text/plain' });
    return res.end(`AppCrane egress proxy: ${target.host} refused: ${why}\n`);
  }
  const headers = { ...req.headers };
  for (const h of HOP_BY_HOP) delete headers[h];
  if (who.helper) headers.host = url.host;
  const up = (tls ? https : http).request({ host: target.host, port: target.port, method: req.method, path: url.pathname + url.search, headers, lookup: lookupFor(target.host, isBlocked), agent: false, ...(tls ? { servername: net.isIP(target.host) ? undefined : target.host } : {}) }, (r) => {
    note(who, 'egress.allowed', target.host, target.port);
    const out = { ...r.headers };
    for (const h of HOP_BY_HOP) delete out[h];
    res.writeHead(r.statusCode || 502, out);
    r.pipe(res);
  });
  up.setTimeout(IDLE_MS, () => up.destroy());
  up.on('error', (e) => {
    const blocked = e.code === 'EBLOCKEDADDRESS';
    if (blocked) note(who, 'egress.refused', target.host, target.port, 'resolves to a private address');
    if (res.headersSent) return res.destroy();
    res.writeHead(blocked ? 403 : 502, { 'content-type': 'text/plain' });
    res.end(`AppCrane egress proxy: ${blocked ? `${target.host} resolves to a private, loopback or link-local address` : `could not reach ${target.host}`}\n`);
  });
  req.pipe(up);
}

const tunnels = new WeakMap();   // server -> its CONNECT sockets, which server.close() waits on but closeAllConnections() does not reach

export function createEgressProxyServer() {
  const server = http.createServer((req, res) => { onRequest(req, res).catch(() => res.destroy()); });
  const open = new Set();
  tunnels.set(server, open);
  server.on('connect', (req, socket, head) => {
    open.add(socket);
    socket.once('close', () => open.delete(socket));
    onConnect(req, socket, head).catch(() => socket.destroy());
  });
  server.on('clientError', (_e, socket) => socket.destroy());
  return server;
}

function closeServer(server) {
  server.closeAllConnections?.();
  for (const s of tunnels.get(server) || []) s.destroy();
  return new Promise((r) => server.close(() => r()));
}

let running = null;   // { host, port, server }

/** Listen on host:port once; a second call with the same address is a no-op. Throws when it cannot bind. */
export async function ensureEgressProxy(host, port) {
  if (running && running.host === host && running.port === port) return running;
  if (running) await closeServer(running.server);
  const server = createEgressProxyServer();
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => { server.off('error', reject); resolve(); });
  });
  running = { host, port, server };
  log.info(`[egress] proxy listening on ${host}:${port}`);
  return running;
}

export async function stopEgressProxy() {
  if (!running) return;
  const s = running.server;
  running = null;
  await closeServer(s);
}
