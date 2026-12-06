// Live check of this install's public HTTPS endpoint: a TLS handshake that
// offers ONLY the X25519MLKEM768 hybrid key-exchange group, and the group the
// server agreed. Node 24 reports it on the client socket:
// getEphemeralKeyInfo() returns { type: 'TLSGroup', name: 'X25519MLKEM768' }
// (measured on Node 24.22.3 / OpenSSL 4.1.0). No data is sent; the
// certificate is not required to verify, so the group is read either way and
// whether it verified is reported beside it. Never throws.

import tls from 'node:tls';
import net from 'node:net';

export const GROUP = 'X25519MLKEM768';
export const TIMEOUT_MS = 5000;

const LOCAL = /^(localhost|.*\.localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|::1|\[::1\])$/i;

/** The host:port the install says it is served on (CRANE_DOMAIN), or null with the reason. */
export function publicEndpoint(env = process.env) {
  const raw = String(env.CRANE_DOMAIN || '').trim();
  if (!raw) return { endpoint: null, reason: 'CRANE_DOMAIN is not set, so this install has no public HTTPS endpoint to check' };
  let url;
  try { url = new URL(/^https?:\/\//i.test(raw) ? raw : `https://${raw}`); } catch {
    return { endpoint: null, reason: `CRANE_DOMAIN (${raw.slice(0, 80)}) is not a host name` };
  }
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (LOCAL.test(host)) return { endpoint: null, reason: `CRANE_DOMAIN is ${host}, a local address, not a public endpoint` };
  return { endpoint: { host, port: Number(url.port) || 443, servername: net.isIP(host) ? undefined : host }, reason: null };
}

const HANDSHAKE_REFUSED = new Set(['ERR_SSL_TLS_ALERT_HANDSHAKE_FAILURE', 'ERR_SSL_NO_SHARED_GROUPS', 'ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION']);

/**
 * { outcome, group, protocol, cipher, authorized, authorizationError, error, target }
 *   outcome 'negotiated'  the server agreed a group (group names it)
 *           'refused'     the server answered and refused the handshake
 *           'unreachable' no TLS answer (DNS, connect, timeout, or Node cannot offer the group)
 */
export function probeTlsGroup({ host, port = 443, servername, timeoutMs = TIMEOUT_MS } = {}) {
  const target = `${host}:${port}`;
  return new Promise((resolve) => {
    let done = false;
    let socket = null;
    const finish = (r) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { socket?.destroy(); } catch { /* already closed */ }
      resolve({ target, group: null, protocol: null, cipher: null, authorized: null, authorizationError: null, error: null, ...r });
    };
    const timer = setTimeout(() => finish({ outcome: 'unreachable', error: `no TLS answer within ${timeoutMs} ms` }), timeoutMs);
    try {
      socket = tls.connect({ host, port, servername, ecdhCurve: GROUP, rejectUnauthorized: false, ALPNProtocols: ['http/1.1'] }, () => {
        const info = socket.getEphemeralKeyInfo() || {};
        finish({
          outcome: 'negotiated',
          group: info.name || (info.type ? `${info.type}${info.size ? ` ${info.size} bits` : ''}` : null),
          group_type: info.type || null,
          protocol: socket.getProtocol(),
          cipher: socket.getCipher()?.standardName || socket.getCipher()?.name || null,
          authorized: socket.authorized,
          authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
        });
      });
      socket.on('error', (e) => finish({
        outcome: HANDSHAKE_REFUSED.has(e.code) || /alert number 40|handshake failure|no shared group/i.test(e.message) ? 'refused' : 'unreachable',
        error: `${e.code || 'error'}: ${String(e.message).split('\n')[0].slice(0, 200)}`,
      }));
      socket.setTimeout(timeoutMs, () => finish({ outcome: 'unreachable', error: `no TLS answer within ${timeoutMs} ms` }));
    } catch (e) {
      finish({ outcome: 'unreachable', error: `this Node cannot offer ${GROUP}: ${String(e?.message || e).slice(0, 200)}` });
    }
  });
}
