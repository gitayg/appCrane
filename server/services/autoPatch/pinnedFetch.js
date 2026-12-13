// A minimal fetch for registry lookups whose connection goes through
// makeGuardedLookup: the address checked against the blocklist is the address
// dialled, so a DNS answer that changes between check and connect (rebinding)
// cannot reach a private address. Redirects are never followed here; the
// caller follows them by hand. Only what runtimeRegistry reads is returned.

import https from 'https';
import { makeGuardedLookup, assertHostNotBlocked } from '../remoteFetch.js';

const MAX_BODY = 1024 * 1024;

export async function pinnedFetch(url, { method = 'GET', headers = {}, signal, lookup = makeGuardedLookup() } = {}) {
  const u = new URL(url);
  if (u.protocol !== 'https:') throw new Error(`${u.origin} is not https`);
  assertHostNotBlocked(u);
  return new Promise((resolve, reject) => {
    const req = https.request(u, { method, headers, lookup, signal }, (res) => {
      const chunks = [];
      let size = 0;
      res.on('data', (c) => {
        size += c.length;
        if (size > MAX_BODY) { req.destroy(new Error(`${u.host} sent more than ${MAX_BODY} bytes`)); return; }
        chunks.push(c);
      });
      res.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        resolve({
          status: res.statusCode,
          ok: res.statusCode >= 200 && res.statusCode < 300,
          headers: { get: (name) => { const v = res.headers[String(name).toLowerCase()]; return Array.isArray(v) ? v.join(', ') : (v ?? null); } },
          json: async () => JSON.parse(body),
        });
      });
      res.on('error', reject);
    });
    req.on('error', reject);
    req.end();
  });
}
