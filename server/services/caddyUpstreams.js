// Requests Caddy is proxying right now, per upstream port, from its admin API
// (GET /reverse_proxy/upstreams: [{address, num_requests, fails}]).
//
// The visits log (caddyVisits.js) gets a request's line when the request ENDS
// (measured on caddy:2: nothing while a 6 s response was streaming, one line
// after), and a forward_auth route is counted when it starts. A WebSocket or
// event stream held open for days is invisible to both while it lasts, so the
// sleeper asks this before stopping an env: measured on caddy:2, num_requests
// was 0 idle, 1 while that response streamed, 0 after.

const TIMEOUT_MS = 3000;

/** Map<port, in-flight requests>, or null when the admin API did not answer. */
export async function inFlightByPort({ adminUrl = process.env.CADDY_ADMIN_URL || 'http://localhost:2019', fetchFn = fetch } = {}) {
  try {
    const res = await fetchFn(`${adminUrl}/reverse_proxy/upstreams`, {
      headers: { Origin: new URL(adminUrl).origin },
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!res.ok) return null;
    const list = await res.json();
    if (!Array.isArray(list)) return null;
    const out = new Map();
    for (const u of list) {
      const port = Number(String(u?.address ?? '').split(':').pop());
      const n = Number(u?.num_requests) || 0;
      if (Number.isInteger(port) && port > 0) out.set(port, (out.get(port) || 0) + n);
    }
    return out;
  } catch {
    return null;
  }
}
