// fetch() for AppCrane's own probes of an app's port on this host (health
// checks, live-version, the post-deploy probe).
//
// The URL is always http://localhost:<the app's port><path>, but the RESPONSE
// comes from app code, which is untrusted. fetch() follows redirects by
// default, so an app answering its health path with
// `302 Location: http://169.254.169.254/...` or `http://127.0.0.1:2019/config/`
// had AppCrane request that address — and the health-test route, the MCP
// health tool and the deploy log hand the body back to the caller.
//
// Redirects are still followed while they stay on the same origin (an app
// that 301s /health to /health/ keeps working); a redirect anywhere else is
// returned as the 3xx it is, and the probe reads it as unhealthy.

//
// The answer is bounded in size and in time as a whole, whatever the caller
// does with it: an app that streams its health answer for ever must not fill
// AppCrane's memory or hold a probe open. Over either limit the read fails.

const MAX_REDIRECTS = 5;
export const PROBE_MAX_BYTES = 1024 * 1024;
export const PROBE_MAX_MS = 30_000;

function capped(res, maxBytes, signal) {
  if (!res.body) return res;
  let seen = 0;
  const reader = res.body.getReader();
  const body = new ReadableStream({
    async pull(ctl) {
      try {
        const { done, value } = await reader.read();
        if (done) return ctl.close();
        seen += value.byteLength;
        if (seen > maxBytes) throw new Error(`the app answered with more than ${maxBytes} bytes`);
        ctl.enqueue(value);
      } catch (e) {
        reader.cancel(e).catch(() => {});
        ctl.error(signal.aborted && signal.reason ? signal.reason : e);
      }
    },
    cancel: (why) => reader.cancel(why),
  }, { highWaterMark: 0 });
  return new Response(body, { status: res.status, statusText: res.statusText, headers: res.headers });
}

export async function fetchAppProbe(url, { maxBytes = PROBE_MAX_BYTES, maxMs = PROBE_MAX_MS, signal, ...options } = {}) {
  const deadline = AbortSignal.timeout(maxMs);
  const all = signal ? AbortSignal.any([signal, deadline]) : deadline;
  const finish = (res) => capped(res, maxBytes, all);
  let current = new URL(url);
  for (let hop = 0; ; hop++) {
    const res = await fetch(current, { ...options, signal: all, redirect: 'manual' });
    const location = res.status >= 300 && res.status < 400 ? res.headers.get('location') : null;
    if (!location || hop >= MAX_REDIRECTS) return finish(res);
    let next;
    try { next = new URL(location, current); } catch { return finish(res); }
    if (next.origin !== current.origin) return finish(res);
    await res.body?.cancel().catch(() => {});
    current = next;
  }
}
