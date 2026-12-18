import { Router } from 'express';
import { clientIp } from '../utils/clientIp.js';
import { handleUpload } from '../services/stageUpload.js';

// PUT /api/stage/upload: the second half of appcrane_stage_upload_url
// (services/stageUpload.js). Its only credential is the single-use token in
// the Authorization header, so it is mounted in index.js at '/api/stage',
// before the global body parsers (the body is read raw, as a stream, whatever
// Content-Type curl sends) and before every '/api' router with a pathless
// requireAuth, which would answer 401 first.
//
// Per-address limit, like the other routes reachable without a session
// (client-errors: 20/min anonymous): a 256-bit token cannot be guessed at any
// rate, so this only bounds the work one address can make the server do.
export const RATE = Object.freeze({ perIp: 30, windowMs: 60_000 });

const buckets = new Map();
export function resetStageUploadRateLimit() { buckets.clear(); }

function allowed(ip, now = Date.now()) {
  const rec = buckets.get(ip);
  if (!rec || now > rec.resetAt) {
    if (buckets.size > 50_000) for (const [k, r] of buckets) if (now > r.resetAt) buckets.delete(k);
    buckets.set(ip, { count: 1, resetAt: now + RATE.windowMs });
    return true;
  }
  rec.count += 1;
  return rec.count <= RATE.perIp;
}

const router = Router();

router.put('/upload', (req, res) => {
  if (!allowed(clientIp(req))) {
    return res.status(429).set('Connection', 'close').json({ error: { code: 'RATE_LIMITED', message: 'too many uploads from this address; try again in a minute' } });
  }
  return handleUpload(req, res);
});

export default router;
