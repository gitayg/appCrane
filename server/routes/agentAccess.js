import { Router } from 'express';
import { requireAuth, requireAppUser, requirePlatformAdmin } from '../middleware/auth.js';
import { requireStepUp } from '../services/stepUp.js';
import { AppError } from '../utils/errors.js';
import { clientIp } from '../utils/clientIp.js';
import { isAppOwnerOrPlatformAdmin } from '../services/permissions.js';
import { getDb } from '../db.js';
import {
  agentAccessOn, createCode, createRequest, decide, endForApp, listForApp, redeem, requestForPerson, setAgentAccess, sharesProductionDatabase, stateOf,
} from '../services/agentAccess.js';

// Access for an AI agent by a pasted line or an approved ask (services/agentAccess.js).
//   Open, for the agent:   POST /api/agent-access/requests   POST /api/agent-access/redeem
//   Signed in:             GET|POST /api/agent-access/requests/:code
//   App owner:             GET|POST /api/apps/:slug/agent-access   DELETE /api/apps/:slug/agent-access/:id
//   Platform admin:        GET|PUT /api/agent-access/setting
const WAIT_MS = 25_000;
const MAX_WAITING = 100;
const RATE = { ask: 10, redeem: 60, windowMs: 10 * 60_000 };

const buckets = new Map();
export function resetAgentAccessLimits() { buckets.clear(); }

function limited(kind) {
  return (req, _res, next) => {
    const now = Date.now();
    const key = `${kind}:${clientIp(req)}`;
    if (buckets.size > 20_000) for (const [k, r] of buckets) if (now > r.resetAt) buckets.delete(k);
    let rec = buckets.get(key);
    if (!rec || now > rec.resetAt) { rec = { count: 0, resetAt: now + RATE.windowMs }; buckets.set(key, rec); }
    rec.count += 1;
    next(rec.count > RATE[kind] ? new AppError('Too many requests from this address. Try again in a few minutes.', 429, 'RATE_LIMITED') : undefined);
  };
}

// A key an agent holds must not hand out more access, and a preview of another role changes nothing.
function person(req, _res, next) {
  if (req.user_mcp_key) return next(new AppError('Only a person can do this, from the dashboard', 403, 'KEY_FORBIDDEN'));
  if (req.view_as && req.method !== 'GET') return next(new AppError('Stop viewing as another role first', 403, 'VIEW_AS_READ_ONLY'));
  next();
}

const router = Router();

router.post('/requests', limited('ask'), (req, res) => {
  const { agent, app } = req.body || {};
  res.set('Cache-Control', 'no-store').status(201).json(createRequest({ agent, app, ip: clientIp(req) }));
});

let waiting = 0;
router.post('/redeem', limited('redeem'), async (req, res) => {
  res.set('Cache-Control', 'no-store');
  const code = req.body?.code;
  if (typeof code !== 'string' || !/^ac[sr]_[\w-]{43}$/.test(code)) throw new AppError('Send {"code": "..."} exactly as you were given it', 400, 'VALIDATION');
  let state = stateOf(code);
  if (state === 'pending' && waiting < MAX_WAITING) {
    let open = true;
    res.on('close', () => { open = false; });
    waiting += 1;
    try {
      const until = Date.now() + WAIT_MS;
      while (open && state === 'pending' && Date.now() < until) {
        await new Promise((r) => { setTimeout(r, 1000); });
        state = stateOf(code);
      }
    } finally { waiting -= 1; }
    if (!open) return; // nobody is there to receive a key: leave the approval for the next call
  }
  if (state === 'pending') return res.status(202).json({ status: 'pending', message: 'The person has not answered yet. Run the same command again.' });
  if (state === 'denied') throw new AppError('The person said no. Do not ask again unless they tell you to.', 403, 'DENIED');
  res.json(redeem(code, { ip: clientIp(req) }));
});

router.get('/requests/:code', requireAuth, person, (req, res) => res.json(requestForPerson(req.params.code, req.user)));

const stepUpToApprove = requireStepUp('manage_api_keys');
router.post('/requests/:code', requireAuth, person, (req, res, next) => (req.body?.decision === 'approve' ? stepUpToApprove(req, res, next) : next()), (req, res) => {
  const { decision, app } = req.body || {};
  if (!['approve', 'deny'].includes(decision)) throw new AppError('decision must be approve or deny', 400, 'VALIDATION');
  res.json(decide(req.params.code, { approve: decision === 'approve', slug: app, user: req.user }));
});

router.get('/setting', requireAuth, requirePlatformAdmin, (_req, res) => res.json({ on: agentAccessOn() }));
router.put('/setting', requireAuth, person, requirePlatformAdmin, requireStepUp('security_settings'), (req, res) => {
  if (typeof req.body?.on !== 'boolean') throw new AppError('on must be true or false', 400, 'VALIDATION');
  setAgentAccess(req.body.on, req.user.id);
  res.json({ on: agentAccessOn() });
});

export const appAgentAccess = Router();
const ownerOnly = (req, _res, next) => next(isAppOwnerOrPlatformAdmin(req.user, req.appRow) ? undefined
  : new AppError('Only the app owner or a platform admin can give an agent access', 403, 'FORBIDDEN'));

appAgentAccess.get('/:slug/agent-access', requireAuth, requireAppUser, ownerOnly, (req, res) => {
  const app = req.appRow;
  res.json({ on: agentAccessOn(), agents: listForApp(app.id), shared_database: sharesProductionDatabase(getDb(), app.id) });
});
appAgentAccess.post('/:slug/agent-access', requireAuth, requireAppUser, person, ownerOnly, requireStepUp('manage_api_keys'), (req, res) => {
  res.set('Cache-Control', 'no-store').status(201).json(createCode({ app: req.appRow, userId: req.user.id }));
});
appAgentAccess.delete('/:slug/agent-access/:id', requireAuth, requireAppUser, person, ownerOnly, (req, res) => {
  endForApp(req.appRow.id, Number(req.params.id) || 0, req.user.id);
  res.json({ ok: true });
});

export default router;
