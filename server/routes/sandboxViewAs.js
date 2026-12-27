import { Router } from 'express';
import { getDb } from '../db.js';
import { requireAppAccess, requireAuth } from '../middleware/auth.js';
import { auditMiddleware } from '../middleware/audit.js';
import { rowProtection } from '../services/rowProtection.js';
import { sessionHashOf, startViewAs, stopViewAs, viewAsState } from '../services/sandboxViewAs.js';

// Open an app's sandbox as another person (services/sandboxViewAs.js). For the app
// owner and platform admins; services/manageAccess.js closes it to everyone else.
//   GET    /api/apps/:slug/sandbox-view-as   { active, view_only, people, sample, minutes }
//   POST   same path  { person: <user id> | 'sample' }
//   DELETE same path
//   GET    /api/apps/:slug/row-protection?env=   which tables keep each person to their
//                                               own rows (services/rowProtection.js)
const router = Router();
const PATH = '/apps/:slug/sandbox-view-as';

router.get(PATH, requireAuth, requireAppAccess, (req, res) => {
  const db = getDb();
  res.json(viewAsState(db, req.appRow, sessionHashOf(req, db)));
});

router.post(PATH, requireAuth, requireAppAccess, auditMiddleware('sandbox-view-as-start'), (req, res) => {
  const db = getDb();
  res.json(startViewAs(db, req.appRow, req.user, sessionHashOf(req, db), req.body?.person));
});

router.delete(PATH, requireAuth, requireAppAccess, auditMiddleware('sandbox-view-as-stop'), (req, res) => {
  const db = getDb();
  const h = sessionHashOf(req, db);
  stopViewAs(db, req.appRow, h);
  res.json(viewAsState(db, req.appRow, h));
});

router.get('/apps/:slug/row-protection', requireAuth, requireAppAccess, async (req, res) => {
  res.json(await rowProtection(getDb(), req.appRow, req.query.env === undefined ? 'production' : String(req.query.env)));
});

export default router;
