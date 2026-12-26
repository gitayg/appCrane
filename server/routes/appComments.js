import { Router } from 'express';
import { requireAuth, requireAppAccess } from '../middleware/auth.js';
import { addComment, deleteComment, listComments, replyToComment, resolveComment } from '../services/appComments/index.js';

// Comments pinned on an app's sandbox or previews (services/appComments/). Open
// to anyone who can open the app; :slug is the app or one of its previews.
// Mounted at /api; auth is per route.

const router = Router();

/** GET /api/apps/:slug/comments?status=open|resolved|all&everywhere=1 */
router.get('/apps/:slug/comments', requireAuth, requireAppAccess, (req, res) => {
  res.json(listComments(req.appRow, req.user, { status: req.query.status === undefined ? 'all' : String(req.query.status), everywhere: req.query.everywhere === '1' }));
});

/** POST /api/apps/:slug/comments — { body, page, selector?, element?, off_x?, off_y? } */
router.post('/apps/:slug/comments', requireAuth, requireAppAccess, (req, res) => {
  res.status(201).json({ thread: addComment(req.appRow, req.user, req.body) });
});

/** POST /api/apps/:slug/comments/:id/replies — { body } */
router.post('/apps/:slug/comments/:id/replies', requireAuth, requireAppAccess, (req, res) => {
  res.status(201).json({ thread: replyToComment(req.appRow, req.user, req.params.id, req.body?.body) });
});

/** PATCH /api/apps/:slug/comments/:id — { resolved } */
router.patch('/apps/:slug/comments/:id', requireAuth, requireAppAccess, (req, res) => {
  res.json({ thread: resolveComment(req.appRow, req.user, req.params.id, req.body?.resolved) });
});

/** DELETE /api/apps/:slug/comments/:id */
router.delete('/apps/:slug/comments/:id', requireAuth, requireAppAccess, (req, res) => {
  deleteComment(req.appRow, req.user, req.params.id);
  res.json({ ok: true });
});

export default router;
