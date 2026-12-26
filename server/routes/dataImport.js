import { Router } from 'express';
import { requireAuth, requireAppUser } from '../middleware/auth.js';
import {
  discardImport, getImport, grantImported, importedPeople, listImports, runImport, startImport, undoImport,
} from '../services/dataImport/index.js';

// /api/apps/:slug/data-imports: bring an app's database, people and files from
// Lovable, Anything, Supabase or any Postgres (services/dataImport). The file
// is staged first (POST /api/files/staged). requireAppUser is the tier for
// app data; the service then asks for the app owner or a platform admin.

const router = Router();
router.use(requireAuth);

router.get('/:slug/data-imports', requireAppUser, (req, res) => {
  res.json({ imports: listImports(req.user, req.appRow) });
});

router.post('/:slug/data-imports', requireAppUser, (req, res) => {
  const b = req.body || {};
  res.status(202).json(startImport(req.user, req.appRow, { token: b.staged_token, env: b.env, database: b.database }));
});

router.get('/:slug/data-imports/:id', requireAppUser, (req, res) => {
  res.json(getImport(req.user, req.appRow, req.params.id));
});

router.delete('/:slug/data-imports/:id', requireAppUser, (req, res) => {
  discardImport(req.user, req.appRow, req.params.id);
  res.status(204).end();
});

router.post('/:slug/data-imports/:id/run', requireAppUser, async (req, res) => {
  const b = req.body || {};
  res.status(202).json(await runImport(req.user, req.appRow, req.params.id, { confirm: b.confirm, keep_passwords: b.keep_passwords === true, files: b.files !== false }));
});

router.post('/:slug/data-imports/:id/undo', requireAppUser, async (req, res) => {
  res.json(await undoImport(req.user, req.appRow, req.params.id, { confirm: (req.body || {}).confirm }));
});

router.get('/:slug/data-imports/:id/people', requireAppUser, (req, res) => {
  res.json(importedPeople(req.user, req.appRow, req.params.id));
});

router.post('/:slug/data-imports/:id/people/grant', requireAppUser, async (req, res) => {
  res.json(await grantImported(req.user, req.appRow, req.params.id));
});

export default router;
