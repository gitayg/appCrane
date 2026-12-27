import { Router } from 'express';
import multer from 'multer';
import { getDb } from '../db.js';
import { AppError } from '../utils/errors.js';
import { requireAppAccess, requireAuth } from '../middleware/auth.js';
import { auditMiddleware } from '../middleware/audit.js';
import { copyApp } from '../services/copyApp.js';
import { SHOT_BYTES, aboutApp, addScreenshot, removeScreenshot, screenshotFile, screenshotsOf, setTags } from '../services/launchPage.js';

// The Launch page (services/launchPage.js, services/copyApp.js).
//   GET    /api/apps/:slug/about              anybody with access to the app
//   GET    /api/apps/:slug/screenshots/:id    anybody with access to the app
//   PUT    /api/apps/:slug/tags               { tags: [...] }        owner, platform admin
//   POST   /api/apps/:slug/screenshots        picture, caption       owner, platform admin
//   DELETE /api/apps/:slug/screenshots/:id                           owner, platform admin
//   POST   /api/apps/:slug/copy               { name, slug }         owner, platform admin
// services/manageAccess.js closes the last four to everyone else.
const router = Router();

router.get('/apps/:slug/about', requireAuth, requireAppAccess, (req, res) => {
  res.json({ about: aboutApp(getDb(), req.appRow, req.user) });
});

router.put('/apps/:slug/tags', requireAuth, requireAppAccess, auditMiddleware('app-tags'), (req, res) => {
  res.json({ tags: setTags(getDb(), req.appRow, req.body?.tags) });
});

router.get('/apps/:slug/screenshots/:id', requireAuth, requireAppAccess, (req, res) => {
  const f = screenshotFile(getDb(), req.appRow, req.params.id);
  res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
  res.type(f.type).sendFile(f.path);
});

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: SHOT_BYTES, files: 1, fields: 4, fieldSize: 2000 } }).single('screenshot');
router.post('/apps/:slug/screenshots', requireAuth, requireAppAccess, (req, res, next) => {
  upload(req, res, (e) => next(e ? new AppError(e.code === 'LIMIT_FILE_SIZE' ? 'A screenshot can be up to 2 MB' : 'The picture could not be read', 400, 'UPLOAD_ERROR') : undefined));
}, auditMiddleware('app-screenshot-add'), (req, res) => {
  if (!req.file) throw new AppError('Choose a picture', 400, 'NO_FILE');
  res.status(201).json({ screenshots: addScreenshot(getDb(), req.appRow, req.user, req.file.buffer, req.body?.caption) });
});

router.delete('/apps/:slug/screenshots/:id', requireAuth, requireAppAccess, auditMiddleware('app-screenshot-remove'), (req, res) => {
  removeScreenshot(getDb(), req.appRow, req.params.id);
  res.json({ screenshots: screenshotsOf(getDb(), req.appRow.id) });
});

router.post('/apps/:slug/copy', requireAuth, requireAppAccess, async (req, res) => {
  const { name, slug } = req.body || {};
  res.status(201).json({ copy: await copyApp(getDb(), req.user, req.appRow, { name, slug }) });
});

export default router;
