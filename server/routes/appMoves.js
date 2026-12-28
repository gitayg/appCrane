import { Router } from 'express';
import { createWriteStream, truncateSync } from 'fs';
import { requireAuth, requireAppUser } from '../middleware/auth.js';
import { AppError } from '../utils/errors.js';
import { requireStepUp } from '../services/stepUp.js';
import { discardExport, exportFile, listExports, startExport } from '../services/moveApp/export.js';
import { beginUpload, currentMove, discardMove, getMove, runMove, startCheck, uploadTarget } from '../services/moveApp/import.js';

// One app to another AppCrane server in a single file (services/moveApp).
//   /api/apps/:slug/move-exports   the app out: owner or platform admin
//   /api/app-moves                 a file in: whoever may create apps here
// Both from a signed-in dashboard session only. The file holds every secret of an
// app, so a leaked API or MCP key must not be enough to take one along.

const fromDashboard = (req, _res, next) => next(req.auth_kind === 'session' && !req.view_as ? undefined
  : new AppError('An app is moved only from a signed-in dashboard session, not with an API key, MCP key or agent.', 403, 'SESSION_REQUIRED'));

export const exportRoutes = Router();
exportRoutes.use(requireAuth);

exportRoutes.get('/:slug/move-exports', requireAppUser, (req, res) => { res.json(listExports(req.user, req.appRow)); });

exportRoutes.post('/:slug/move-exports', requireAppUser, fromDashboard, requireStepUp('move_app'), (req, res) => {
  res.set('Cache-Control', 'no-store').status(202).json(startExport(req.user, req.appRow));
});

exportRoutes.get('/:slug/move-exports/:id/download', requireAppUser, fromDashboard, requireStepUp('move_app'), (req, res, next) => {
  const f = exportFile(req.user, req.appRow, req.params.id);
  res.set({ 'Cache-Control': 'no-store', 'Content-Type': 'application/octet-stream' });
  res.download(f.path, f.filename, { dotfiles: 'allow' }, (e) => { if (e && !res.headersSent) next(e); });
});

exportRoutes.delete('/:slug/move-exports/:id', requireAppUser, (req, res) => {
  discardExport(req.user, req.appRow, req.params.id);
  res.status(204).end();
});

export const importRoutes = Router();
importRoutes.use(requireAuth, fromDashboard);

importRoutes.get('/', (req, res) => { res.json({ move: currentMove(req.user) }); });
importRoutes.post('/', (req, res) => { res.status(201).json(beginUpload(req.user, req.body || {})); });
importRoutes.get('/:id', (req, res) => { res.json(getMove(req.user, req.params.id)); });
importRoutes.delete('/:id', (req, res) => { discardMove(req.user, req.params.id); res.status(204).end(); });

// The file in pieces, each at the offset the server has reached: a large file gets
// through a proxy's body limit, and a dropped connection costs one piece.
const writing = new Set();
importRoutes.put('/:id/data', (req, res) => {
  const { path, have, size } = uploadTarget(req.user, req.params.id);
  const offset = Number(req.query.offset);
  if (offset !== have) return res.status(409).json({ error: { code: 'OFFSET_MISMATCH', message: `Send the file from byte ${have}.` }, received_bytes: have });
  if (writing.has(req.params.id)) throw new AppError('Another piece of this file is still arriving.', 409, 'UPLOAD_BUSY');
  writing.add(req.params.id);
  const out = createWriteStream(path, { flags: 'a', mode: 0o600 });
  let total = have; let refusal = null; let ended = false;
  const finish = (status, body) => {
    if (ended) return;
    ended = true;
    if (status !== 200) { try { truncateSync(path, have); } catch { /* not written yet */ } }
    writing.delete(req.params.id);
    if (!res.headersSent) res.status(status).json(body);
  };
  const refuse = (status, code, message) => { if (!refusal) { refusal = [status, { error: { code, message } }]; out.end(); } };
  req.on('data', (chunk) => {
    if (refusal) return;
    total += chunk.length;
    if (total > size) return refuse(413, 'TOO_LARGE', 'More arrived than the size you gave for this file.');
    if (!out.write(chunk)) { req.pause(); out.once('drain', () => req.resume()); }
  });
  req.on('end', () => { if (!refusal) out.end(); });
  req.on('aborted', () => refuse(400, 'ABORTED', 'The connection dropped.'));
  out.on('error', (e) => finish(e.code === 'ENOSPC' ? 507 : 500, { error: { code: 'WRITE_FAILED', message: e.code === 'ENOSPC' ? 'This server ran out of disk space.' : 'The file could not be stored.' } }));
  out.on('finish', () => (refusal ? finish(...refusal) : finish(200, { received_bytes: total })));
});

importRoutes.post('/:id/check', async (req, res) => { res.status(202).json(await startCheck(req.user, req.params.id, (req.body || {}).code)); });
importRoutes.post('/:id/run', async (req, res) => {
  const b = req.body || {};
  res.status(202).json(await runMove(req.user, req.params.id, { name: b.name, slug: b.slug, people: b.people === true }));
});
