import { Router } from 'express';
import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { AppError } from '../utils/errors.js';

// The files an app's code can take from the AppCrane it runs on (v2.212.0): the
// JavaScript and Python helpers and `crane dev`. Public: they are in the public
// repository and hold nothing of this server.
//
//   GET /api/sdk/appcrane.js | appcrane.py | crane-dev.mjs

const file = (p, type) => ({ type, body: readFileSync(fileURLToPath(new URL(`../../packages/${p}`, import.meta.url))) });
export const SDK_FILES = new Map([
  ['appcrane.js', file('sdk/appcrane.js', 'text/javascript; charset=utf-8')],
  ['appcrane.py', file('sdk-python/appcrane.py', 'text/x-python; charset=utf-8')],
  ['crane-dev.mjs', file('dev/crane-dev.mjs', 'text/javascript; charset=utf-8')],
]);

const router = Router();
router.get('/:file', (req, res) => {
  const f = SDK_FILES.get(req.params.file);
  if (!f) throw new AppError(`There is no such file. There are: ${[...SDK_FILES.keys()].join(', ')}`, 404, 'NOT_FOUND');
  res.set({ 'Content-Type': f.type, 'Cache-Control': 'public, max-age=300', 'X-Content-Type-Options': 'nosniff' }).send(f.body);
});
export default router;
