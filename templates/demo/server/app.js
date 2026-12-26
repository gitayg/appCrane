import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { verifyRequest } from './identity.js';

const PAGES = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/styles.css': ['styles.css', 'text/css; charset=utf-8'],
  '/app.js': ['app.js', 'text/javascript; charset=utf-8'],
};

function send(res, status, body) {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(JSON.stringify(body));
}
const fail = (res, status, message) => send(res, status, { error: { message } });

async function readJson(req) {
  let text = '';
  for await (const chunk of req) {
    text += chunk;
    if (text.length > 10_000) return null;
  }
  try { return JSON.parse(text); } catch { return null; }
}
const field = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');

export function createHandler({ version, store, publicDir }) {
  return async (req, res) => {
    const path = new URL(req.url, 'http://local').pathname;
    // AppCrane checks the container directly, with no person behind it.
    if (path === '/api/health') return send(res, 200, { status: 'ok', version });

    const check = verifyRequest(req);
    if (!check.ok) return fail(res, 401, check.message);
    const me = check.identity;

    if (req.method === 'GET' && PAGES[path]) {
      const [file, type] = PAGES[path];
      res.writeHead(200, { 'content-type': type, 'cache-control': 'no-cache' });
      return res.end(await readFile(join(publicDir, file)));
    }
    if (req.method === 'GET' && path === '/api/requests') {
      return send(res, 200, { me: { id: me.userId, name: me.name || me.email, canDecide: me.isAppAdmin }, requests: store.list() });
    }
    // JSON only: a form on another site cannot send this content type.
    if (req.method === 'POST' && !/^application\/json\b/.test(req.headers['content-type'] || '')) return fail(res, 415, 'Send JSON');
    if (req.method === 'POST' && path === '/api/requests') {
      const body = await readJson(req);
      const item = field(body?.item, 80);
      if (!item) return fail(res, 400, 'Say what you need');
      return send(res, 201, { request: store.add({ item, reason: field(body.reason, 200), by: me.name || me.email, byId: me.userId }) });
    }
    const decide = /^\/api\/requests\/(\d{1,9})\/(approved|declined)$/.exec(path);
    if (req.method === 'POST' && decide) {
      if (!me.isAppAdmin) return fail(res, 403, "Only the app's admins can decide");
      const row = store.decide(Number(decide[1]), decide[2], me.name || me.email);
      return row ? send(res, 200, { request: row }) : fail(res, 404, 'No such request');
    }
    return fail(res, 404, 'Not found');
  };
}
