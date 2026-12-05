import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import { readFileSync } from 'fs';
import { proInstalled } from './pro-overlay.js';

// The coder is AppCrane Pro (step 4 of the open-core split): its parts of
// this file run only where the Pro overlay installed it.
const CODER = proInstalled('coder');
const NEEDS_CODER = !CODER && 'needs the AppCrane Pro coder (overlay not installed)';

// openPullRequest against a stub GitHub REST server reached through
// APPCRANE_GITHUB_API_BASE: a new PR, the 422 "already exists" reuse, and a
// failure, with the token only ever in the Authorization header. Also: a push
// to a coder/* branch does not pass the auto-deploy gate both webhook paths use.

const TOKEN = 'ghp_PRHELPERTESTTOKEN0123456789abcdef';
const calls = [];
let mode = 'create';
const server = http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    calls.push({ method: req.method, url: req.url, auth: req.headers.authorization || null, ua: req.headers['user-agent'], body: chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : null });
    const send = (code, obj) => { res.writeHead(code, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(obj)); };
    if (req.method === 'POST' && req.url === '/repos/acme/widget/pulls') {
      if (mode === 'create') return send(201, { number: 41, html_url: 'https://example.invalid/acme/widget/pull/41' });
      if (mode === 'exists' || mode === 'exists-missing') return send(422, { message: 'Validation Failed', errors: [{ message: 'A pull request already exists for acme:coder/widget-3-1.' }] });
      return send(403, { message: `Resource not accessible by token ${TOKEN}` });
    }
    if (req.method === 'GET' && req.url.startsWith('/repos/acme/widget/pulls?')) {
      if (mode === 'exists-missing') return send(200, []);
      return send(200, [{ number: 40, html_url: 'https://example.invalid/acme/widget/pull/40' }]);
    }
    return send(404, { message: 'unrouted' });
  });
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
process.env.APPCRANE_GITHUB_API_BASE = `http://127.0.0.1:${server.address().port}`;
after(() => server.close());

const { openPullRequest } = await import('../server/services/githubPullRequest.js');
const args = { owner: 'acme', repo: 'widget', token: TOKEN, head: 'coder/widget-3-1', base: 'main', title: 'coder: change', body: 'body text' };

test('opens a PR: POST /pulls with head, base, title, body and the token in the header only', async () => {
  calls.length = 0; mode = 'create';
  const r = await openPullRequest(args);
  assert.deepEqual(r, { number: 41, html_url: 'https://example.invalid/acme/widget/pull/41', reused: false });
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0].body, { title: 'coder: change', body: 'body text', head: 'coder/widget-3-1', base: 'main' });
  assert.equal(calls[0].auth, `token ${TOKEN}`);
  assert.equal(JSON.stringify(r).includes(TOKEN), false);
});

test('reuses the open PR for the same head on a 422 "already exists"', async () => {
  calls.length = 0; mode = 'exists';
  const r = await openPullRequest(args);
  assert.deepEqual(r, { number: 40, html_url: 'https://example.invalid/acme/widget/pull/40', reused: true });
  assert.equal(calls[1].url, '/repos/acme/widget/pulls?head=acme:coder/widget-3-1&state=open');
  assert.equal(calls[1].auth, `token ${TOKEN}`);
});

test('a 422 whose PR cannot be found is GITHUB_PR_NOT_FOUND', async () => {
  mode = 'exists-missing';
  const err = await openPullRequest(args).catch((e) => e);
  assert.equal(err.code, 'GITHUB_PR_NOT_FOUND');
});

test('any other failure is GITHUB_PR_FAILED, with the token scrubbed from the message', async () => {
  mode = 'fail';
  const err = await openPullRequest(args).catch((e) => e);
  assert.equal(err.code, 'GITHUB_PR_FAILED');
  assert.match(err.message, /^GitHub PR creation failed: Resource not accessible/);
  assert.equal(err.message.includes(TOKEN), false);
});

test('AppStudio open_pr goes through openPullRequest, not its own POST /pulls', { skip: NEEDS_CODER }, () => {
  const src = readFileSync(new URL('../server/services/appstudio/worker.js', import.meta.url), 'utf8');
  assert.match(src, /openPullRequest\(\{/);
  assert.equal(/\/pulls`, \{\s*method: 'POST'/.test(src), false);
});

test('a push to a coder/* branch does not pass the auto-deploy gate', async () => {
  const { evaluatePush } = await import('../server/services/deployTrigger.js');
  const config = { app_branch: 'main', branch_filter: null, auto_deploy_sandbox: 1, auto_deploy_prod: 1 };
  assert.equal(evaluatePush(config, 'coder/widget-3-1').action, 'skipped_branch');
  assert.equal(evaluatePush(config, 'main').action, 'deploy');
});
