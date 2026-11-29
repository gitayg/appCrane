import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import crypto from 'crypto';
import { mkdtempSync, rmSync, readFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// githubCoderToken must refuse an app whose credential resolves to the GitHub
// App installation even when that installation hands out a working token: the
// App is read-only, so the coder cannot push or open a pull request with it.
// The installation token is served by a stub of GitHub's REST API.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-ghguards-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = '5'.repeat(64);
process.env.LOG_LEVEL = 'error';

const INSTALLATION_ID = 6121;
const INSTALLATION_TOKEN = 'ghs_CODERGUARDINSTALLATIONTOKEN0123456';
const PAT = 'ghp_CODERGUARDPAT0123456789abcdefghij';
const tokenCalls = [];
const api = http.createServer((req, res) => {
  req.resume();
  req.on('end', () => {
    res.setHeader('Content-Type', 'application/json');
    if (req.method === 'POST' && /access_tokens$/.test(req.url)) {
      tokenCalls.push(req.url);
      res.statusCode = 201;
      return res.end(JSON.stringify({ token: INSTALLATION_TOKEN, expires_at: new Date(Date.now() + 3600_000).toISOString() }));
    }
    res.statusCode = 404;
    res.end(JSON.stringify({ message: 'unrouted' }));
  });
});
await new Promise((r) => api.listen(0, '127.0.0.1', r));
process.env.APPCRANE_GITHUB_API_BASE = `http://127.0.0.1:${api.address().port}`;

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { encrypt } = await import('../server/services/encryption.js');
const ghApp = await import('../server/services/githubApp.js');
const { githubCoderToken } = await import('../server/services/builder/githubRelease.js');

const { privateKey: PEM } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});
ghApp.saveAppConfig({
  id: 777002, slug: 'appcrane-guards', name: 'AppCrane', owner: { login: 'acme' },
  html_url: 'https://github.example.invalid/apps/appcrane-guards', client_id: 'Iv1.x',
  client_secret: 'cs', webhook_secret: 'ws', pem: PEM,
});

after(() => {
  api.close();
  try { rmSync(ROOT, { recursive: true, force: true }); } catch (_) {}
});

function mkApp(slug, { installed }) {
  const id = db.prepare("INSERT INTO apps (name,slug,slot,source_type,github_url,branch,github_token_encrypted) VALUES (?,?,?,'github',?,'main',?)")
    .run(slug, slug, 960 + (installed ? 1 : 0), 'https://github.com/acme/widget', encrypt(PAT)).lastInsertRowid;
  if (installed) {
    db.prepare("INSERT INTO app_github_installations (app_id, slug, installation_id, repo_full_name) VALUES (?, ?, ?, 'acme/widget')")
      .run(id, slug, INSTALLATION_ID);
  }
  return db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
}

test('an app that signs in with the GitHub App is refused even though the installation token works', async () => {
  const app = mkApp('guard-inst', { installed: true });
  await assert.rejects(githubCoderToken(app), (err) => {
    assert.equal(err.code, 'GITHUB_APP_READ_ONLY');
    assert.ok(!err.message.includes(INSTALLATION_TOKEN));
    return true;
  });
  assert.equal(tokenCalls.length, 1, 'the installation token was not even asked for, so the refusal was not reached by this path');
});

test('a PAT app gets its PAT', async () => {
  assert.equal(await githubCoderToken(mkApp('guard-pat', { installed: false })), PAT);
});

test('the AppStudio merge call goes to githubApiBase(), like the pull request it merges', () => {
  const src = readFileSync(new URL('../server/services/appstudio/worker.js', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /https:\/\/api\.github\.com/, 'worker.js still hard-codes the GitHub API host');
  assert.match(src, /fetch\(`\$\{githubApiBase\(\)\}\/repos\/\$\{owner\}\/\$\{repo\}\/pulls\/\$\{prNumber\}\/merge`/);
});
