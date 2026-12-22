import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

// Settings > GitHub's "Move to this server" button and the app's "Pull from
// GitHub" settings: tsc cannot check that they call the routes the server
// serves, branch on the codes it throws, or never show a token.

const read = (p) => readFileSync(fileURLToPath(new URL(p, import.meta.url)), 'utf8');
const card = read('../studio-web/src/components/RepoMigrationCard.tsx');
const pull = read('../studio-web/src/components/appManage/GithubPullSettings.tsx');
const modal = read('../studio-web/src/components/appManage/GithubSettingsModal.tsx');
const svcRoute = read('../server/routes/githubService.js');
const pullRoute = read('../server/routes/githubPull.js');
const mv = await import('../server/services/repoMoveFromRelease.js');

const ts = createRequire(new URL('../studio-web/package.json', import.meta.url))('typescript');
const load = async (src) => {
  const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX } }).outputText
    .replace(/^import [^\n]*\n/gm, '');
  return import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
};
const cardJs = await load(card);
const pullJs = await load(pull);

test('Move to this server posts to the route, asks first with the server\'s warning, then confirms', () => {
  assert.match(svcRoute, /router\.post\('\/repo-migration\/:slug\/move-from-release', requirePlatformAdmin,/);
  assert.match(svcRoute, /if \(req\.body\?\.confirm !== true\)/);
  assert.match(svcRoute, /code: 'CONFIRM_REQUIRED', publicDetails: \{ warning: mv\.MOVE_WARNING, plan \}/);
  assert.match(svcRoute, /assertStepUp\(req, 'move_repo_from_release', app\)/);
  assert.match(card, /`\/api\/github-service\/repo-migration\/\$\{encodeURIComponent\(slug\)\}\/move-from-release`/);
  assert.match(card, /e\.code !== 'CONFIRM_REQUIRED'/);
  assert.match(card, /warning = String\(e\.details\.warning \|\| e\.message\)/);
  assert.match(card, /if \(!confirm\(MOVE_CONFIRM\(slug, warning\)\)\) return/);
  assert.match(card, /adminApi\.post<MoveResult>\(url, \{ confirm: true \}\)/);
  const text = cardJs.MOVE_CONFIRM('agentclub', mv.MOVE_WARNING);
  assert.match(text, /Move agentclub onto this server/);
  assert.match(text, /cannot tell whether GitHub has newer code/);
  assert.match(text, /keeps running what it runs now/);
});

test('every app still on GitHub gets a row and a button, tried or not', () => {
  assert.match(card, /data\.pending\.map\(slug => data\.apps\.find\(r => !r\.app_deleted && r\.slug === slug\) \|\| notTried\(slug\)\)/);
  assert.match(card, /onClick=\{\(\) => moveFromRelease\(r\.slug\)\}/);
  assert.match(card, /'Move to this server'/);
});

test('the pull settings use the routes the server serves and never display a token', () => {
  assert.match(pullRoute, /router\.get\('\/apps\/:slug\/github-pull', requireAuth, requireAppAccess, requirePullAdmin,/);
  assert.match(pullRoute, /router\.put\('\/apps\/:slug\/github-pull', requireAuth, requireAppAccess, requirePullAdmin,/);
  assert.match(pullRoute, /router\.post\('\/apps\/:slug\/github-pull\/run', requireAuth, requireAppAccess, requirePullAdmin,/);
  assert.match(pull, /adminApi\.get<PullView>\(`\/api\/apps\/\$\{encodeURIComponent\(slug\)\}\/github-pull\?check=1/);
  assert.match(pull, /adminApi\.put<PullView>\(`\/api\/apps\/\$\{encodeURIComponent\(slug\)\}\/github-pull`, body\)/);
  assert.match(pull, /adminApi\.post<PullResult>\(`\/api\/apps\/\$\{encodeURIComponent\(slug\)\}\/github-pull\/run`\)/);
  assert.match(pull, /<PasswordInput label="GitHub token"/);
  assert.match(pull, /setToken\(''\)/);
  assert.doesNotMatch(pull, /v\.token\b|\.token\}/);
  assert.match(modal, /\{localRepo && \(isPlatformAdmin \|\| isOwner \|\| ctx\.canAdmin\) && \(/);
  assert.match(modal, /<GithubPullSettings slug=\{slug\} maySetToken=\{isPlatformAdmin \|\| isOwner\} \/>/);
  assert.match(pull, /\{maySetToken \? <label className="am2-row">Token/);
  assert.match(pullJs.syncText({ state: 'ahead', ahead: 1, behind: 0, reason: null }), /a pull is refused until GitHub has them/);
});

test('changing the repository says the token is needed again', () => {
  const need = pullJs.needsTokenAgain;
  assert.equal(need(true, 'https://github.com/acme/a', 'https://github.com/acme/b'), true);
  assert.equal(need(true, 'https://github.com/acme/a', ' https://github.com/ACME/a.git/ '), false);
  assert.equal(need(false, 'https://github.com/acme/a', 'https://github.com/acme/b'), false);
  assert.match(pull, /\{tokenAgain && !token && \(/);
  assert.match(pull, /enter the token again/);
  assert.match(pull, /\{v\.token_problem && /);
});
