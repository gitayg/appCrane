import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

// "Rotate secret" for an app's push webhook in the dashboard: the GitHub
// settings modal, the apps list's auto-deploy modal and the Cryptography
// card's "Rotate before enabling FIPS" rows. tsc cannot check that they call
// the route server/routes/webhooks.js serves, send the body it reads, branch on
// the error code it throws, or read the fields the service returns.

const read = (p) => readFileSync(fileURLToPath(new URL(p, import.meta.url)), 'utf8');
const btn = read('../studio-web/src/components/appManage/WebhookSecretRotate.tsx');
const modal = read('../studio-web/src/components/appManage/GithubSettingsModal.tsx');
const apps = read('../studio-web/src/pages/Applications.tsx');
const cryptoCard = read('../studio-web/src/components/crypto/CryptographyCard.tsx');
const route = read('../server/routes/webhooks.js');
const svc = read('../server/services/webhookSecretRotation.js');
const shortKeys = read('../server/services/fipsShortKeys.js');

const ts = createRequire(new URL('../studio-web/package.json', import.meta.url))('typescript');
const js = ts.transpileModule(btn, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX } }).outputText
  .replace(/^import [^\n]*\n/gm, '');
const helpers = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);

test('the button posts to the route the server serves, with the body it reads, through the step-up fetch', () => {
  assert.match(route, /router\.post\('\/:slug\/webhook\/rotate-secret', requireAuth, requireAppAccess, requireWebhookAdmin, requireDashboardSession, requireStepUp\('rotate_webhook_secret'\)/);
  assert.match(btn, /adminApi\.post<RotateRes>\(`\/api\/apps\/\$\{slug\}\/webhook\/rotate-secret`, manual \? \{ manual: true \} : \{\}\)/);
  assert.match(route, /const manual = req\.body\?\.manual === true;/);
});

test('confirm first, saying deliveries signed with the old secret fail until GitHub has the new one', () => {
  assert.match(btn, /if \(busy \|\| !confirm\(ROTATE_CONFIRM\(slug\)\)\) return/);
  const text = helpers.ROTATE_CONFIRM('shop');
  assert.match(text, /webhook secret of shop/);
  assert.match(text, /deliveries signed with the old secret fail from now until GitHub has the new one/);
});

test('a GitHub refusal offers the manual rotation by the code the service throws; the secret is shown only for a manual result', () => {
  assert.match(svc, /'GITHUB_HOOK_UPDATE_FAILED'/);
  assert.match(btn, /e instanceof ApiError && e\.code === 'GITHUB_HOOK_UPDATE_FAILED'/);
  assert.match(btn, /setRes\(await send\(true\)\)/);
  assert.match(svc, /return \{ github: 'manual', reason, secret, message: PASTE \}/);
  assert.match(svc, /return \{ github: 'updated', hook_id: hook\.id, message:/);
  assert.match(btn, /res\?\.github === 'manual' && res\.secret &&/);
  assert.match(btn, /value=\{res\.secret\}/);
});

test('rendered next to "Register on GitHub" for owners and admins in both webhook modals, which show the payload URL the GET returns', () => {
  assert.match(modal, /import \{ WebhookSecretRotate \} from '\.\/WebhookSecretRotate'/);
  assert.match(modal, />Register on GitHub<\/button>\{ctx\.canAdmin && <WebhookSecretRotate slug=\{slug\} \/>\}/);
  assert.match(modal, /value=\{hook\.webhook_url \|\|/);
  assert.match(apps, /import \{ WebhookSecretRotate \} from '\.\.\/components\/appManage\/WebhookSecretRotate'/);
  assert.match(apps, /\(isPlatformAdmin \|\| hookApp\.app_role === 'owner' \|\| hookApp\.app_role === 'admin'\) && <WebhookSecretRotate slug=\{hookApp\.slug\} \/>/);
  assert.match(apps, /value=\{hookCfg\?\.webhook_url \|\|/);
  assert.match(route, /webhook_url: `\$\{getBaseUrl\(\)\}\/api\/webhooks\/\$\{config\.token\}`/);
});

test('the Cryptography card acts on each row: app-webhook rotates that app, github-app-webhook sends the App webhook settings', () => {
  assert.match(shortKeys, /if \(short\(r\.secret\)\) add\('app-webhook', \{ app: r\.slug \}\)/);
  assert.match(cryptoCard, /\{k\.kind === 'app-webhook' && k\.app && <> <WebhookSecretRotate slug=\{k\.app\} onDone=\{reload\} \/><\/>\}/);
  assert.match(cryptoCard, /\{k\.kind === 'github-app-webhook' && <> <GithubAppWebhookSync onDone=\{reload\} \/><\/>\}/);
  assert.match(cryptoCard, /await adminApi\.post\('\/api\/github-app\/webhook-config', \{\}\)/);
  assert.match(read('../server/routes/githubApp.js'), /router\.post\('\/webhook-config'/);
});

test('a manual result keeps the secret on screen: the list reloads (which drops the row) only after an update on GitHub or "Done"', () => {
  assert.match(btn, /const r = await send\(false\)\n\s*setRes\(r\)\n\s*if \(r\.github === 'updated'\) onDone\?\.\(\)/);
  assert.match(btn, /try \{ setRes\(await send\(true\)\) \} catch/);
  assert.equal((btn.match(/onDone\(\)|onDone\?\.\(\)/g) || []).length, 2);
  assert.match(btn, /\{onDone && <button className="btn btn-xs" onClick=\{\(\) => \{ setRes\(null\); onDone\(\) \}\}>Done<\/button>\}/);
});
