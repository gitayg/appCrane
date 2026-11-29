// Rotating an app's push-webhook secret (webhook_configs.secret).
//
// The secret is never shown: "Register on GitHub" sends it to the repository
// webhook with the app's personal access token. So when AppCrane can reach that
// hook (a PAT, no GitHub App installation, a hook whose URL ends in this app's
// webhook token) the new secret goes to GitHub first and is stored only after
// GitHub took it; if GitHub refuses, nothing changes. When AppCrane cannot (no
// repository, the read-only GitHub App, no PAT, no hook registered, or the
// caller asked for `manual`), the new secret is stored and returned once so the
// person can set it on GitHub; until they do, deliveries fail the signature check.

import { getDb } from '../db.js';
import { decrypt } from './encryption.js';
import { generateHmacSecret } from './hmacKeys.js';
import { githubApiBase } from './githubApp.js';
import { parseGithubRepo, getInstallation } from './githubCredential.js';
import { AppError } from '../utils/errors.js';

const PASTE = 'Set this secret on the repository webhook on GitHub (Settings -> Webhooks -> Edit -> Secret). Until then GitHub deliveries fail the signature check.';

function hookUpdateFailed(detail) {
  const err = new AppError(`The webhook secret was not rotated: ${detail}. The old secret is unchanged and deliveries keep working. Retry, or rotate without updating GitHub (manual) and set the new secret on the repository webhook yourself.`, 502, 'GITHUB_HOOK_UPDATE_FAILED');
  err.publicDetails = { manual_available: true };
  return err;
}

/** Why AppCrane cannot update the repository webhook itself, or null when it can. */
function unmanagedReason(app) {
  if (!parseGithubRepo(app.github_url)) return 'this app has no GitHub repository AppCrane can reach';
  if (getInstallation(app.id)) return 'this app authenticates with the instance GitHub App, which is read-only and cannot edit repository webhooks';
  if (!app.github_token_encrypted) return 'this app has no GitHub personal access token';
  return null;
}

async function gh(token, method, path, body) {
  const r = await fetch(`${githubApiBase()}${path}`, {
    method,
    headers: {
      Accept: 'application/vnd.github+json',
      Authorization: `token ${token}`,
      'User-Agent': 'AppCrane',
      ...(body && { 'Content-Type': 'application/json' }),
    },
    ...(body && { body: JSON.stringify(body) }),
  });
  const data = await r.json().catch(() => ({}));
  return { ok: r.ok, status: r.status, data };
}

/**
 * { github: 'updated', hook_id } when GitHub's copy was replaced, or
 * { github: 'manual', reason, secret } when the person must set it on GitHub.
 */
export async function rotateAppWebhookSecret(app, { manual = false } = {}) {
  const db = getDb();
  const cfg = db.prepare('SELECT token FROM webhook_configs WHERE app_id = ?').get(app.id);
  if (!cfg) throw new AppError('This app has no webhook configured', 404, 'NOT_FOUND');
  const secret = generateHmacSecret();
  const store = () => db.prepare('UPDATE webhook_configs SET secret = ? WHERE app_id = ?').run(secret, app.id);

  const reason = manual ? 'rotated without updating GitHub, as asked' : unmanagedReason(app);
  if (reason) {
    store();
    return { github: 'manual', reason, secret, message: PASTE };
  }

  let token;
  try { token = decrypt(app.github_token_encrypted); } catch { throw hookUpdateFailed('the stored GitHub token could not be decrypted'); }
  const { owner, repo } = parseGithubRepo(app.github_url);
  const base = `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/hooks`;

  let list;
  try { list = await gh(token, 'GET', `${base}?per_page=100`); } catch (e) { throw hookUpdateFailed(`GitHub could not be reached (${e.message})`); }
  if (!list.ok) throw hookUpdateFailed(`GitHub answered ${list.status} listing the repository webhooks${list.data?.message ? ` (${list.data.message})` : ''}`);
  const suffix = `/api/webhooks/${cfg.token}`;
  const hook = (Array.isArray(list.data) ? list.data : []).find((h) => typeof h?.config?.url === 'string' && h.config.url.replace(/\/+$/, '').endsWith(suffix));
  if (!hook) {
    store();
    return { github: 'manual', reason: `no webhook for this app is registered on ${owner}/${repo}; "Register on GitHub" sends the new secret`, secret, message: PASTE };
  }

  let patched;
  try {
    patched = await gh(token, 'PATCH', `${base}/${hook.id}/config`, {
      url: hook.config.url,
      content_type: hook.config.content_type || 'json',
      insecure_ssl: hook.config.insecure_ssl ?? '0',
      secret,
    });
  } catch (e) { throw hookUpdateFailed(`GitHub could not be reached (${e.message})`); }
  if (!patched.ok) throw hookUpdateFailed(`GitHub answered ${patched.status} updating webhook ${hook.id}${patched.data?.message ? ` (${patched.data.message})` : ''}`);
  store();
  return { github: 'updated', hook_id: hook.id, message: `The new secret is stored and set on the ${owner}/${repo} webhook.` };
}
