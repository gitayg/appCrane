// The GitHub half of previews: a branch's tip, and the comment with the link.
import { resolveGitHubCredential, parseGithubRepo } from '../githubCredential.js';

const API = 'https://api.github.com';

async function gh(app, path, { method = 'GET', body } = {}) {
  const repo = parseGithubRepo(app.github_url);
  if (!repo) throw new Error('the app has no readable GitHub repository address');
  const cred = await resolveGitHubCredential(app);
  const headers = { Accept: 'application/vnd.github+json', 'User-Agent': 'AppCrane' };
  if (cred.token) headers.Authorization = `${cred.source === 'installation' ? 'Bearer' : 'token'} ${cred.token}`;
  if (body) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${API}/repos/${repo.owner}/${repo.repo}${path}`, {
    method, headers, body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(12000),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(`GitHub answered ${res.status}${data.message ? `: ${data.message}` : ''}`), { status: res.status });
  return data;
}

export async function githubBranchSha(app, branch) {
  const data = await gh(app, `/branches/${encodeURIComponent(branch)}`);
  return data?.commit?.sha || null;
}

/** Post the preview link on the pull request, or edit the comment posted before. Returns the comment id. */
export async function upsertPrComment(app, { prNumber, commentId, body }) {
  if (commentId) {
    try { return (await gh(app, `/issues/comments/${commentId}`, { method: 'PATCH', body: { body } })).id; }
    catch (e) { if (e.status !== 404) throw e; }
  }
  return (await gh(app, `/issues/${prNumber}/comments`, { method: 'POST', body: { body } })).id;
}

export function commentErrorText(e) {
  return [401, 403, 404].includes(e.status)
    ? "GitHub refused the comment: this app's GitHub access can read the repository but not write to pull requests. The preview itself is not affected."
    : `The link could not be posted on the pull request: ${e.message}`;
}
