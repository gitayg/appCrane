import { githubApiBase } from './githubApp.js';
import { scrubToken } from './githubGitAuth.js';
import { AppError } from '../utils/errors.js';

const TIMEOUT_MS = 30000;

/**
 * Open a pull request from `head` into `base`, or return the open one GitHub
 * already has for that head (a 422 "already exists"). The token goes in the
 * Authorization header only; it is never in the result or an error message.
 */
export async function openPullRequest({ owner, repo, token, head, base, title, body, userAgent = 'AppCrane' }) {
  const headers = {
    Accept: 'application/vnd.github.v3+json',
    'User-Agent': userAgent,
    'Content-Type': 'application/json',
  };
  if (token) headers.Authorization = `token ${token}`;
  const repoApi = `${githubApiBase()}/repos/${owner}/${repo}`;
  const scrub = (msg) => scrubToken(String(msg), token);

  let res;
  let data;
  try {
    res = await fetch(`${repoApi}/pulls`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ title, body, head, base }),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    data = await res.json();
  } catch (err) {
    throw new AppError(`GitHub PR creation failed: ${scrub(err.message)}`, 502, 'GITHUB_PR_FAILED');
  }

  if (res.ok) return { number: data.number, html_url: data.html_url, reused: false };

  const alreadyExists = res.status === 422 && (
    data?.message?.toLowerCase().includes('already exists') ||
    (data?.errors || []).some(e => e.message?.toLowerCase().includes('already exists'))
  );
  if (!alreadyExists) {
    throw new AppError(`GitHub PR creation failed: ${scrub(data?.message || res.status)}`, 502, 'GITHUB_PR_FAILED');
  }

  let listRes;
  let listData;
  try {
    listRes = await fetch(`${repoApi}/pulls?head=${owner}:${head}&state=open`, {
      headers,
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    listData = await listRes.json();
  } catch (err) {
    throw new AppError(`PR already exists but could not be found: ${scrub(err.message)}`, 502, 'GITHUB_PR_NOT_FOUND');
  }
  if (!listRes.ok || !listData?.[0]) throw new AppError('PR already exists but could not be found', 502, 'GITHUB_PR_NOT_FOUND');
  return { number: listData[0].number, html_url: listData[0].html_url, reused: true };
}
