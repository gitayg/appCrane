/**
 * .env* files never go into a Crane-hosted app's repository.
 *
 * A Crane-hosted app (managedRepo.usesLocalRepo) keeps its .env files outside
 * git, encrypted in app_env_files (envFileStore.js), and deploy writes them
 * into the release over whatever the clone has at that path. So a pushed .env
 * is two problems at once: its secrets sit in git and in every repository
 * backup forever, and at deploy a stored file at the same path silently
 * replaces it. Refusing the push is the only outcome that is not a surprise.
 *
 * The rule is by BASENAME, case-insensitive, at any depth: `.env`, `.ENV`,
 * `.env.example`, `web/.env.local` are all refused. That is wider than
 * conversion's case-sensitive exclusion on purpose — git on a case-insensitive
 * filesystem checks `.ENV` out as a file dotenv loaders read.
 *
 * GitHub-backed managed apps are not affected: their pushes were never merged
 * with stored files, and changing what they accept is a separate decision.
 * The coder's release on a GitHub-connected app refuses them too (`github`),
 * with a message about that app's GitHub repository rather than AppCrane's.
 *
 * `git push` to a Crane-hosted app and a pull from GitHub are held to
 * isSecretEnvFilePath: the same names minus templates (.env.example, .sample,
 * .template, .dist), which most repositories carry and which hold no values.
 *   - A push is checked commit by commit, because a file added in one commit
 *     and deleted in the next is still in the history.
 *   - A pull is checked by its result against AppCrane's copy: what an old
 *     GitHub commit held can only be undone by rewriting GitHub's history.
 * Neither blocks a deletion, or a .env that was there before and is unchanged.
 *
 * Errors carry paths only, never content.
 */

export const ENV_FILE_IN_PUSH = 'ENV_FILE_IN_PUSH';

export function isEnvFilePath(path) {
  if (typeof path !== 'string') return false;
  const base = path.split('/').pop();
  return base.toLowerCase().startsWith('.env');
}

const TEMPLATE_RE = /^\.env(?:[._-].*)?[._-](?:example|sample|template|dist)$/i;

export function isSecretEnvFilePath(path) {
  return isEnvFilePath(path) && !TEMPLATE_RE.test(path.split('/').pop());
}

// The server's git runs with literal pathspecs; this one is a pattern.
const ENV_PATHSPEC = ':(top,glob,icase)**/.env*';
const RAW = ['--no-renames', '--no-abbrev', '--raw', '-z'];

/** git arguments listing .env* changes in the commits of `sha` no ref of the repository reaches yet. */
export function envChangesInNewCommitsArgs(sha) {
  return ['--no-literal-pathspecs', '-c', 'log.showRoot=true', '-c', 'log.showSignature=false', 'log', '--no-color', '--full-history', '--format=', '-c', ...RAW,
    sha, '--not', '--all', '--', ENV_PATHSPEC];
}

/** git arguments listing .env* differences from commit `from` to commit `to`. */
export function envChangesBetweenArgs(from, to) {
  return ['--no-literal-pathspecs', 'diff-tree', '-r', ...RAW, from, to, '--', ENV_PATHSPEC];
}

/** The secret .env files that raw `-z` output adds or changes; deletions are left out. */
export function secretEnvPathsIn(raw) {
  const out = new Set();
  const parts = String(raw).split('\0');
  for (let i = 0; i < parts.length; i++) {
    // `:<mode> <mode> <sha> <sha> <status>`; a merge has one more colon, mode and sha per extra parent.
    const m = /^\s*(:+)((?:[0-7]{6} )+)/.exec(parts[i]);
    if (!m) continue;
    const modes = m[2].trim().split(' ');
    const path = parts[++i];
    if (modes[m[1].length] !== '000000' && isSecretEnvFilePath(path)) out.add(path);
  }
  return [...out];
}

export function namedPaths(paths, max = 5) {
  const shown = paths.slice(0, max).map((p) => JSON.stringify(p)).join(', ');
  return paths.length > max ? `${shown} and ${paths.length - max} more` : shown;
}

/** Throw ENV_FILE_IN_PUSH (status 422) when any of `paths` is a .env* file. */
export function refuseEnvFilePaths(slug, paths, { github = false } = {}) {
  const offending = [...new Set(paths.filter(isEnvFilePath))];
  if (offending.length === 0) return;
  const named = `${ENV_FILE_IN_PUSH}: refusing to commit .env file(s) to '${slug}': ${offending.map((p) => JSON.stringify(p)).join(', ')}. `;
  const err = new Error(github
    ? named +
      'This app\'s code lives in its GitHub repository, and the coder never commits .env files to it, so their secrets stay out of the repository and its history. ' +
      'Nothing was committed and no pull request was opened. Set each value as an environment variable instead (appcrane_set_secret). ' +
      'Remove the .env file(s) from this release and retry.'
    : named +
    'This app\'s repository is hosted on AppCrane, which keeps .env files out of git so their secrets never enter the repository or its backups. ' +
    'Nothing was committed. Set each value as an environment variable instead (appcrane_set_secret), ' +
    'or have an app owner replace the stored .env file in the AppCrane dashboard (app page, "Stored .env files", or PUT /api/apps/<slug>/env-files). ' +
    'Remove the .env file(s) from this push and retry.',
  );
  err.code = ENV_FILE_IN_PUSH;
  err.status = 422;
  err.paths = offending;
  throw err;
}

/**
 * Audit-log copy of MCP push arguments with the content of any .env* file
 * replaced by its length. The push is refused, but the call is still audited,
 * and redactAuditArgs keeps the first 120 characters of a `content` string.
 */
export function redactEnvFileContentInArgs(args, toolName = '') {
  if (!args || typeof args !== 'object') return args;
  // A file written to /data can be a key or a credentials file under any name.
  if (toolName === 'appcrane_cp' && typeof args.content === 'string') {
    return { ...args, content: `[redacted file content: ${args.content.length} chars]` };
  }
  const mask = (v) => (typeof v === 'string' ? `[redacted .env content: ${v.length} chars]` : v);
  let out = args;
  if (Array.isArray(args.files) && args.files.some((f) => f && isEnvFilePath(f.path))) {
    out = { ...out, files: args.files.map((f) => (f && isEnvFilePath(f.path) && 'content' in f ? { ...f, content: mask(f.content) } : f)) };
  }
  if (isEnvFilePath(args.path) && 'content' in args) out = { ...out, content: mask(args.content) };
  return out;
}
