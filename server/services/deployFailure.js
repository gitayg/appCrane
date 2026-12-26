// Why a deploy failed, in words an app's owner can act on.
//
// Reads the deployments row (failure_reason and log) and matches the failures
// AppCrane and the common build tools report; nothing is stored, so a better
// rule also explains old deploys. The first rule that matches wins, so specific
// ones come first. A failure no rule knows still gets its phase and the line
// that says most.
//
// Build output is written by the app's code and its packages. It is quoted as
// evidence (one scrubbed line) and never followed. It is the owner's and platform
// admins' to read, like the log (deployLog.js deploymentFor).

import { getDb } from '../db.js';
import { scrubOutput } from './outputScrub.js';

const TAIL_LINES = 600;
const LINE_MAX = 600;
// eslint-disable-next-line no-control-regex
const ANSI = /\x1b?\[[0-9;]{1,16}m/g;
const OUT_START = /── container stdout\/stderr/;
const OUT_END = /── end container output/;

function read(row) {
  const reason = String(row.failure_reason || '');
  const all = String(row.log || '').slice(-400_000).split('\n').slice(-TAIL_LINES);
  const lines = [...all, ...reason.split('\n').slice(-120)].map((l) => l.slice(0, LINE_MAX).replace(ANSI, '').replace(/^\[\d\d:\d\d:\d\d\] /, ''));
  const app = [];
  let inside = false;
  for (const l of lines) {
    if (OUT_START.test(l)) { inside = true; continue; }
    if (OUT_END.test(l)) { inside = false; continue; }
    if (inside && l.trim()) app.push(l.trim());
  }
  const at = lines.findIndex((l) => l.startsWith('DEPLOY FAILED: '));
  const failed = at < 0 ? '' : [lines[at].slice(15), ...lines.slice(at + 1, at + 3)].join('\n');
  const head = reason || failed;
  const crashed = /Container (?:exited|restarted)|exited with code/.test(head);
  const phase = /^(?:docker|nixpacks) build failed/.test(head) || lines.some((l) => /returned a non-zero code: \d/.test(l)) ? 'build'
    : /failed (?:TCP )?health check/.test(head) ? 'start' : 'other';
  return { head, lines, app, phase, crashed, scope: phase === 'start' ? [...app, ...head.split('\n')] : [...head.split('\n').slice(0, 1), ...lines] };
}

/** The last line of `from` that matches, with its groups. */
function find(from, re) {
  for (let i = from.length - 1; i >= 0; i--) { const m = re.exec(from[i]); if (m) return m; }
  return null;
}

const PLATFORM = 'This is a problem on the server, not in the app: ask a platform admin to look at it.';
const RETRY = 'Deploy again. If it fails the same way, ask a platform admin to look at the server.';
const REDEPLOY = 'Commit the change and deploy again.';

// { code, in: 'build'|'start' (else any), head: only AppCrane's own message, crashed: only when the app exited,
//   re (run on one line at a time), say(m, ctx) -> {title, detail, fixes} }.
const RULES = [
  { code: 'interrupted', re: /^\[Deployment interrupted by service restart\]/, say: () => ({ title: 'AppCrane restarted during this deploy', detail: 'The server was updated or restarted before the deploy finished.', fixes: ['Deploy again.'] }) },
  { code: 'disk_full', re: /no space left on device|ENOSPC/i, say: () => ({ title: 'The server ran out of disk space', detail: 'There was no room left to build or start the app.', fixes: [PLATFORM, 'They can free space on the Host page, then you can deploy again.'] }) },
  { code: 'not_enough_memory', head: true, re: /INSUFFICIENT_MEMORY|not enough (?:free )?memory|would commit more memory/i, say: () => ({ title: 'The server does not have enough free memory for this app', detail: 'AppCrane did not start it, so the apps already running keep theirs.', fixes: ['Try again later, or lower the memory limit of this app on its Resources tab.', 'A platform admin can make room by stopping apps nobody uses.'] }) },
  { code: 'superseded', head: true, re: /^Reclaimed: stale/, say: () => ({ title: 'A newer deploy took over', detail: 'This one had stopped making progress, so the next deploy replaced it.', fixes: ['Look at the newer deploy instead.'] }) },
  { code: 'no_build_method', head: true, re: /NO_BUILD_METHOD/, say: () => ({ title: 'AppCrane does not know how to build this app', detail: 'It has no Dockerfile and no package.json, and the builder for other languages is not installed on this server.', fixes: ['Add a Dockerfile. Your coding tool can write one: ask it for "a Dockerfile for this app that listens on the PORT variable".'] }) },
  { code: 'stale_dist', head: true, re: /DIST_OUT_OF_SYNC/, say: () => ({ title: 'The built files in the repository are out of date', detail: 'The committed build folder does not match its own index.html, so the app would load a blank page.', fixes: ['Build the front end again and commit the result, or stop committing the build folder and let AppCrane build it.'] }) },
  { code: 'dockerfile_invalid', head: true, re: /Dockerfile validation failed|dockerfile parse error|unknown instruction/i, say: () => ({ title: 'The Dockerfile has a mistake', detail: 'It could not be used to build the app.', fixes: ['Fix the line named in the build log.', REDEPLOY] }) },
  { code: 'repo_access', re: /Authentication failed for|could not read Username|Repository not found|The requested URL returned error: 40[134]|token .{0,40}expired/i, say: () => ({ title: 'AppCrane could not read the code from GitHub', detail: 'The repository was moved or made private, or the saved token no longer works.', fixes: ['Check the repository address in the app\'s settings.', 'Save a new GitHub token that can read this repository.'] }) },
  { code: 'branch_missing', re: /Remote branch (\S{1,200}) not found|couldn't find remote ref (\S{1,200})/i, say: (m) => ({ title: 'The branch to deploy does not exist', detail: `GitHub has no branch called ${m[1] || m[2]}.`, fixes: ['Pick a branch that exists in the app\'s settings, or push this one.'] }) },
  { code: 'code_mismatch', head: true, re: /Supply-chain verify FAILED|^Deploy integrity: /, say: () => ({ title: 'The code did not match the last recorded push', detail: 'AppCrane stops a deploy when the code it is about to build is not exactly what was pushed.', fixes: ['Push the code again, then deploy.', 'If nobody on your team pushed it, ask a platform admin to check who did.'] }) },
  { code: 'container_conflict', head: true, re: /The container name "[^"]{1,200}" is already in use|No such image: /, say: () => ({ title: 'Two deploys got in each other\'s way', detail: 'The server still held a container or image from another deploy.', fixes: [RETRY] }) },
  { code: 'server_storage', re: /VOLUME_(?:SEED|PREP)_FAILED|content digest \S{1,100} not found|failed to export (?:image|layer)|failed to unpack image|failed to extract layer|failed to register layer/, say: () => ({ title: 'The server could not store the built app', detail: 'Docker on the server failed while storing or preparing it. The code itself may be fine.', fixes: [RETRY] }) },
  { code: 'lockfile', in: 'build', re: /npm ci.{0,80}can only install|ERR_PNPM_OUTDATED_LOCKFILE|lockfile needs to be updated|because --locked was passed|lock file.{0,80}(?:not up to date|out of (?:date|sync))|Missing: \S{1,200} from lock file/i, say: () => ({ title: 'The lock file does not match the list of packages', detail: 'A package was added or changed without updating the lock file that pins the exact versions.', fixes: ['Run your package install (for example npm install, or cargo update --workspace) and commit the lock file it changes.', REDEPLOY] }) },
  { code: 'package_missing', in: 'build', re: /npm (?:ERR!|error) 404 {1,4}'?([@\w./-]{1,200}?)(?:@[^'\s]{0,60})?'? is not in|No matching distribution found for (\S{1,200})|"([@\w./-]{1,200})": Not found/i, say: (m) => ({ title: 'A package does not exist', detail: `${m[1] || m[2] || m[3]} was not found in the public registry. The name may be misspelled or made up, or the package is private.`, fixes: ['Check the name before you install anything similar: coding tools sometimes invent package names.', REDEPLOY] }) },
  { code: 'package_conflict', in: 'build', re: /npm (?:ERR!|error) (?:code )?ERESOLVE|conflicting (?:peer )?dependenc/i, say: () => ({ title: 'Two packages need different versions of the same thing', detail: 'The package manager could not find versions that work together.', fixes: ['Ask your coding tool to fix the version conflict shown in the build log.', REDEPLOY] }) },
  { code: 'copy_missing', in: 'build', re: /(?:COPY|ADD) failed: .{0,200}?([\w./*-]{1,200}): (?:not found|no such file)|failed to (?:compute cache key|calculate checksum).{0,200}"([^"]{1,200})": not found|COPY failed: no source files were specified/i, say: (m) => ({ title: 'The Dockerfile copies a file that is not there', detail: m[1] || m[2] ? `${m[1] || m[2]} is not in the code that was deployed.` : 'A COPY line in the Dockerfile matches no files.', fixes: ['Commit the missing file (check .gitignore and .dockerignore), or remove that COPY line.', REDEPLOY] }) },
  { code: 'out_of_memory_build', in: 'build', re: /JavaScript heap out of memory|signal: killed|SIGKILL|returned a non-zero code: 137/, say: () => ({ title: 'The build ran out of memory', detail: 'It was stopped because it used more memory than the server allows a build.', fixes: ['Try again when the server is less busy.', 'If it happens again, build a smaller front end or ask a platform admin to raise the build limit.'] }) },
  { code: 'typescript', in: 'build', re: /error (TS\d{3,5}): (.{1,200})/, say: (m) => ({ title: 'The code does not pass its type check', detail: `TypeScript stopped the build: ${m[2]}`, fixes: ['Paste the TypeScript errors from the build log into your coding tool and ask it to fix them.', REDEPLOY] }) },
  { code: 'module_missing', re: /(?:Cannot find (?:module|package)|Can't resolve|Could not resolve|Failed to resolve import) ["']([^"']{1,200})["']|ModuleNotFoundError: No module named ["']([^"']{1,200})["']/, say: (m, c) => ({ title: 'The code uses something that is not there', detail: `${m[1] || m[2]} could not be found${c.phase === 'start' ? ' when the app started' : ' during the build'}.`, fixes: [/^[./]/.test(m[1] || m[2]) ? 'Check that the file is committed and that capital letters in its name match: this server treats App.js and app.js as different files.' : 'Add it to the app\'s list of packages (package.json, requirements.txt) and commit that file.', REDEPLOY] }) },
  { code: 'network', in: 'build', re: /ENOTFOUND|EAI_AGAIN|ETIMEDOUT|ECONNRESET|network timeout|Temporary failure in name resolution|TLS handshake timeout|i\/o timeout/, say: () => ({ title: 'A download failed during the build', detail: 'The server could not reach a package registry or another site the build needs.', fixes: [RETRY] }) },
  { code: 'build_failed', in: 'build', re: /The command '(.{1,300})' returned a non-zero code: (\d{1,3})/, say: (m) => ({ title: 'A build step failed', detail: `This step stopped with an error: ${m[1].replace(/^\/bin\/sh -c /, '').slice(0, 160)}`, fixes: ['Read the lines just above the end of the build log, or paste them into your coding tool and ask it to fix them.', REDEPLOY] }) },
  { code: 'health_body', in: 'start', head: true, re: /body wasn't JSON|missing required fields/, say: (m, c) => ({ title: 'The app\'s health page does not say what AppCrane expects', detail: `${healthPath(c)} must answer with a status and a version.`, fixes: ['Answer with {"status":"ok","version":"1.0.0"}.', REDEPLOY] }) },
  { code: 'health_path', in: 'start', head: true, re: /last status: (4\d\d)\b/, say: (m, c) => ({ title: 'The app is running, but its health page is missing', detail: `AppCrane asked for ${healthPath(c)} and got ${m[1]}.`, fixes: ['Add that page, or name one that exists: be.health in deployhub.json, for example "/".', REDEPLOY] }) },
  { code: 'out_of_memory', in: 'start', all: true, re: /OOM-KILLED|exit=137\b|Container exited with code 137|JavaScript heap out of memory/, say: () => ({ title: 'The app ran out of memory while starting', detail: 'It needs more memory than its limit.', fixes: ['Raise its memory limit on the Resources tab, then deploy again.'] }) },
  { code: 'database', in: 'start', re: /ECONNREFUSED.{0,80}:(?:5432|3306|6379|27017)\b|connection to server .{0,200}failed|could not connect to server|password authentication failed|Can't connect to MySQL|no pg_hba\.conf entry/i, say: () => ({ title: 'The app could not connect to its database', detail: 'It stopped because the database did not answer or refused the login.', fixes: ['Check that the app reads its database address from DATABASE_URL and not from a value in the code.', 'If it has no database yet, add one on the Resources tab.'] }) },
  { code: 'database_table', in: 'start', re: /relation "([^"]{1,120})" does not exist|Table '([^']{1,120})' doesn't exist|no such table: (\S{1,120})/, say: (m) => ({ title: 'The database is missing a table', detail: `The app looked for ${m[1] || m[2] || m[3]} and it is not there.`, fixes: ['Create the tables when the app starts, or run its migrations as part of the start command.', REDEPLOY] }) },
  { code: 'setting_missing', in: 'start', crashed: true, re: /\b([A-Z][A-Z0-9]{1,40}(?:_[A-Z0-9]{1,40}){1,8})\b.{0,60}(?:not set|is required|is missing|must be set|must be provided|undefined|not defined|not configured|not found)|(?:[Mm]issing|[Rr]equired?s?|[Pp]lease set|[Mm]ust set|[Pp]rovide|KeyError:).{0,60}\b([A-Z][A-Z0-9]{1,40}(?:_[A-Z0-9]{1,40}){1,8})\b/, say: (m) => ({ title: 'The app needs a setting it does not have', detail: `It stopped because ${m[1] || m[2]} is not set.`, fixes: [`Add ${m[1] || m[2]} on the Env vars tab, for the same environment you deployed to, then deploy again.`] }) },
  { code: 'permission', in: 'start', re: /EACCES.{0,120}?'([^']{1,200})'|Permission denied: '([^']{1,200})'|EROFS|Read-only file system/, say: (m) => ({ title: 'The app tried to write where it may not', detail: `${m[1] || m[2] || 'A folder of the app'} cannot be written to.`, fixes: ['Keep files the app writes under /data: that folder is writable and is kept between deploys.', REDEPLOY] }) },
  { code: 'port_in_use', in: 'start', re: /EADDRINUSE|[Aa]ddress already in use/, say: () => ({ title: 'The app starts two servers on the same port', detail: 'The second one could not start.', fixes: ['Start one server only, on the port in the PORT variable.', REDEPLOY] }) },
  { code: 'syntax', in: 'start', re: /^(?:SyntaxError|IndentationError|TypeError|ReferenceError|NameError|ImportError|AttributeError): (.{1,200})/, say: (m) => ({ title: 'The app crashed on an error in its code', detail: m[0], fixes: ['Paste the error and the lines around it from the build log into your coding tool and ask it to fix it.', REDEPLOY] }) },
  { code: 'crash', in: 'start', re: /Container (?:exited|restarted \d)|(?:exited with code|restarted) \d/, say: () => ({ title: 'The app stopped right after it started', detail: 'It ended by itself before it answered.', fixes: ['The last lines it printed usually say why: see the end of the build log.', 'Make sure the start command keeps a web server running.'] }) },
  { code: 'health_error', in: 'start', head: true, re: /last status: (5\d\d)\b/, say: (m, c) => ({ title: 'The app is running, but answers with an error', detail: `AppCrane asked for ${healthPath(c)} and got ${m[1]}.`, fixes: ['Look for the error in the app\'s output at the end of the build log.', REDEPLOY] }) },
  { code: 'no_answer', in: 'start', re: /No healthy response|failed TCP health check|fetch failed|ECONNREFUSED|ECONNRESET/, say: () => ({ title: 'The app never answered', detail: 'It started, but nothing replied on its port within 30 seconds.', fixes: ['Make the server listen on 0.0.0.0 (not localhost) and on the port in the PORT variable.', 'If it needs longer to start, start the web server first and do the slow work after.'] }) },
];

const healthPath = (c) => /health check at (\S{1,200}?):? /.exec(`${c.head} `)?.[1] || 'its health page';

/** What the app or the build printed that says most, for a failure without its own quote. */
function tellingLine(c) {
  const from = c.phase === 'start' ? c.app : c.lines.filter((l) => !/^(?:docker build failed: |nixpacks build failed|Removed failed|DEPLOY FAILED| ---> | *$|Removed intermediate)/.test(l));
  const loud = find(from, /(?:^|\b)(?:[\w.]{0,60}(?:Error|Exception)\b|error[:\s[]|fatal|refusing|cannot |failed)/i);
  return loud ? loud.input : c.crashed ? from[from.length - 1] || '' : '';
}

/**
 * { code, phase, title, detail, fixes, evidence } for a failed deployments row, null otherwise.
 * evidence is one scrubbed line of the log, or null.
 */
export function explainDeployFailure(row) {
  if (!row || row.status !== 'failed') return null;
  const c = read(row);
  for (const r of RULES) {
    if ((r.in && r.in !== c.phase) || (r.crashed && !c.crashed)) continue;
    const m = find(r.head ? c.head.split('\n') : r.all ? [...c.lines, ...c.scope] : c.scope, r.re);
    if (!m) continue;
    const said = r.say(m, c);
    const quote = ['crash', 'build_failed', 'no_answer', 'health_error'].includes(r.code) ? tellingLine(c) : m.input;
    return out(r.code, c, said, quote);
  }
  const first = c.head.split('\n')[0];
  return out('unknown', c, {
    title: 'The deploy stopped before the app was running',
    detail: first && !/build failed: /.test(first) ? first : c.lines.some((l) => l.trim()) ? 'The build log has the details.' : 'No build log was kept for it.',
    fixes: ['Read the end of the build log.', RETRY],
  }, tellingLine(c));
}

function out(code, c, said, quote) {
  const evidence = scrubOutput(String(quote || '').trim()).slice(0, 300) || null;
  const detail = scrubOutput(said.detail).slice(0, 400);
  return { code, phase: c.phase, title: said.title, detail, fixes: said.fixes.map((f) => scrubOutput(f)), evidence: evidence && detail.includes(evidence) ? null : evidence };
}

const cache = new Map(); // a failed row does not change; the page asks for it every two seconds
const CACHE_MAX = 200;

/** The same, remembered per deployment; reads the log when the row was selected without it. */
export function explainDeployment(row, db = getDb()) {
  if (!row || row.status !== 'failed') return null;
  const full = row.log === undefined || row.failure_reason === undefined
    ? db.prepare('SELECT status, failure_reason, log, finished_at FROM deployments WHERE id = ?').get(row.id ?? row.deployment_id) : row;
  if (!full) return null;
  const key = `${row.id ?? row.deployment_id}:${full.finished_at}:${String(full.log || '').length}:${String(full.failure_reason || '').length}`;
  if (cache.has(key)) return cache.get(key);
  const failure = explainDeployFailure(full);
  if (cache.size >= CACHE_MAX) cache.delete(cache.keys().next().value);
  cache.set(key, failure);
  return failure;
}
