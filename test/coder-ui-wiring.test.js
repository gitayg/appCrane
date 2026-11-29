import { test } from 'node:test';
import assert from 'node:assert';
import { readFileSync } from 'node:fs';

// The coder chat UI talks to /api/coder across a process boundary with no
// shared types and no integration test — studio-web is built separately and
// the browser is the only place the two ever meet. Every assertion below is a
// place where the client and server AGREE TODAY and where a change on either
// side would produce a UI that compiles, builds, renders, and silently does
// nothing useful. tsc cannot see any of them.

const web = (p) => readFileSync(new URL(`../studio-web/src/${p}`, import.meta.url), 'utf8');
const srv = (p) => readFileSync(new URL(`../server/${p}`, import.meta.url), 'utf8');

const coderRoute   = srv('routes/coder.js');
const api          = web('components/coder/api.ts');
const useSession   = web('components/coder/useCoderSession.ts');
const panel        = web('components/coder/CoderPanel.tsx');
const changes      = web('components/coder/CoderChanges.tsx');
const appFrame     = web('pages/AppFrame.tsx');
const adminApi     = web('adminApi.ts');
const css          = web('admin.css');

// ---------------------------------------------------------------------------
// The request bodies
// ---------------------------------------------------------------------------

test('dispatch sends `prompt` (+ the optional `model`, `mode`, `attachments` and `request_ids`), the fields the route reads', () => {
  // v2.130.0 added `request_ids` (requests named with #id) to both sides.
  assert.match(coderRoute, /const \{ prompt, model, mode, attachments: attachmentIds, request_ids: refIds \} = req\.body/,
    'the route changed its field names — the client below has to follow');
  assert.match(api, /dispatch:[\s\S]{0,600}?\{ prompt, \.\.\.\(model \? \{ model \} : \{\}\), \.\.\.\(mode \? \{ mode \} : \{\}\), \.\.\.\(attachments\?\.length \? \{ attachments \} : \{\}\),\s*\.\.\.\(requestIds\?\.length \? \{ request_ids: requestIds \} : \{\}\) \}/,
    'a dispatch body keyed anything but `prompt`/`model` is answered 400 VALIDATION, and the ' +
    'chat just looks broken: the message leaves the composer and no turn ever starts');
});

// ---------------------------------------------------------------------------
// Model selection (v2.85.0)
// ---------------------------------------------------------------------------

test('the picker reads its options from the server, not from a copy in the SPA', () => {
  // A hardcoded client list and a server allowlist drift ASYMMETRICALLY: an
  // extra client entry is a 400 on send, a missing one hides the only model
  // the deployment configured. Neither shows up in tsc or in a build.
  assert.match(coderRoute, /router\.get\('\/models'/,
    'the server stopped publishing the list the client reads');
  assert.match(api, /models: \(\) =>[\s\S]{0,200}?'\/api\/coder\/models'/,
    'the client must fetch the list rather than embed one');
  assert.match(useSession, /coderApi\.models\(\)/,
    'the hook must actually call it, or the picker is empty and the default is invisible');
  for (const src of [panel, api, useSession]) {
    assert.doesNotMatch(src, /\[\s*'claude-[a-z0-9-]+'\s*,/,
      'a hardcoded model list appeared in the SPA — it will drift from the allowlist');
  }
});

test('the model the route accepts is an allowlist, and the shell arg is quoted anyway', () => {
  // Both halves, because each one alone is a single edit from being wrong.
  assert.match(coderRoute, /isAllowedCoderModel\(model\)/,
    'the route stopped validating `model` — it reaches sh -c inside the container');
  assert.match(srv('services/llm/runAgent.js'), /--model \$\{shellQuote\(String\(model\)\)\}/,
    'the model is interpolated into the shell string unquoted again');
});

test('a turn says which model answered it', () => {
  assert.match(srv('services/builder/builderSession.js'),
    /appendMessage\(sessionId, 'assistant', assistantBuf, null, model, mode\)/,
    'the answering model is no longer persisted with the turn');
  assert.match(panel, /e\.kind === 'assistant' && e\.model/,
    'the transcript stopped showing which model produced a bubble');
});

// ---------------------------------------------------------------------------
// Follow-ups while a turn is running (v2.85.0)
// ---------------------------------------------------------------------------

test('the composer is not disabled while a turn runs', () => {
  assert.match(panel, /const canSend = !!s\.sessionId && !s\.resumingSince/,
    'the composer is gated on !streaming again — typing ahead is the feature');
});

test('the typed-ahead queue is server-side, and the client renders it as PENDING', () => {
  // A browser-side array loses the queue on reload and hides it from anyone
  // else watching the same session.
  assert.match(coderRoute, /session\/:id\/followups/,
    'the server no longer exposes the pending queue');
  assert.match(coderRoute, /followups: listFollowups\(session\.id\)/,
    'GET /session/:id must carry the queue, or an F5 loses it');
  assert.match(useSession, /setFollowups\(d\.followups \|\| \[\]\)/,
    'the hook must restore the queue on every (re)connect');
  assert.match(panel, /Pending/,
    'a queued message must be visibly pending, not rendered as a sent turn');
  assert.match(panel, /s\.cancelFollowup\(f\.id\)/,
    'a pending follow-up must be cancellable before it starts');
});

test('the queued row is merged by id, not appended blindly', () => {
  // The same follow-up arrives twice — as the dispatch RESPONSE and on the SSE
  // `followups` event the enqueue publishes — and the SSE copy usually wins
  // the race. Appending both rendered the newest follow-up as two chips, the
  // second of which 404s on Cancel. Found by opening the panel; no test that
  // skips React can see it.
  assert.match(useSession, /p\.some\(f => f\.id === added\.id\) \? p : \[\.\.\.p, added\]/,
    'the optimistic follow-up is appended without checking whether the stream already delivered it');
});

test('Stop clears the pending queue, and says so', () => {
  const bs = srv('services/builder/builderSession.js');
  assert.match(bs, /export function stopDispatch[\s\S]{0,400}?cancelAllPending\(sessionId/,
    'Stop must do something DEFINED with the queue; leaving it to fire is the worst reading of the button');
});

test('release posts `paths` (and an optional `message`)', () => {
  assert.match(coderRoute, /const paths = req\.body\?\.paths/);
  assert.match(api, /release:[\s\S]{0,300}?\{ paths, message \}[\s\S]{0,60}\{ paths \}/,
    'release takes a paths array; sending files, or the whole change set, is a 400');
});

// ---------------------------------------------------------------------------
// The two encodings on one SSE channel
// ---------------------------------------------------------------------------

test('the route really does emit replayed events unwrapped and live ones wrapped', () => {
  // Replay: the stored row IS the event, sent verbatim.
  assert.match(coderRoute, /for \(const row of recent\) \{[\s\S]{0,120}?send\(JSON\.parse\(row\.content\)\)/,
    'replay stopped sending the raw stored event — re-check the client parser');
  // Live: builderSession wraps the same object.
  assert.match(srv('services/builder/builderSession.js'), /publish\(sessionId, \{ type: 'stream', event: ev \}\)/,
    'live events stopped being wrapped — re-check the client parser');
});

test('the stream reader accepts BOTH encodings', () => {
  // A reader that only unwraps `{type:'stream'}` renders live turns fine and
  // drops the entire replayed transcript — which looks like "the session lost
  // my history", not like a bug, so it can sit there indefinitely.
  assert.match(useSession, /ev\.type === 'stream'/,
    'the live (wrapped) form must be unwrapped');
  assert.match(useSession, /ev\.type === 'text'[\s\S]{0,160}?return ev as StreamEvent/,
    'the replayed (bare) form must be accepted too, or reopening the panel shows an empty chat');
});

test('a reconnect re-reads history instead of appending a second copy', () => {
  // The route replays on EVERY connect. Appending replay onto what is already
  // rendered duplicates the whole transcript once per blip.
  assert.match(useSession, /setLive\(\[\]\)/,
    'the live half must be cleared on each connect, or a reconnect doubles the transcript');
  assert.match(useSession, /watermark = d\.messages\.reduce/,
    'the ?after= watermark comes from the persisted message ids; without it the replay ' +
    'repeats the turns already shown as history');
  assert.match(coderRoute, /req\.query\.after/,
    'the route stopped honouring ?after= — the client watermark is now a no-op');
});

// ---------------------------------------------------------------------------
// SSE authentication
// ---------------------------------------------------------------------------

test('the SSE credential is sent under the name /api/coder resolves it by', () => {
  // coder.js promotes ?token= to Bearer and ?api_key= to X-API-Key, and those
  // are two DIFFERENT lookups (identity_sessions vs users.api_key_hash). An
  // admin-SPA browser holds only cc_api_key, so sending it as ?token= is a
  // 401 on the stream while every other call on the page succeeds.
  assert.match(coderRoute, /req\.query\.api_key && !req\.headers\['x-api-key'\]/);
  assert.match(coderRoute, /req\.query\.token && !req\.headers\.authorization/);
  assert.match(adminApi, /export function authParamsForSSE[\s\S]{0,400}?\{ api_key: key \}/,
    'the helper must be able to name the credential api_key, not only token');
  assert.match(api, /authParamsForSSE\(\)/,
    'the events URL must use the name-aware helper, not a bare ?token=');
});

// ---------------------------------------------------------------------------
// Who gets the button, and who gets the release control
// ---------------------------------------------------------------------------

test('the coder button is shown on the Sandbox tab, on every app, and explains itself when it cannot run', () => {
  // It used to render only for Crane-hosted apps. The reasoning was sound —
  // everything else is refused — but a hidden button teaches nothing: users on
  // any other app never learned the coder existed, let alone what it would
  // take. So it renders on every app, muted when unavailable, opening an
  // explanation of every gap instead of a chat. Since v2.92.2 it renders on
  // the Sandbox tab only: the coder's work is reviewed and released there.
  const gate = /\{stage\.env === 'sandbox' && \(\s*<button[\s\S]{0,700}?<Icon\.Sparkles size=\{14\} \/> Coder<\/button>/.exec(appFrame);
  assert.ok(gate, 'the Coder button is not limited to the Sandbox tab');
  assert.match(appFrame, /if \(env !== 'sandbox'\) setCoderOpen\(false\)/,
    'switching to Production leaves the coder panel open over the production app');
  const btn = /<button[\s\S]{0,700}?<Icon\.Sparkles size=\{14\} \/> Coder<\/button>/.exec(appFrame);
  assert.ok(btn, 'the Coder button is gone');
  const before = appFrame.slice(Math.max(0, btn.index - 400), btn.index);
  assert.doesNotMatch(before, /\{stage\.craneHosted && \($/m,
    'the Coder button is hidden behind craneHosted again — users on other apps never learn what it would take');
  assert.match(btn[0], /crane-topbar-btn--muted/, 'an unavailable coder is not visually distinguished');

  // The verdict comes from the SERVER, not a client guess: the credential half
  // depends on the signed-in user's own token, which the app row cannot know.
  assert.match(appFrame, /coderApi\.availability\(stage\.slug\)/, 'availability is not fetched from the server');
  assert.match(appFrame, /availability=\{coderAvail\}/, 'the panel is not told whether it can run');

  // And the panel does not start a session the server already said it would refuse.
  assert.match(panel, /useCoderSession\(slug, open && usable[,)]/,
    'the panel starts a session regardless of availability — the user sees a refusal instead of the explanation');
  assert.match(panel, /<CoderUnavailable gaps=\{availability\.gaps\}/, 'the gaps are not shown');
});

test('release is offered only to an app admin, because the route requires one', () => {
  assert.match(coderRoute, /requireAppAdmin\(app, req\.user, 'releasing changes'\)/);
  assert.match(coderRoute, /row\?\.app_role === 'admin' \|\| row\?\.app_role === 'owner'/);
  assert.match(appFrame, /canRelease: app\.app_role === 'admin' \|\| app\.app_role === 'owner'/,
    'the client gate must mirror requireAppAdmin, or non-admins are shown a button that 403s');
  assert.match(changes, /canRelease \?/,
    'CoderChanges must branch on canRelease rather than always rendering the control');
});

// ---------------------------------------------------------------------------
// Docked, not overlaid
// ---------------------------------------------------------------------------

test('the panel shrinks the iframe rather than covering it', () => {
  // The whole point of the surface is talking about the app while looking at
  // it. An overlay at this width hides most of the app it is about.
  assert.match(appFrame, /\['--frame-dock-width' as string\]: `\$\{dockWidth\}px`/,
    'AppFrame must publish the dock width the iframe shrinks by');
  assert.match(css, /\.lstage-iframe \{[\s\S]{0,200}?width: calc\(100% - var\(--frame-dock-width, 0px\)\)/,
    'the iframe must consume --frame-dock-width, or the panel lands on top of the app');
  assert.match(css, /\.lstage-frame \{[^}]*position: relative/,
    'the absolutely-positioned panel needs .lstage-frame as its containing block');
});

// ---------------------------------------------------------------------------
// Refusals rendered as themselves
// ---------------------------------------------------------------------------

test('the fetch helper keeps the error code, so refusals can be told apart', () => {
  assert.match(adminApi, /export class ApiError extends Error/);
  assert.match(adminApi, /throw new ApiError\(err\?\.message[\s\S]{0,80}?err\?\.code/,
    'flattening every failure to new Error(message) leaves no way to branch on a refusal');
});

test('every refusal code the coder routes emit has UI copy', () => {
  const refusal = web('components/coder/CoderRefusal.tsx');
  for (const code of ['NOT_CRANE_HOSTED', 'NO_REPO', 'NOT_CONFIGURED', 'BUILDER_OCCUPIED', 'ENV_FILE_IN_PUSH']) {
    assert.match(refusal, new RegExp(code),
      `${code} is a distinct thing for the user to do about it; rendering it as a generic ` +
      'error tells them nothing');
    // ...and the code is still one the platform actually produces.
    // ENV_FILE_IN_PUSH is thrown by the push guard (status 422, code preserved
    // by coder.js's `if (err.status) throw err`), not by the route itself.
    const source = code === 'ENV_FILE_IN_PUSH' ? srv('services/envFilePushGuard.js') : coderRoute;
    assert.match(source, new RegExp(code), `${code} is no longer emitted — drop the UI copy`);
  }
});

// ---------------------------------------------------------------------------
// The picker is not reimplemented
// ---------------------------------------------------------------------------

test('the coder prompt reuses the one usePeek picker', () => {
  assert.match(panel, /peekToPromptPrefix/,
    'the picked element must be turned into a prompt prefix by the shared helper');
  assert.doesNotMatch(panel, /usePeek\(/,
    'a second usePeek instance would install a second overlay on the same iframe');
  assert.match(appFrame, /peekFor === 'coder'/,
    'one picker, two consumers: the pick has to be routed to whoever started it');
});

// ---------------------------------------------------------------------------
// Sandbox only
// ---------------------------------------------------------------------------

test('the panel offers no promote-to-production control', () => {
  // The salvaged UI had one. This tool releases to sandbox; production stays a
  // separate, deliberate human action in the normal deploy flow.
  for (const [name, src] of [['CoderPanel', panel], ['CoderChanges', changes]]) {
    assert.doesNotMatch(src, /promote/i, `${name} must not offer promotion to production`);
  }
});

// ---------------------------------------------------------------------------
// GitHub-connected apps release through a pull request
// ---------------------------------------------------------------------------

const ghRelease = srv('services/builder/githubRelease.js');

test('a GitHub app release is rendered as a pull request, by the field the server sets', () => {
  assert.match(ghRelease, /kind: 'pull_request',/,
    'releaseToPullRequest stopped tagging its result; the UI would render it as a Crane-hosted commit');
  assert.match(coderRoute, /const pr = await releaseToPullRequest\([\s\S]{0,500}?return res\.json\(pr\)/,
    'the release route no longer returns the pull-request result as is');
  assert.match(changes, /result\?\.kind === 'pull_request' && <PullRequestResult r=\{result\}/,
    'CoderChanges must branch on kind, or a PR release reads result.commit.sha and crashes');
  for (const field of ['branch', 'base_sha', 'commit_sha', 'pr_number', 'pr_url', 'deployment_id', 'released', 'deleted']) {
    assert.match(ghRelease, new RegExp(`\\n    ${field}[:,]`), `the server result lost ${field}`);
    assert.match(api, new RegExp(`\\n  ${field}:\\s+`), `PullRequestReleaseResult lost ${field}`);
  }
  assert.match(ghRelease, /if \(pr\?\.reused\) out\.pr_reused = true/);
  assert.match(ghRelease, /if \(errors\.length\) out\.errors = errors/);
  assert.match(changes, /\(r\.errors \|\| \[\]\)\.map\(e =>/,
    'a step that failed after the push (PR not opened, deploy not started) must be shown, not dropped');
  assert.match(changes, /r\.pr_url\s*\?\s*<a href=\{r\.pr_url\}/, 'the PR link is not shown');
  assert.match(changes, /Branch <code>\{r\.branch\}<\/code>/, 'the branch is not shown');
});

test('the PR preview deploy status follows the deployment the route watches', () => {
  assert.match(coderRoute, /watchReleaseDeploy\(\{ sessionId: session\.id, deploymentId: pr\.deployment_id/,
    'the route no longer watches the preview deploy, so the status would say Deploying forever');
  assert.match(changes, /const done = deploys\[id\]/,
    'the preview status must be keyed on the result deployment_id');
});

test('a GitHub app gets the pull request button, decided the way the server decides it', () => {
  assert.match(ghRelease, /return app\?\.source_type === 'github' && !!app\?\.github_url;/,
    'isGitHubCoderApp changed; releasesViaPullRequest below must follow it');
  assert.match(api, /return app\?\.source_type === 'github' && !!app\?\.github_url\n/,
    'the client test for a pull-request release drifted from isGitHubCoderApp');
  assert.match(api, /releaseMode:[\s\S]{0,200}?`\/api\/apps\/\$\{enc\(slug\)\}`[\s\S]{0,120}?releasesViaPullRequest\(r\.app\)/);
  assert.match(changes, /coderApi\.releaseMode\(slug\)/, 'CoderChanges never asks how this app releases');
  assert.match(changes, /mode === 'pull_request'\) \{\s*return busy \? 'Opening pull request…' : `Open pull request \(\$\{n\} file/,
    'a GitHub app must read "Open pull request (N files)"');
  assert.match(changes, /\{mode === 'pull_request' && \([\s\S]{0,300}?Production changes only when the pull request is merged/,
    'the button must say production changes only on merge');
});

test('the GitHub refusals have UI copy and are still emitted', () => {
  const refusal = web('components/coder/CoderRefusal.tsx');
  const headings = /const HEADINGS[^=]*= \{([\s\S]*?)\n\}/.exec(refusal)?.[1] || '';
  for (const code of ['GITHUB_APP_READ_ONLY', 'NO_GITHUB_TOKEN']) {
    assert.match(headings, new RegExp(`\\n  ${code}: +'`), `${code} has no heading`);
    assert.match(ghRelease, new RegExp(`code: '${code}'`), `${code} is no longer emitted`);
  }
});
