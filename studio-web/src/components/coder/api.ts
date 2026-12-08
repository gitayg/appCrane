// Client for /api/coder — the Crane-hosted coder surface (server/routes/coder.js).
//
// Every shape here was read off that router rather than guessed; the two that
// most easily go wrong are marked:
//   • dispatch takes `{ prompt }`, not `{ text }`.
//   • the SSE stream carries TWO encodings of the same thing — see CoderEvent.

import { adminApi, authParamsForSSE } from '../../adminApi'

export type CoderStatus =
  | 'starting' | 'idle' | 'active' | 'queued' | 'paused' | 'shipped' | 'error'

export interface CoderSession {
  id:                 string
  app_slug:           string
  user_id:            number
  branch_name:        string
  container_id:       string | null
  workspace_dir:      string | null
  status:             CoderStatus
  /** Display name of the user the session belongs to. */
  user_name?:         string | null
  claude_session_id:  string | null
  cost_tokens:        number
  cost_usd_cents:     number
  created_at:         string
}

export interface CoderMessage {
  id:         number
  session_id: string
  role:       'user' | 'assistant'
  content:    string
  /** Which model produced (or was asked for) this turn. Null on pre-v2.85.0 rows. */
  model:      string | null
  /** Which coder mode the turn ran in. Null on pre-v2.91.0 rows (Auto). */
  mode?:      string | null
  /** JSON list of CoderAttachment, or null. */
  attachments?: string | null
  created_at: string
}

/** A file attached to a coder message, as the server stored it. */
export interface CoderAttachment {
  id:       string
  name:     string
  size?:    number
  is_image: boolean
}

/** One coder mode (Auto / Edits only / Plan), as the server's allowlist serves it. */
export interface CoderMode {
  id:          string
  label:       string
  description: string
  is_default:  boolean
}

/** One entry of GET /api/coder/models — the server's allowlist, verbatim. */
export interface CoderModel {
  id:         string
  kind:       'alias' | 'pinned'
  label:      string
  is_default: boolean
}

/**
 * A message typed while a turn was running. It has NOT been sent to the model.
 * Server-side (coder_session_followups) rather than a client array, so it
 * survives a reload and is visible to everyone watching the session.
 */
export interface CoderFollowup {
  id:         number
  prompt:     string
  model:      string | null
  mode?:      string | null
  /** JSON list of CoderAttachment, or null. */
  attachments?: string | null
  user_id:    number | null
  created_at: string
}

/**
 * What a session start or resume did with the user's saved, unreleased work
 * from an earlier session: put back as uncommitted changes (`restored`), or not,
 * because it conflicts with the current code or could not be applied. `branch`
 * keeps the work either way. Null when there was nothing to restore.
 */
export type RestoredWork =
  | { restored: true; files: number; branch: string; older: string[] }
  | { restored: false; reason: 'conflict' | 'error'; branch: string; message: string }

export interface ChangedFile {
  path:   string
  status: 'added' | 'modified' | 'deleted'
  diff:   string
  /** CLAUDE.md, AGENTS.md, .claude/ and the like: instructions an agent trusts on every later session. */
  instructions?: boolean
}

export interface DeployInfo {
  action:    string | null
  branch?:   string
  commit?:   string
  triggered: { env: string; deployment_id: number }[]
}

export interface ReleaseResult {
  kind?:    undefined
  commit:   { sha: string }
  released: string[]
  deleted:  string[]
  deploy:   DeployInfo | null
}

/** A step that failed after the branch was already pushed (githubRelease.js). */
export interface PullRequestReleaseError {
  step:    'pull_request' | 'sandbox_deploy' | 'record'
  code:    string
  message: string
}

/**
 * A GitHub-connected app's release (server/services/builder/githubRelease.js
 * releaseToPullRequest): a pushed branch, a pull request into the app's
 * branch, and a sandbox deploy of that branch. `pr_*` and `deployment_id` are
 * null when that step failed; `errors` then says what happened.
 */
export interface PullRequestReleaseResult {
  kind:          'pull_request'
  branch:        string
  base_sha:      string
  commit_sha:    string
  pr_number:     number | null
  pr_url:        string | null
  deployment_id: number | null
  released:      string[]
  deleted:       string[]
  pr_reused?:    boolean
  errors?:       PullRequestReleaseError[]
}

export type AnyReleaseResult = ReleaseResult | PullRequestReleaseResult

/** Mirrors githubRelease.js isGitHubCoderApp: such an app releases through a pull request. */
export function releasesViaPullRequest(app: { source_type?: string | null; github_url?: string | null } | null | undefined): boolean {
  return app?.source_type === 'github' && !!app?.github_url
}

// GET /:slug/queue is deliberately NOT wired. The only thing the chat needs
// from the queue is this session's position, and builderSession already pushes
// that down the stream it is already subscribed to (`{type:'queue', ahead}`) —
// live, rather than as a poll that is stale the moment it lands.

/** One parsed line of the agent's stream-json (server/services/builder/streamJsonParser.js). */
export type StreamEvent =
  | { type: 'text';   text: string }
  | { type: 'tool';   name: string; input?: unknown }
  | { type: 'result'; inputTokens: number; outputTokens: number; costUsdCents: number }
  | { type: 'system'; subtype: string; data?: unknown }

/**
 * What arrives on the SSE channel.
 *
 * The route replays buffered `role='system'` rows by sending the stored event
 * VERBATIM — `{"type":"text",…}` — while live events from builderSession are
 * published WRAPPED as `{ type:'stream', event:{…} }`. So the same text block
 * has two encodings on one channel depending on whether you are catching up or
 * caught up, and a reader that handles only the wrapped form silently drops
 * the entire replayed transcript.
 */
export type CoderEvent =
  | { type: 'stream'; event: StreamEvent }
  | { type: 'status'; status: CoderStatus; ahead?: number; exitCode?: number; reason?: string }
  | { type: 'turn';   model: string; mode?: string }
  | { type: 'followups'; items: CoderFollowup[] }
  | { type: 'note';   message: string }
  | { type: 'queue';  ahead: number; depth: number; running?: unknown }
  | { type: 'cost';   inputTokens: number; outputTokens: number; costUsdCents: number }
  | { type: 'error';  message: string; turnFailed?: boolean }
  /** How a released commit's sandbox deploy ended (releaseWatch.js). */
  | { type: 'deploy'; status: 'live' | 'failed' | 'rolled_back'; deployment_id: number; version?: string | null; message: string; log_excerpt?: string }
  | StreamEvent

/**
 * One reason the coder is unavailable here, as the server explains it.
 * `fix` is written for the person reading it; `href` is where that fix lives,
 * when it lives somewhere in AppCrane.
 */
export interface CoderGap {
  code: string
  title: string
  detail: string
  fix: string
  href?: string
}

export interface CoderAvailability {
  available: boolean
  can_release: boolean
  /** App owner or platform admin: may send this app's requests to the coder. */
  can_dispatch_requests?: boolean
  gaps: CoderGap[]
}

/** One of this app's requests as the coder panel lists it (GET /:slug/requests). */
export interface CoderRequest {
  id:               number
  user_name:        string | null
  /** The first 400 characters of the request; `truncated` says whether there is more. */
  excerpt:          string
  truncated:        boolean
  created_at:       string
  status:           string | null
  bucket:           'triage' | 'in_progress' | 'shipped' | 'validated'
  kind:             'request' | 'vulnerability'
  coder_session_id: string | null
}

const enc = encodeURIComponent
const base = (slug: string) => `/api/coder/${enc(slug)}`

export const coderApi = {
  /**
   * Every reason the coder would refuse this user on this app, all at once.
   * Always answers — the point is that someone on an app where the coder does
   * not work still learns what it would take.
   */
  availability: (slug: string) =>
    adminApi.get<CoderAvailability>(`${base(slug)}/availability`),

  /**
   * Send open requests of this app to the coder as ONE prompt, in the order
   * given. Lands in the caller's live session if they have one (queued when a
   * turn is running), else a new one. Refuses whole: NOT_FOUND (an id that is
   * not this app's), REQUEST_CLOSED, CODER_UNAVAILABLE, BUILDER_OCCUPIED,
   * TOO_MANY_REQUESTS (more than 10).
   * With `sessionId`, exactly that session (the caller's, idle): a turn in
   * flight is CODER_BUSY, a stopped container SESSION_PAUSED.
   */
  dispatchRequests: (slug: string, requestIds: number[], sessionId?: string) =>
    adminApi.post<{ session_id: string; request_ids: number[]; queued: boolean }>(
      `${base(slug)}/requests/dispatch`, { request_ids: requestIds, ...(sessionId ? { session_id: sessionId } : {}) }),

  /** This app's requests, newest first; open ones only unless includeClosed. */
  requests: (slug: string, includeClosed = false) =>
    adminApi.get<{ requests: CoderRequest[] }>(`${base(slug)}/requests${includeClosed ? '?include_closed=1' : ''}`),

  /** Latest session for this app, or null. */
  latestSession: (slug: string) =>
    adminApi.get<{ session: CoderSession | null }>(`${base(slug)}/session`),

  /**
   * 201 { session_id, log[] }. Refuses with NOT_CRANE_HOSTED / NO_REPO / NOT_CONFIGURED / BUILDER_OCCUPIED,
   * and with takeOver, BUILDER_BUSY (a turn is running) / TAKEOVER_FAILED (their work could not be saved).
   */
  startSession: (slug: string, takeOver = false) =>
    adminApi.post<{ session_id: string; log: string[]; restored_work?: RestoredWork | null }>(`${base(slug)}/session`, takeOver ? { take_over: true } : undefined),

  session: (slug: string, id: string) =>
    adminApi.get<{ session: CoderSession; messages: CoderMessage[]; followups: CoderFollowup[] }>(
      `${base(slug)}/session/${enc(id)}`),

  /** The allowlist the dispatch validator enforces. Not app-scoped. */
  models: () =>
    adminApi.get<{ models: CoderModel[]; default: string; modes?: CoderMode[]; default_mode?: string }>('/api/coder/models'),

  /**
   * `model` must be one of coderApi.models() — anything else is a 400
   * VALIDATION, because the value reaches a shell command in the container.
   * When a turn is already running the route QUEUES this as a follow-up and
   * answers `{ queued: true, followup }` rather than refusing.
   * `requestIds` are this app's open requests the message names (#id); the
   * server appends their text fenced after the message, never as the user's.
   */
  dispatch: (slug: string, id: string, prompt: string, model?: string, mode?: string, attachments?: string[], requestIds?: number[]) =>
    adminApi.post<{ message: string; queued?: boolean; followup?: CoderFollowup; request_ids?: number[] }>(
      `${base(slug)}/session/${enc(id)}/dispatch`,
      { prompt, ...(model ? { model } : {}), ...(mode ? { mode } : {}), ...(attachments?.length ? { attachments } : {}),
        ...(requestIds?.length ? { request_ids: requestIds } : {}) }),

  /** Upload one file for the next message; `data` is base64 without the data: prefix. */
  uploadAttachment: (slug: string, id: string, name: string, data: string) =>
    adminApi.post<{ attachment: CoderAttachment }>(`${base(slug)}/session/${enc(id)}/attachments`, { name, data }),

  followups: (slug: string, id: string) =>
    adminApi.get<{ followups: CoderFollowup[] }>(`${base(slug)}/session/${enc(id)}/followups`),

  cancelFollowup: (slug: string, id: string, followupId: number) =>
    adminApi.del<{ cancelled: boolean; followups: CoderFollowup[] }>(
      `${base(slug)}/session/${enc(id)}/followups/${followupId}`),

  stop: (slug: string, id: string) =>
    adminApi.post<{ message: string }>(`${base(slug)}/session/${enc(id)}/stop`),

  resume: (slug: string, id: string, takeOver = false) =>
    adminApi.post<{ message: string; log: string[]; restored_work?: RestoredWork | null }>(`${base(slug)}/session/${enc(id)}/resume`, takeOver ? { take_over: true } : undefined),

  changes: (slug: string, id: string) =>
    adminApi.get<{ files: ChangedFile[] }>(`${base(slug)}/session/${enc(id)}/changes`),

  /** Whether this app's release opens a pull request, read off GET /api/apps/:slug. */
  releaseMode: (slug: string) =>
    adminApi.get<{ app: { source_type?: string | null; github_url?: string | null } }>(`/api/apps/${enc(slug)}`)
      .then(r => (releasesViaPullRequest(r.app) ? 'pull_request' : 'sandbox') as 'pull_request' | 'sandbox'),

  release: (slug: string, id: string, paths: string[], message?: string) =>
    adminApi.post<AnyReleaseResult>(`${base(slug)}/session/${enc(id)}/release`,
      message ? { paths, message } : { paths }),

  /**
   * EventSource cannot set headers, so the credential travels as a query
   * param under the name the route resolves it by.
   * `after` is a coder_session_messages id: the route replays buffered system
   * rows with id > after, which is how a reconnect avoids re-rendering
   * everything already on screen.
   */
  eventsUrl(slug: string, id: string, after: number): string {
    const qs = new URLSearchParams({ after: String(after), ...authParamsForSSE() })
    return `${base(slug)}/session/${enc(id)}/events?${qs.toString()}`
  },
}

/** Statuses a session can still be talked to in. Anything else needs a new one. */
export function isLiveStatus(s: CoderStatus | undefined | null): boolean {
  return s === 'idle' || s === 'active' || s === 'queued' || s === 'paused' || s === 'starting'
}
