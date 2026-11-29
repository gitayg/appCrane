import { ApiError } from '../../adminApi'

/**
 * A refusal rendered as itself.
 *
 * /api/coder answers a handful of conditions that are not failures — they are
 * the user being told what to do next, and each has a different next step. A
 * generic red "Error: <message>" throws that away, so every code the routes
 * actually emit gets a heading here and the server's own sentence underneath
 * (the server wording is specific and stays the single source of truth; this
 * only adds the framing).
 */
const HEADINGS: Record<string, string> = {
  NOT_CRANE_HOSTED: 'This app keeps its source on GitHub',
  NO_REPO:          'This app has no source code yet',
  NOT_CONFIGURED:   'No Claude credential available',
  BUILDER_OCCUPIED: 'Someone else is working on this app',
  BUILDER_BUSY:     'A coder turn is running on this app',
  TAKEOVER_FAILED:  'Nothing was taken over',
  ENV_FILE_IN_PUSH: 'Environment files cannot be released',
  NOT_CHANGED:      'That file is not in this session’s changes',
  NO_WORKSPACE:     'This session’s workspace is gone',
  WRONG_STATUS:     'Not right now',
  FORBIDDEN:        'You do not have permission',
  VALIDATION:       'That request was not valid',
  INSUFFICIENT_MEMORY: 'Not enough memory on the server',
  GITHUB_APP_READ_ONLY:  'The AppCrane GitHub App cannot push',
  NO_GITHUB_TOKEN:       'No GitHub token to push with',
  NO_BASE_COMMIT:        'This workspace’s starting commit is unknown',
  BASE_FETCH_FAILED:     'GitHub did not return the starting commit',
  DELETE_PATH_NOT_FOUND: 'That file is not in the repository',
  EMPTY_TREE:            'That would delete every file',
  COMMIT_FAILED:         'The release commit could not be built',
  PUSH_FAILED:           'The branch could not be pushed to GitHub',
  RELEASE_REFUSED:       'That release was refused',
  BAD_REPO_URL:          'This app’s GitHub URL is not a repository',
}

/** Extra guidance the server message does not carry, keyed by code. */
const HINTS: Record<string, string> = {
  NOT_CONFIGURED:
    'Run `claude setup-token` and save the token to your AppCrane profile, upload a '
    + 'credentials.json for this app, or ask a platform admin to set ANTHROPIC_API_KEY.',
  BUILDER_OCCUPIED:
    'One container per app, so one session at a time. Taking over saves their unreleased '
    + 'changes to a branch and pauses their session; a running turn is never interrupted.',
  BUILDER_BUSY:
    'A running turn is never interrupted. Try again once it finishes.',
  GITHUB_APP_READ_ONLY:
    'Open the app’s settings and connect GitHub with a personal access token that can write '
    + 'to the repository. The GitHub App stays read-only on purpose.',
  NO_GITHUB_TOKEN:
    'Open the app’s settings and add a personal access token that can write to the repository.',
  PUSH_FAILED:
    'Nothing reached GitHub. Check that the app’s personal access token can still write to the repository.',
  ENV_FILE_IN_PUSH:
    'Nothing was released. Deselect the .env file and release the rest; set secrets '
    + 'through the app’s environment variables instead.',
}

export function CoderRefusal({ error, onRetry, onTakeOver }: { error: unknown; onRetry?: () => void; onTakeOver?: () => void }) {
  if (!error) return null
  const api = error instanceof ApiError ? error : null
  const code = api?.code || ''
  const heading = HEADINGS[code] || (api?.status === 403 ? HEADINGS.FORBIDDEN : 'Something went wrong')
  const hint = HINTS[code]
  return (
    <div className="coder-refusal">
      <div className="coder-refusal-title">{heading}</div>
      <p className="coder-refusal-body">{(error as Error).message}</p>
      {hint && <p className="coder-refusal-hint">{hint}</p>}
      {onRetry && (
        <button type="button" className="coder-btn" onClick={onRetry}>Try again</button>
      )}
      {onTakeOver && code === 'BUILDER_OCCUPIED' && (
        <button type="button" className="coder-btn" onClick={onTakeOver}>Take over</button>
      )}
    </div>
  )
}
