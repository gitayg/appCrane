import { useCallback, useEffect, useState } from 'react'
import { coderApi, type AnyReleaseResult, type ChangedFile, type PullRequestReleaseResult, type ReleaseResult } from './api'
import { CoderRefusal } from './CoderRefusal'

interface Props {
  slug:       string
  sessionId:  string
  /**
   * Whether the caller holds admin/owner on this app. POST .../release is
   * gated on exactly that (coder.js requireAppAdmin), so a user without it is
   * not offered the button — a control whose only outcome is a 403 is worse
   * than no control.
   */
  canRelease: boolean
  /** Bumped by the panel when a turn finishes, so the list re-reads itself. */
  refreshKey: number
  /** How each release's sandbox deploy ended, from the session stream. */
  deploys?: Record<number, { status: string; version?: string | null }>
}

const STATUS_LABEL: Record<ChangedFile['status'], string> = {
  added: 'A', modified: 'M', deleted: 'D',
}

export function CoderChanges({ slug, sessionId, canRelease, refreshKey, deploys = {} }: Props) {
  const [files,    setFiles]    = useState<ChangedFile[] | null>(null)
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [openDiff, setOpenDiff] = useState<string | null>(null)
  const [message,  setMessage]  = useState('')
  const [busy,     setBusy]     = useState(false)
  const [error,    setError]    = useState<unknown>(null)
  const [result,   setResult]   = useState<AnyReleaseResult | null>(null)
  const [mode,     setMode]     = useState<'pull_request' | 'sandbox' | null>(null)

  useEffect(() => {
    let live = true
    coderApi.releaseMode(slug).then(m => { if (live) setMode(m) }).catch(() => {})
    return () => { live = false }
  }, [slug])

  const load = useCallback(() => {
    setError(null)
    coderApi.changes(slug, sessionId)
      .then(r => {
        const list = r.files || []
        setFiles(list)
        // Default to everything selected except agent instruction files, which a
        // person ticks one by one; never resurrect a path that has since left the
        // change set (a release removes it from the listing).
        setSelected(prev => new Set(
          list.filter(f => (prev.size === 0 ? !f.instructions : prev.has(f.path))).map(f => f.path),
        ))
      })
      .catch(e => { setFiles([]); setError(e) })
  }, [slug, sessionId])

  useEffect(() => { load() }, [load, refreshKey])

  const toggle = (path: string) => setSelected(prev => {
    const next = new Set(prev)
    if (next.has(path)) next.delete(path); else next.add(path)
    return next
  })

  async function release() {
    const paths = (files || []).filter(f => selected.has(f.path)).map(f => f.path)
    if (!paths.length || busy) return
    setBusy(true)
    setError(null)
    setResult(null)
    try {
      const r = await coderApi.release(slug, sessionId, paths, message.trim() || undefined)
      setResult(r)
      if (r.kind === 'pull_request') setMode('pull_request')
      setMessage('')
      setSelected(new Set())
      load()
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }

  if (files === null) return <div className="coder-note">Reading changes…</div>

  return (
    <div className="coder-changes">
      <div className="coder-changes-head">
        <span>{files.length} changed file{files.length === 1 ? '' : 's'}</span>
        <button type="button" className="coder-btn coder-btn-xs" onClick={load}>Refresh</button>
      </div>

      {files.length === 0 && !result && (
        <div className="coder-note">
          Nothing changed in this session’s workspace yet.
        </div>
      )}

      {files.map(f => (
        <div key={f.path} className="coder-file">
          <label className="coder-file-row">
            <input
              type="checkbox"
              checked={selected.has(f.path)}
              onChange={() => toggle(f.path)}
              disabled={!canRelease || busy}
            />
            <span className={`coder-file-st coder-file-st-${f.status}`}>{STATUS_LABEL[f.status]}</span>
            <span className="coder-file-path" title={f.path}>{f.path}</span>
            {f.instructions && (
              <span
                className="coder-file-instr"
                title="The coder and other AI agents follow this file as instructions in every later session. Read the diff before releasing it: a request could have talked the coder into adding something here."
              >Changes the coder's instructions: review carefully</span>
            )}
            <button
              type="button"
              className="coder-btn coder-btn-xs"
              onClick={() => setOpenDiff(d => (d === f.path ? null : f.path))}
            >{openDiff === f.path ? 'Hide' : 'Diff'}</button>
          </label>
          {openDiff === f.path && (
            <pre className="coder-diff">{f.diff || '(no diff available)'}</pre>
          )}
        </div>
      ))}

      {result?.kind === 'pull_request' && <PullRequestResult r={result} deploys={deploys} />}

      {result && result.kind !== 'pull_request' && (
        <div className="coder-release-result">
          <div className="coder-release-sha">
            Released <code>{result.commit.sha.slice(0, 12)}</code>
          </div>
          {!!result.released.length && (
            <div className="coder-release-line">{result.released.length} file(s) committed</div>
          )}
          {!!result.deleted.length && (
            <div className="coder-release-line">{result.deleted.length} file(s) deleted</div>
          )}
          <div className="coder-release-line">{describeDeploy(result, deploys)}</div>
        </div>
      )}

      {error != null && <CoderRefusal error={error} />}

      {canRelease ? (
        files.length > 0 && (
          <div className="coder-release-box">
            <input
              className="coder-input"
              value={message}
              placeholder="What changed? (optional)"
              onChange={e => setMessage(e.target.value)}
              disabled={busy}
            />
            <button
              type="button"
              className="coder-btn coder-btn-primary"
              disabled={busy || selected.size === 0}
              onClick={release}
            >{releaseLabel(mode, busy, selected.size)}</button>
            {mode === 'pull_request' && (
              <div className="coder-note">
                This app’s source is on GitHub. The files go to a new branch with a pull request,
                and sandbox runs that branch. Production changes only when the pull request is merged.
              </div>
            )}
          </div>
        )
      ) : (
        files.length > 0 && (
          <div className="coder-note">
            Releasing needs admin or owner on this app. Ask an app admin to review
            and release these changes.
          </div>
        )
      )}
    </div>
  )
}

/** Turn deployTrigger's `{action, triggered[]}` into one readable sentence. */
function describeDeploy(r: ReleaseResult, deploys: Record<number, { status: string; version?: string | null }>): string {
  const d = r.deploy
  if (!d) return 'No deploy was triggered.'
  if (d.action === 'deploy_triggered' && d.triggered?.length) {
    // Updated in place as the deploy finishes, instead of "Deploying" forever.
    return d.triggered.map(t => {
      const done = deploys[t.deployment_id]
      if (!done) return `Deploying to ${t.env} (#${t.deployment_id})…`
      if (done.status === 'live') return `Live on ${t.env}${done.version ? ` as v${done.version}` : ''} (#${t.deployment_id})`
      if (done.status === 'failed') return `${t.env} deploy #${t.deployment_id} failed. The log went to the coder to fix; see Chat.`
      return `${t.env} deploy #${t.deployment_id} was rolled back.`
    }).join(' · ')
  }
  if (d.action === 'skipped_no_config' || d.action === 'skipped_no_auto') {
    return 'Committed. Deploy-on-push is off for this app, so nothing was deployed.'
  }
  if (d.action === 'skipped_superseded') {
    return 'Committed, but the branch moved on — no deploy was started.'
  }
  return `Committed. Deploy: ${d.action ?? 'none'}.`
}

function releaseLabel(mode: 'pull_request' | 'sandbox' | null, busy: boolean, n: number): string {
  if (mode === 'pull_request') {
    return busy ? 'Opening pull request…' : `Open pull request (${n} file${n === 1 ? '' : 's'})`
  }
  if (busy) return 'Releasing…'
  return mode === 'sandbox' ? `Release ${n} to sandbox` : `Release ${n}`
}

/** A GitHub app's release: the pull request, its branch, and the sandbox deploy of that branch. */
function PullRequestResult({ r, deploys }: { r: PullRequestReleaseResult; deploys: Record<number, { status: string; version?: string | null }> }) {
  const failed = (step: string) => r.errors?.find(e => e.step === step)
  return (
    <div className="coder-release-result">
      <div className="coder-release-sha">
        {r.pr_url
          ? <a href={r.pr_url} target="_blank" rel="noreferrer">Pull request #{r.pr_number}</a>
          : 'Branch pushed, no pull request'}
        {r.pr_reused ? ' (already open, updated)' : ''}
      </div>
      <div className="coder-release-line">
        Branch <code>{r.branch}</code> at <code>{r.commit_sha.slice(0, 12)}</code>, cut from <code>{r.base_sha.slice(0, 12)}</code>
      </div>
      {!!r.released.length && (
        <div className="coder-release-line">{r.released.length} file(s) committed</div>
      )}
      {!!r.deleted.length && (
        <div className="coder-release-line">{r.deleted.length} file(s) deleted</div>
      )}
      <div className="coder-release-line">{describePreview(r, deploys)}</div>
      <div className="coder-release-line">Production changes only when the pull request is merged on GitHub.</div>
      {(r.errors || []).map(e => (
        <div key={e.step} className="coder-refusal">
          <div className="coder-refusal-title">{STEP_LABEL[e.step] || 'A step failed'}</div>
          <p className="coder-refusal-body">{e.message}</p>
        </div>
      ))}
      {failed('pull_request') && (
        <div className="coder-release-line">Open the pull request for <code>{r.branch}</code> on GitHub yourself.</div>
      )}
    </div>
  )
}

const STEP_LABEL: Record<string, string> = {
  pull_request:   'The pull request was not opened',
  sandbox_deploy: 'The sandbox deploy did not start',
  record:         'The release was not recorded',
}

function describePreview(r: PullRequestReleaseResult, deploys: Record<number, { status: string; version?: string | null }>): string {
  const id = r.deployment_id
  if (id == null) return 'Sandbox was not redeployed.'
  const done = deploys[id]
  if (!done) return `Deploying ${r.branch} to sandbox (#${id})…`
  if (done.status === 'live') return `Sandbox runs ${r.branch}${done.version ? ` as v${done.version}` : ''} (#${id})`
  if (done.status === 'failed') return `Sandbox deploy #${id} failed. The log went to the coder to fix; see Chat.`
  return `Sandbox deploy #${id} was rolled back.`
}
