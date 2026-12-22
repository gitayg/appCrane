import { useCallback, useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { serverDate } from '../../utils/serverDate'
import { PasswordInput } from '../secret/PasswordInput'
import { errText } from './format'

interface PullView {
  repo_url: string | null
  branch: string | null
  has_token: boolean
  token_problem: string | null
  auto_pull: boolean
  interval_minutes: number
  interval_bounds: { min: number; max: number }
  deploy_branch: string
  local_sha: string | null
  suggested_repo_url: string | null
  first_pull_replaces_import: boolean
  last: null | { run_at: string; trigger: string; status: string; code: string | null; message: string | null }
  sync: null | { state: string; ahead: number | null; behind: number | null; reason: string | null }
}

interface PullResult { status: string; code: string | null; message: string | null }

const OK = ['up_to_date', 'fast_forwarded', 'replaced_import']

export function syncText(s: NonNullable<PullView['sync']>): string {
  if (s.state === 'same') return 'GitHub and AppCrane have the same commit.'
  if (s.state === 'behind') return `GitHub has ${s.behind} commit(s) AppCrane does not; a pull fast-forwards.`
  if (s.state === 'ahead') return `AppCrane has ${s.ahead} commit(s) GitHub does not; a pull is refused until GitHub has them.`
  if (s.state === 'diverged') return `The copies have split (AppCrane ${s.ahead}, GitHub ${s.behind}).`
  return `Not checked: ${s.reason || 'unknown reason'}`
}

const repoKey = (s: string) => s.trim().toLowerCase().replace(/\/$/, '').replace(/\.git$/, '')

/** True when saving this repository makes AppCrane drop the saved token. */
export const needsTokenAgain = (hasToken: boolean, saved: string | null, typed: string) => hasToken && repoKey(saved || '') !== repoKey(typed)

/** GitHub settings of a Crane-hosted app: pull its code from GitHub with the owner's own token; sandbox deploy only. */
export function GithubPullSettings({ slug, maySetToken }: { slug: string; maySetToken: boolean }) {
  const [v, setV] = useState<PullView | null>(null)
  const [err, setErr] = useState('')
  const [repo, setRepo] = useState('')
  const [branch, setBranch] = useState('')
  const [token, setToken] = useState('')
  const [auto, setAuto] = useState(false)
  const [interval, setIntervalMin] = useState(60)
  const [busy, setBusy] = useState(false)
  const [note, setNote] = useState<{ text: string; ok: boolean } | null>(null)

  const show = useCallback((x: PullView) => {
    setV(x)
    setRepo(x.repo_url || x.suggested_repo_url || '')
    setBranch(x.branch || x.deploy_branch || 'main')
    setAuto(x.auto_pull)
    setIntervalMin(x.interval_minutes)
  }, [])

  const load = useCallback((refresh: boolean) => {
    adminApi.get<PullView>(`/api/apps/${encodeURIComponent(slug)}/github-pull?check=1${refresh ? '&refresh=1' : ''}`)
      .then(show).catch(e => setErr(errText(e)))
  }, [slug, show])
  useEffect(() => { load(false) }, [load])

  async function save(extra: Record<string, unknown> = {}) {
    setBusy(true)
    setNote(null)
    try {
      const body: Record<string, unknown> = { repo_url: repo.trim(), branch: branch.trim(), auto_pull: auto, interval_minutes: interval, ...extra }
      if (token) body.token = token
      show(await adminApi.put<PullView>(`/api/apps/${encodeURIComponent(slug)}/github-pull`, body))
      setToken('')
      setNote({ text: 'Saved.', ok: true })
    } catch (e) {
      setNote({ text: errText(e), ok: false })
    } finally {
      setBusy(false)
    }
  }

  async function pullNow() {
    if (v?.first_pull_replaces_import && !confirm('AppCrane\'s copy of this app is still the import of its live release. This first pull replaces it with GitHub\'s branch, then deploys it to sandbox. Continue?')) return
    setBusy(true)
    setNote(null)
    try {
      const r = await adminApi.post<PullResult>(`/api/apps/${encodeURIComponent(slug)}/github-pull/run`)
      setNote({ text: r.message || r.status, ok: OK.includes(r.status) })
      load(true)
    } catch (e) {
      setNote({ text: errText(e), ok: false })
    } finally {
      setBusy(false)
    }
  }

  if (err) return <p className="am2-dim am2-small">Could not load the pull settings: {err}</p>
  if (!v) return <span className="am2-dim">Loading…</span>
  const tokenAgain = needsTokenAgain(v.has_token, v.repo_url, repo)
  return (
    <div style={{ display: 'grid', gap: 8 }}>
      <p className="am2-dim am2-small" style={{ margin: 0 }}>
        Pull GitHub's branch into AppCrane's '{v.deploy_branch}' with your own token, then deploy it to sandbox. Production still changes only by promotion.
        AppCrane only fast-forwards: if its copy has commits GitHub's branch lacks, the pull is refused and you are told.
      </p>
      <label className="am2-row">Repository
        <input className="am2-input" style={{ flex: 1, minWidth: 220 }} value={repo} placeholder="https://github.com/owner/repo" onChange={e => setRepo(e.target.value)} />
      </label>
      <label className="am2-row">Branch
        <input className="am2-input" style={{ width: 160 }} value={branch} onChange={e => setBranch(e.target.value)} />
      </label>
      {maySetToken ? <label className="am2-row">Token
        <PasswordInput label="GitHub token" className="am2-input" autoComplete="off" style={{ width: 360, maxWidth: '100%' }} value={token}
          placeholder={tokenAgain ? 'Token for the new repository' : v.has_token ? 'Saved (hidden). Type a new one to replace it' : 'GitHub token that can read the repository (optional for a public one)'}
          onChange={e => setToken(e.target.value)} />
        {v.has_token && <button className="btn btn-xs" disabled={busy} onClick={() => save({ token: null })}>Remove token</button>}
      </label> : <p className="am2-dim am2-small" style={{ margin: 0 }}>Token: {v.has_token ? 'saved' : 'none'}. Only the app owner or a platform admin can change it.</p>}
      {tokenAgain && !token && (
        <p className="am2-small" style={{ margin: 0, color: '#fbbf24' }}>
          The saved token belongs to the current repository. Saving a different one removes it: enter the token again.
        </p>
      )}
      {v.token_problem && <p className="am2-small" style={{ margin: 0, color: 'var(--red, #ef4444)' }}>{v.token_problem}</p>}
      <label className="am2-row"><input type="checkbox" checked={auto} onChange={e => setAuto(e.target.checked)} /> Pull automatically every
        <input className="am2-input" type="number" style={{ width: 70 }} min={v.interval_bounds.min} max={v.interval_bounds.max} value={interval}
          onChange={e => setIntervalMin(Number(e.target.value))} /> minutes
      </label>
      <div className="am2-row">
        <button className="btn btn-xs" disabled={busy} onClick={() => save()}>Save</button>
        <button className="btn btn-xs" disabled={busy || !v.repo_url || !v.branch} onClick={pullNow}>{busy ? 'Working…' : 'Pull now'}</button>
      </div>
      {v.first_pull_replaces_import && (
        <p className="am2-small" style={{ margin: 0, color: '#fbbf24' }}>
          AppCrane's copy is still the import of the live release (no history). The first pull replaces it with GitHub's branch.
        </p>
      )}
      {v.sync && <p className="am2-small" style={{ margin: 0 }}>{syncText(v.sync)}</p>}
      {v.last && (
        <p className="am2-small" style={{ margin: 0, color: OK.includes(v.last.status) ? 'var(--dim)' : 'var(--red, #ef4444)' }}>
          Last pull ({v.last.trigger}, {serverDate(v.last.run_at).toLocaleString()}): {v.last.message || v.last.status}
        </p>
      )}
      {note && <p className="am2-small" style={{ margin: 0, color: note.ok ? 'var(--green, #22c55e)' : 'var(--red, #ef4444)' }}>{note.text}</p>}
    </div>
  )
}
