import { useCallback, useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { setVisibleInterval } from '../../utils/visibleInterval'
import { errText, relTime } from './format'
import type { ManageCtx } from './types'

interface Settings { enabled: boolean; share_sandbox_env: boolean; comment_on_pr: boolean; max_active: number; ttl_days: number }
interface Preview {
  id: number; slug: string; branch: string; source: string
  status: 'queued' | 'building' | 'live' | 'failed' | 'closing'
  asleep: boolean; url: string | null; commit: string; deployed_commit: string | null
  pr: null | { number: number; title: string | null; url: string | null; author: string | null }
  last_push_at: string; expires_at: string; error?: string | null; comment_error?: string | null
}
interface View {
  supported: boolean; unsupported_reason: string | null; source: 'github' | 'crane' | null
  settings: Settings; previews: Preview[]; waiting: { branch: string }[]; sandbox_variables?: number
}

const PILL: Record<Preview['status'], [string, string]> = {
  queued: ['info', 'waiting to build'], building: ['info', 'building'], live: ['ok', 'live'], failed: ['bad', 'failed'], closing: ['warn', 'being removed'],
}

/** The app's previews: each pull request or branch at its own URL (server/services/previews/). */
export function PreviewsTab({ ctx }: { ctx: ManageCtx }) {
  const { slug, onMsg } = ctx
  const base = `/api/apps/${encodeURIComponent(slug)}/previews`
  const [v, setV] = useState<View | null>(null)
  const [err, setErr] = useState('')
  const [branch, setBranch] = useState('')
  const [busy, setBusy] = useState(false)
  const [copied, setCopied] = useState(0)

  const load = useCallback(() => {
    adminApi.get<View>(base).then(x => { setV(x); setErr('') }).catch(e => setErr(errText(e)))
  }, [base])
  useEffect(() => { load(); return setVisibleInterval(load, 5000) }, [load])

  async function run(fn: () => Promise<unknown>, done?: string) {
    setBusy(true)
    try { await fn(); if (done) onMsg({ text: done, ok: true }) } catch (e) { onMsg({ text: errText(e), ok: false }) }
    setBusy(false)
    load()
  }
  const save = (body: Partial<Settings>, done = 'Saved.') => run(() => adminApi.put(`${base}/settings`, body), done)

  if (err && !v) return <div className="am2-empty">Could not load previews: {err}</div>
  if (!v) return <div className="am2-empty">Loading…</div>
  if (!v.supported) return <div className="am2-empty">{v.unsupported_reason}</div>

  const s = v.settings
  const what = v.source === 'github' ? 'pull request' : 'branch'
  const vars = v.sandbox_variables || 0

  function turnOff() {
    if (v!.previews.length && !confirm(`Turning previews off removes the ${v!.previews.length} running now, with their databases. Continue?`)) return
    void save({ enabled: false }, 'Previews are off.')
  }

  return (
    <div className="am2-cards">
      <div className="am2-row" style={{ justifyContent: 'space-between' }}>
        <div style={{ maxWidth: 640 }}>
          <strong>A link for every {what}</strong>
          <p className="am2-dim am2-small" style={{ margin: '4px 0 0' }}>
            {v.source === 'github'
              ? 'Each open pull request runs at its own address, updated on every push and removed when it is merged or closed. Pull requests from forks are never run.'
              : `Each branch pushed besides ${ctx.app.name}'s main one runs at its own address, updated on every push and removed once it is merged.`}
            {' '}Sandbox and production are not touched. The same people can open a preview as can open this app.
          </p>
        </div>
        {s.enabled
          ? <button className="btn btn-sm" disabled={busy} onClick={turnOff}>Turn off</button>
          : <button className="btn btn-sm btn-accent" disabled={busy} onClick={() => save({ enabled: true }, 'Previews are on.')}>Turn on previews</button>}
      </div>

      {s.enabled && <>
        {v.previews.length === 0
            ? <div className="am2-empty">No previews yet. {v.source === 'github' ? 'Open a pull request, or preview a branch below. A pull request can take up to 5 minutes to appear.' : 'Push a branch, or preview one below.'}</div>
            : <div className="am2-table-wrap" style={{ marginBottom: 0 }}><table className="am2-table">
              <thead><tr><th>{v.source === 'github' ? 'Pull request' : 'Branch'}</th><th>Status</th><th>Commit</th><th>Last push</th><th aria-label="Actions" /></tr></thead>
              <tbody>
                {v.previews.map(p => (
                  <tr key={p.id}>
                    <td style={{ maxWidth: 340, overflowWrap: 'anywhere' }}>
                      {p.pr
                        ? <>{p.pr.url ? <a href={p.pr.url} target="_blank" rel="noreferrer">#{p.pr.number}</a> : `#${p.pr.number}`} {p.pr.title}<div className="am2-dim am2-small">{p.branch}{p.pr.author && ` · ${p.pr.author}`}</div></>
                        : p.branch}
                      {p.error && <div className="am2-small" style={{ color: 'var(--red)', marginTop: 4 }}>{p.error}</div>}
                      {p.comment_error && s.comment_on_pr && <div className="am2-small am2-dim" style={{ marginTop: 4 }}>{p.comment_error}</div>}
                    </td>
                    <td>
                      <span className={'am2-pill ' + PILL[p.status][0]}>{PILL[p.status][1]}</span>
                      {p.asleep && p.status === 'live' && <div className="am2-dim am2-small" style={{ marginTop: 4 }}>asleep, opens in a few seconds</div>}
                    </td>
                    <td className="am2-mono">{p.commit}{p.deployed_commit && p.deployed_commit !== p.commit && <div className="am2-dim am2-small">runs {p.deployed_commit}</div>}</td>
                    <td>{relTime(p.last_push_at)}<div className="am2-dim am2-small">removed {p.expires_at.slice(0, 10)} if no new push</div></td>
                    <td>
                      <div className="am2-row" style={{ justifyContent: 'flex-end' }}>
                        {p.url && <a className="btn btn-xs btn-accent" href={`/launch/${p.slug}`} target="_blank" rel="noreferrer" title="Opens in AppCrane, where people can comment on the page">Open</a>}
                        {p.url && <button className="btn btn-xs" onClick={() => { void navigator.clipboard?.writeText(p.url!).then(() => { setCopied(p.id); setTimeout(() => setCopied(0), 1500) }) }}>{copied === p.id ? 'Copied' : 'Copy link'}</button>}
                        <a className="btn btn-xs" href={`/app?slug=${encodeURIComponent(p.slug)}&tab=logs`}>Logs</a>
                        {(p.status === 'failed' || p.status === 'live') && <button className="btn btn-xs" disabled={busy} onClick={() => run(() => adminApi.post(`${base}/${p.id}/redeploy`), 'Building it again.')}>Rebuild</button>}
                        {p.status !== 'closing' && <button className="btn btn-xs" disabled={busy} onClick={() => { if (confirm(`Remove the preview of ${p.branch}, with its database? The branch stays.`)) void run(() => adminApi.del(`${base}/${p.id}`), 'Preview removed.') }}>Remove</button>}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table></div>}
        {v.waiting.length > 0 && <p className="am2-small" style={{ margin: 0, color: 'var(--yellow-text)' }}>
          All {s.max_active} slots are in use. Waiting for one: {v.waiting.map(w => w.branch).join(', ')}.
        </p>}
        <form className="am2-row" onSubmit={e => { e.preventDefault(); void run(async () => { await adminApi.post(base, { branch: branch.trim() }); setBranch('') }, 'Building the preview.') }}>
          <input className="am2-input" style={{ width: 260 }} value={branch} onChange={e => setBranch(e.target.value)} placeholder="Branch name" aria-label="Branch to preview" />
          <button className="btn btn-sm" disabled={busy || !branch.trim()}>Preview this branch</button>
        </form>

        <fieldset disabled={busy} style={{ border: '1px solid var(--border)', borderRadius: 8, padding: '12px 14px', display: 'grid', gap: 12 }}>
          <legend className="am2-dim am2-small" style={{ padding: '0 6px' }}>Settings</legend>
          <label style={{ display: 'flex', gap: 8, alignItems: 'flex-start' }}>
            <input type="checkbox" checked={s.share_sandbox_env} onChange={e => {
              if (e.target.checked && !confirm('Anyone who can push a branch to this repository will be able to run code that reads the sandbox variables. Share them with previews?')) return
              void save({ share_sandbox_env: e.target.checked }, 'Saved. Previews are being rebuilt.')
            }} />
            <span>Give previews the sandbox environment variables{vars > 0 && ` (${vars})`}
              <span className="am2-dim am2-small" style={{ display: 'block' }}>
                Off: a preview starts without them, so an app that needs a key may not start. Its database is always its own and starts empty, unless a variable points it at another.
              </span>
            </span>
          </label>
          {v.source === 'github' && <label style={{ display: 'flex', gap: 8, alignItems: 'flex-start' }}>
            <input type="checkbox" checked={s.comment_on_pr} onChange={e => void save({ comment_on_pr: e.target.checked })} />
            <span>Post the link on the pull request
              <span className="am2-dim am2-small" style={{ display: 'block' }}>Needs GitHub access that can write to pull requests. On a public repository everyone can see this server's address.</span>
            </span>
          </label>}
          <div className="am2-row">
            <label className="am2-row">At most <NumberSetting value={s.max_active} min={1} max={20} label="Previews at a time" onSave={n => save({ max_active: n })} /> at a time</label>
            <span className="am2-dim">·</span>
            <label className="am2-row">removed after <NumberSetting value={s.ttl_days} min={1} max={90} label="Days without a push" onSave={n => save({ ttl_days: n })} /> days without a push</label>
          </div>
        </fieldset>
      </>}
    </div>
  )
}

function NumberSetting({ value, min, max, label, onSave }: { value: number; min: number; max: number; label: string; onSave: (n: number) => void }) {
  const [t, setT] = useState(String(value))
  useEffect(() => setT(String(value)), [value])
  const commit = () => {
    const n = Number(t)
    if (!Number.isInteger(n) || n < min || n > max) return setT(String(value))
    if (n !== value) onSave(n)
  }
  return <input className="am2-input" type="number" style={{ width: 64 }} min={min} max={max} value={t} aria-label={label} onChange={e => setT(e.target.value)} onBlur={commit} onKeyDown={e => { if (e.key === 'Enter') commit() }} />
}
