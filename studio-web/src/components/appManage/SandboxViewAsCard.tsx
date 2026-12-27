import { useCallback, useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { errText } from './format'

export interface ViewAs {
  active: { person: { id: number | 'sample'; name: string; email: string | null }; expires_at: string } | null
  view_only: string | null
  people: { id: number; name: string; email: string | null; app_role: string }[]
  sample: { id: 'sample'; name: string }
  minutes: number
}

export const viewAsUrl = (slug: string) => `/api/apps/${encodeURIComponent(slug)}/sandbox-view-as`

/** Open this app's sandbox with another person's identity (services/sandboxViewAs.js). */
export function SandboxViewAsCard({ slug, sandboxUrl, reload, onMsg }: { slug: string; sandboxUrl: string; reload: number; onMsg: (m: { text: string; ok: boolean }) => void }) {
  const [v, setV] = useState<ViewAs | null>(null)
  const [who, setWho] = useState('sample')
  const [busy, setBusy] = useState(false)

  const load = useCallback(() => { adminApi.get<ViewAs>(viewAsUrl(slug)).then(setV).catch(() => setV(null)) }, [slug])
  useEffect(() => { load() }, [load, reload])
  if (!v) return null

  async function start() {
    // Opened before the request, or a browser blocks it as a pop-up.
    const tab = window.open('', '_blank')
    if (tab) tab.opener = null
    setBusy(true)
    try {
      setV(await adminApi.post<ViewAs>(viewAsUrl(slug), { person: who === 'sample' ? 'sample' : Number(who) }))
      if (tab) tab.location.href = sandboxUrl
    } catch (e) { tab?.close(); onMsg({ text: errText(e), ok: false }) } finally { setBusy(false) }
  }
  async function stop() {
    setBusy(true)
    try { setV(await adminApi.del<ViewAs>(viewAsUrl(slug))); onMsg({ text: 'The sandbox shows you as yourself again. Reload it if it is open.', ok: true }) }
    catch (e) { onMsg({ text: errText(e), ok: false }) } finally { setBusy(false) }
  }

  return (
    <div className="am-card">
      <h3 style={{ marginBottom: 6 }}>See the sandbox as someone else</h3>
      <p className="am2-small am2-dim" style={{ margin: '0 0 10px' }}>
        Check what another person sees in this app. Only the sandbox and only your own sign-in change, for {v.minutes} minutes. Production still knows you as yourself, and the audit log records it.
      </p>
      {v.view_only && <p className="am2-small" style={{ margin: '0 0 10px' }}>You can look but not change anything: {v.view_only}.</p>}
      {v.active ? (
        <div className="am2-row" role="status">
          <span style={{ flex: 1 }}>The sandbox shows you as <strong>{v.active.person.name}</strong>.</span>
          <a className="btn btn-sm" href={sandboxUrl} target="_blank" rel="noreferrer">Open sandbox</a>
          <button className="btn btn-sm" disabled={busy} onClick={() => void stop()}>Stop</button>
        </div>
      ) : (
        <div className="am2-row">
          <select className="am2-input" value={who} onChange={e => setWho(e.target.value)} aria-label="Person" style={{ minWidth: 0, flex: '0 1 320px' }}>
            <option value="sample">{v.sample.name} (made up, role user)</option>
            {v.people.map(p => <option key={p.id} value={p.id}>{p.name} ({p.app_role})</option>)}
          </select>
          <button className="btn btn-sm" disabled={busy} onClick={() => void start()}>Open sandbox as this person</button>
        </div>
      )}
    </div>
  )
}

/** Over the sandbox in the app frame, while it shows somebody else's view. */
export function SandboxViewAsBanner({ slug, onStopped }: { slug: string; onStopped: () => void }) {
  const [v, setV] = useState<ViewAs | null>(null)
  useEffect(() => {
    let alive = true
    adminApi.get<ViewAs>(viewAsUrl(slug)).then(r => { if (alive) setV(r) }).catch(() => {})
    return () => { alive = false }
  }, [slug])
  if (!v?.active) return null
  return (
    <div className="view-as-bar" role="status">
      <span>You see this sandbox as <strong>{v.active.person.name}</strong>{v.view_only ? '. Changes are off.' : '.'}</span>
      <button className="btn btn-xs" onClick={() => { adminApi.del<ViewAs>(viewAsUrl(slug)).then(r => { setV(r); onStopped() }).catch(() => {}) }}>Stop</button>
    </div>
  )
}
