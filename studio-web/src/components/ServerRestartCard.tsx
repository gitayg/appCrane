import { useCallback, useEffect, useState } from 'react'
import { adminApi } from '../adminApi'
import { serverDate } from '../utils/serverDate'
import { setVisibleInterval } from '../utils/visibleInterval'

interface State {
  needed: { required: boolean; packages: string[] }
  scheduled_at: string | null
  started_at: string
  can_restart: boolean
  why_not: string | null
  deploying: { app: string; env: string }[]
}
const small = { fontSize: '.85rem', color: 'var(--dim)' }

/** Settings > Job Health (platform admin): restart the server itself (/api/server/reboot). */
export function ServerRestartCard() {
  const [s, setS] = useState<State | null>(null)
  const [gone, setGone] = useState(false)
  const [asked, setAsked] = useState(false)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const [before, setBefore] = useState<string | null>(null)

  const load = useCallback(() => adminApi.get<State>('/api/server/reboot').then(r => { setS(r); setGone(false) }).catch(() => setGone(true)), [])
  useEffect(() => { void load() }, [load])
  // While a restart is due, and until the server answers again after it.
  const watching = !!s?.scheduled_at
  useEffect(() => (watching ? setVisibleInterval(() => { void load() }, 5000) : undefined), [watching, load])
  if (!s) return null

  async function act(what: () => Promise<State>) {
    setBusy(true); setErr('')
    try { setS(await what()); setAsked(false) } catch (e) { setErr((e as Error).message) }
    setBusy(false)
  }
  const back = before !== null && !gone && !s.scheduled_at && serverDate(s.started_at).getTime() - serverDate(before).getTime() > 30_000

  return (
    <div className="setting-card" id="server-restart">
      <h3>Restart the server</h3>
      {gone && s.scheduled_at ? (
        <p>The server is restarting. This page updates by itself when it is back, usually within a few minutes.</p>
      ) : s.scheduled_at ? (
        <>
          <p><strong>The server restarts at {serverDate(s.scheduled_at).toLocaleTimeString()}.</strong> Every app is down until it is back.</p>
          <button className="btn" disabled={busy} onClick={() => act(() => adminApi.del<State>('/api/server/reboot'))}>Cancel the restart</button>
        </>
      ) : (
        <>
          <p>
            {s.needed.required
              ? <><strong>A restart is needed</strong> to finish installed system updates{s.needed.packages.length ? ` (${s.needed.packages.join(', ')})` : ''}.</>
              : 'No restart is needed.'}
          </p>
          <p style={small}>
            Running since {serverDate(s.started_at).toLocaleString()}. A restart takes every app, its database and AppCrane down for a few minutes. They start again by themselves.
          </p>
          {back && <p style={{ color: 'var(--green)' }}>The server has restarted.</p>}
          {!s.can_restart ? <p style={{ color: 'var(--red)' }}>{s.why_not}</p>
            : s.deploying.length > 0 ? <p>Wait for the running deployment of {s.deploying.map(d => `${d.app} (${d.env})`).join(', ')} to finish. <button className="btn btn-sm" onClick={() => { void load() }}>Check again</button></p>
            : !asked ? <button className={s.needed.required ? 'btn btn-primary' : 'btn'} onClick={() => setAsked(true)}>Restart the server</button>
            : (
              <div>
                <p>Restart in one minute? You can cancel until then.</p>
                <div style={{ display: 'flex', gap: 8 }}>
                  <button className="btn btn-danger" disabled={busy} onClick={() => { setBefore(s.started_at); void act(() => adminApi.post<State>('/api/server/reboot', {})) }}>Restart in one minute</button>
                  <button className="btn" disabled={busy} onClick={() => setAsked(false)}>Keep it running</button>
                </div>
              </div>
            )}
        </>
      )}
      {err && <p style={{ color: 'var(--red)' }}>{err}</p>}
    </div>
  )
}
