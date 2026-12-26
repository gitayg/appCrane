import { useCallback, useEffect, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { adminApi } from '../adminApi'
import { setVisibleInterval } from '../utils/visibleInterval'

type StepId = 'app' | 'agent' | 'domain' | 'mail' | 'backup' | 'people'
type Demo = { slug: string; status: 'created' | 'deploying' | 'live' | 'failed' } | null
type Status = { show: boolean; address: string | null; trial_address: boolean; self_signed: boolean; steps: Record<StepId, boolean>; demo: Demo }
const text = (e: unknown) => (e instanceof Error ? e.message : 'Request failed')

/** Launch page, platform admins of a new server: what is left to set up (/api/setup/status). */
export function GetStarted({ onOpen, onChange }: { onOpen: (slug: string) => void; onChange: () => void }) {
  const [s, setS] = useState<Status | null>(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const load = useCallback(() => adminApi.get<Status>('/api/setup/status').then(setS).catch(() => {}), [])
  useEffect(() => { void load() }, [load])

  const deploying = s?.demo?.status === 'deploying'
  useEffect(() => {
    if (!deploying) return
    const stop = setVisibleInterval(() => { void load() }, 3000)
    return () => { stop(); onChange() }
  }, [deploying, load, onChange])

  async function run(fn: () => Promise<unknown>) {
    setBusy(true); setErr('')
    try { await fn() } catch (e) { setErr(text(e)) }
    await load()
    setBusy(false)
  }
  if (!s?.show) return null

  const demo = s.demo
  const steps: { id: StepId; title: string; body: string; action: ReactNode }[] = [
    {
      id: 'app', title: 'See an app running',
      body: demo?.status === 'failed' ? 'The demo app did not start. Its page shows why; you can also try again.'
        : 'Add a small demo app where people ask for equipment and you approve it. Delete it whenever you like.',
      action: deploying ? <span role="status" className="gs-dim">Building the demo app…</span>
        : demo?.status === 'live' ? null
        : <>
            <button className="btn btn-sm btn-accent" disabled={busy} onClick={() => run(() => adminApi.post('/api/setup/demo-app', {}))}>{demo ? 'Try again' : 'Add the demo app'}</button>
            {demo && <Link className="btn btn-sm" to={`/app?slug=${demo.slug}`}>Its page</Link>}
          </>,
    },
    { id: 'agent', title: 'Connect Claude, Cursor or another coding tool', body: 'It can then build an app and put it on this server when you ask.', action: <Link className="btn btn-sm" to="/settings#mcp">Connect a tool</Link> },
    { id: 'people', title: 'Add a colleague', body: 'You decide which apps each person can open.', action: <Link className="btn btn-sm" to="/settings#users">Add someone</Link> },
    {
      id: 'domain', title: 'Use your own domain',
      body: s.trial_address ? `You are on a trial address${s.self_signed ? ' with a self-signed certificate' : ''}. Point a domain at this server, then run on it:` : 'Point a domain at this server, then run on it:',
      action: <code>crane domain crane.example.com</code>,
    },
    { id: 'mail', title: 'Set up e-mail', body: 'For invitations, alerts and guest sign-in codes.', action: <Link className="btn btn-sm" to="/settings#mail">Set up e-mail</Link> },
    { id: 'backup', title: 'Back up to another place', body: 'Copies in your own S3 bucket, so a lost server is not lost data.', action: <Link className="btn btn-sm" to="/settings#backup">Set up backups</Link> },
  ]
  const done = steps.filter(x => s.steps[x.id]).length

  return (
    <section className="gs-card" aria-labelledby="gs-h">
      <div className="gs-head">
        <h2 id="gs-h">Get started</h2>
        <span className="gs-dim">{done} of {steps.length} done</span>
        <button className="btn btn-xs" disabled={busy} onClick={() => run(() => adminApi.put('/api/setup/card', { hidden: true }))}>Hide</button>
      </div>
      {err && <p role="alert" style={{ color: 'var(--red)', margin: '0 0 8px' }}>{err}</p>}
      <ol>
        {steps.map(x => {
          const ok = s.steps[x.id]
          return (
            <li key={x.id} className={ok ? 'gs-done' : undefined}>
              <span className="gs-mark" role="img" aria-label={ok ? 'Done' : 'To do'}>{ok ? '✓' : ''}</span>
              <div className="gs-text"><b>{x.title}</b>{!ok && <span>{x.body}</span>}</div>
              {!ok && <div className="gs-act">{x.action}</div>}
              {ok && x.id === 'app' && demo?.status === 'live' && <div className="gs-act"><button className="btn btn-sm" onClick={() => onOpen(demo.slug)}>Open the demo app</button></div>}
            </li>
          )
        })}
      </ol>
    </section>
  )
}
