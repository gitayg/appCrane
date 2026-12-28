import { useCallback, useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { serverDate } from '../../utils/serverDate'
import { errText } from './format'
import { ENVS, type EnvName, type ManageCtx } from './types'

interface Env { on: boolean; message: string | null; started_at: string | null; expected_end_at: string | null; started_by: string | null; closed_to_all: ('headless' | 'bypass' | 'custom_domain')[]; tcp_port_open: boolean }
type Data = Record<EnvName, Env>

const TIMES: [string, number | null][] = [['No time given', null], ['15 minutes', 15], ['30 minutes', 30], ['1 hour', 60], ['2 hours', 120], ['4 hours', 240], ['1 day', 1440]]
const when = (s: string) => serverDate(s).toLocaleString(undefined, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })
const label = (e: EnvName) => (e === 'production' ? 'Production' : 'Sandbox')

const EVERYBODY: Record<string, string> = {
  headless: 'This app has no AppCrane sign-in, so you will see the page too.',
  bypass: 'Addresses of this app that skip sign-in, such as webhooks, answer "down for maintenance" too.',
  custom_domain: 'On the custom domain there is no AppCrane sign-in, so everybody sees the page there, you included.',
}

/** Maintenance mode (/api/apps/:slug/maintenance). Owner and platform admins only. */
export function MaintenanceCard({ ctx }: { ctx: ManageCtx }) {
  const { slug, onMsg } = ctx
  const [data, setData] = useState<Data | null>(null)
  const [env, setEnv] = useState<EnvName>('production')
  const [message, setMessage] = useState('')
  const [minutes, setMinutes] = useState<number | null>(30)
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const url = `/api/apps/${encodeURIComponent(slug)}/maintenance`
  const load = useCallback(() => { adminApi.get<{ maintenance: Data }>(url).then(r => setData(r.maintenance)).catch(() => setData(null)) }, [url])
  useEffect(() => { load() }, [load, ctx.reload])
  if (!data) return null

  async function put(e: EnvName, body: object, text: string) {
    setBusy(true)
    try {
      const r = await adminApi.put<{ maintenance: Data }>(`${url}/${e}`, body)
      setData(r.maintenance); setOpen(false); onMsg({ text, ok: true })
    } catch (err) { onMsg({ text: errText(err), ok: false }) } finally { setBusy(false) }
  }
  const on = ENVS.filter(e => data[e].on)
  const free = ENVS.filter(e => !data[e].on)
  const pick = data[env].on ? free[0] : env

  return (
    <section className="am-card" style={on.length ? { borderColor: 'var(--yellow)' } : undefined} aria-label="Maintenance mode">
      <h3 style={{ marginBottom: 6 }}>Maintenance mode</h3>
      {on.map(e => (
        <div key={e} style={{ marginBottom: 12 }}>
          <p style={{ margin: '0 0 6px' }}><strong>{label(e)} is down for maintenance</strong> since {when(data[e].started_at!)}{data[e].started_by ? `, by ${data[e].started_by}` : ''}.{data[e].expected_end_at ? ` People were told to expect it back at ${when(data[e].expected_end_at!)}.` : ''}</p>
          {data[e].message && <p className="am2-small am2-dim" style={{ margin: '0 0 8px', whiteSpace: 'pre-line' }}>{data[e].message}</p>}
          <button className="btn btn-sm btn-accent" disabled={busy} onClick={() => put(e, { on: false }, `${label(e)} is open again.`)}>End maintenance</button>
        </div>
      ))}
      {free.length > 0 && !open && (
        <>
          {!on.length && <p className="am2-small am2-dim">People who open the app see your message instead. You and the app's admins still get in, and the app keeps running.</p>}
          <button className="btn btn-sm" onClick={() => setOpen(true)}>{on.length ? `Start it for ${label(free[0]).toLowerCase()} too…` : 'Start maintenance…'}</button>
        </>
      )}
      {open && pick && (
        <form onSubmit={e => { e.preventDefault(); void put(pick, { on: true, message: message.trim() || null, minutes }, `${label(pick)} now shows your message.`) }}>
          <div className="am2-row" style={{ marginBottom: 10 }}>
            <label className="am2-small">Environment<select className="input" style={{ display: 'block', marginTop: 4 }} value={pick} onChange={e => setEnv(e.target.value as EnvName)}>{free.map(e => <option key={e} value={e}>{label(e)}</option>)}</select></label>
            <label className="am2-small">Back in about<select className="input" style={{ display: 'block', marginTop: 4 }} value={minutes ?? ''} onChange={e => setMinutes(e.target.value ? Number(e.target.value) : null)}>{TIMES.map(([t, m]) => <option key={t} value={m ?? ''}>{t}</option>)}</select></label>
          </div>
          <label className="am2-small" style={{ display: 'block', marginBottom: 8 }}>Message (optional)
            <textarea className="input" rows={3} maxLength={500} style={{ display: 'block', width: '100%', marginTop: 4 }} value={message} placeholder="For example: We are moving to a new database. Nothing you entered is lost." onChange={e => setMessage(e.target.value)} />
          </label>
          {data[pick].closed_to_all.map(k => <p key={k} className="am2-small" style={{ margin: '0 0 8px' }}>{EVERYBODY[k]}</p>)}
          {data[pick].tcp_port_open && <p className="am2-small" style={{ margin: '0 0 8px' }}>This app also has an open network port. Connections to it do not pass AppCrane and keep working.</p>}
          <p className="am2-small am2-dim" style={{ margin: '0 0 10px' }}>It stays on until you end it. The time is only what people are told.</p>
          <div className="am2-row">
            <button className="btn btn-sm btn-accent" disabled={busy}>{busy ? 'Starting…' : 'Start maintenance'}</button>
            <button type="button" className="btn btn-sm" disabled={busy} onClick={() => setOpen(false)}>Cancel</button>
          </div>
        </form>
      )}
    </section>
  )
}
