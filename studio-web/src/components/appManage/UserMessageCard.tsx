import { useCallback, useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { serverDate } from '../../utils/serverDate'
import { errText } from './format'
import type { ManageCtx } from './types'

interface Message { id: number; body: string; created_at: string; ends_at: string; ended_at?: string | null; mailed?: number; from_name: string | null }
interface Data { current: Message | null; recipients: number; mails_left_today: number; history: Message[]; sent?: { mailed: number } }

const TIMES: [string, number][] = [['4 hours', 4], ['1 day', 24], ['3 days', 72], ['1 week', 168], ['30 days', 720]]
const when = (s: string) => serverDate(s).toLocaleString(undefined, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })
const people = (n: number) => `${n} ${n === 1 ? 'person' : 'people'}`

/** A message to everybody who uses the app (/api/apps/:slug/messages). Owner and platform admins only. */
export function UserMessageCard({ ctx }: { ctx: ManageCtx }) {
  const { slug, onMsg } = ctx
  const [data, setData] = useState<Data | null>(null)
  const [body, setBody] = useState('')
  const [hours, setHours] = useState(24)
  const [email, setEmail] = useState(false)
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const url = `/api/apps/${encodeURIComponent(slug)}/messages`
  const load = useCallback(() => { adminApi.get<Data>(url).then(setData).catch(() => setData(null)) }, [url])
  useEffect(() => { load() }, [load, ctx.reload])
  if (!data) return null
  const canMail = data.mails_left_today > 0 && data.recipients > 0

  async function run(fn: () => Promise<Data>, text: (d: Data) => string) {
    setBusy(true)
    try { const d = await fn(); setData(d); onMsg({ text: text(d), ok: true }); return true }
    catch (e) { onMsg({ text: errText(e), ok: false }); return false } finally { setBusy(false) }
  }
  async function send() {
    const mail = email && canMail
    if (mail && !confirm(`Send this e-mail to ${people(data!.recipients)}? It cannot be taken back.`)) return
    if (await run(() => adminApi.post<Data>(url, { body, hours, email: mail }), d => d.sent?.mailed ? `Shown in AppCrane and on its way to ${people(d.sent.mailed)}.` : 'Shown above the app.')) { setBody(''); setEmail(false); setOpen(false) }
  }
  const past = data.history.filter(m => m.id !== data.current?.id)

  return (
    <section className="am-card" aria-label="Message to people who use this app">
      <h3 style={{ marginBottom: 6 }}>Message to people who use this app</h3>
      {data.current && (
        <div style={{ marginBottom: 12 }}>
          <p style={{ margin: '0 0 4px', whiteSpace: 'pre-line' }}>{data.current.body}</p>
          <p className="am2-small am2-dim" style={{ margin: '0 0 8px' }}>Shown until {when(data.current.ends_at)}{data.history[0]?.mailed ? `, e-mailed to ${people(data.history[0].mailed)}` : ''}.</p>
          <button className="btn btn-sm" disabled={busy} onClick={() => run(() => adminApi.del<Data>(`${url}/current`), () => 'No longer shown.')}>Stop showing it</button>
        </div>
      )}
      {!open ? (
        <>
          {!data.current && <p className="am2-small am2-dim">Shown as a bar above the app when people open it in AppCrane. You can e-mail it to them too.</p>}
          <button className="btn btn-sm" onClick={() => setOpen(true)}>{data.current ? 'Replace it…' : 'Write a message…'}</button>
        </>
      ) : (
        <form onSubmit={e => { e.preventDefault(); void send() }}>
          <label className="am2-small" style={{ display: 'block', marginBottom: 10 }}>Message
            <textarea className="input" rows={3} maxLength={1000} required autoFocus style={{ display: 'block', width: '100%', marginTop: 4 }} value={body} placeholder="For example: From Monday, travel costs need a receipt." onChange={e => setBody(e.target.value)} />
          </label>
          <label className="am2-small" style={{ display: 'block', marginBottom: 10 }}>Show it for
            <select className="input" style={{ display: 'block', marginTop: 4 }} value={hours} onChange={e => setHours(Number(e.target.value))}>{TIMES.map(([t, h]) => <option key={h} value={h}>{t}</option>)}</select>
          </label>
          <label className="am2-row am2-small" style={{ marginBottom: 4 }}><input type="checkbox" checked={email && canMail} disabled={!canMail} onChange={e => setEmail(e.target.checked)} /> E-mail it to {people(data.recipients)} too</label>
          <p className="am2-small am2-dim" style={{ margin: '0 0 10px' }}>{data.mails_left_today ? 'Everybody with access to the app. People who open the app outside AppCrane see only the e-mail.' : 'This app has already sent 3 such e-mails in the last 24 hours.'}</p>
          <div className="am2-row">
            <button className="btn btn-sm btn-accent" disabled={busy || !body.trim()}>{busy ? 'Sending…' : email && canMail ? 'Show and e-mail' : 'Show it'}</button>
            <button type="button" className="btn btn-sm" disabled={busy} onClick={() => setOpen(false)}>Cancel</button>
          </div>
        </form>
      )}
      {past.length > 0 && !open && (
        <details style={{ marginTop: 10 }}><summary className="am2-small">Earlier messages</summary>
          <ul className="am2-small" style={{ paddingLeft: 18, margin: '6px 0 0' }}>{past.map(m => <li key={m.id} style={{ marginBottom: 6 }}><span className="am2-dim">{when(m.created_at)}{m.from_name ? `, ${m.from_name}` : ''}{m.mailed ? `, e-mailed to ${people(m.mailed)}` : ''}</span><br />{m.body}</li>)}</ul>
        </details>
      )}
    </section>
  )
}
