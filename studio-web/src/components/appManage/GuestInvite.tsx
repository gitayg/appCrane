import { useState } from 'react'
import { adminApi } from '../../adminApi'
import { dayFromNow, endOfDay, showDay } from '../../utils/endDate'
import { errText } from './format'

/** Access tab: give someone outside the company this one app until a date (POST /api/apps/:slug/guests). */
export function GuestInvite({ slug, appName, onDone, onClose }: { slug: string; appName: string; onDone: (text: string) => void; onClose: () => void }) {
  const [email, setEmail] = useState('')
  const [name, setName] = useState('')
  const [until, setUntil] = useState(dayFromNow(30))
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')

  async function send(e: React.FormEvent) {
    e.preventDefault()
    setBusy(true); setErr('')
    try {
      const { guest } = await adminApi.post<{ guest: { email: string; access_ends_at: string } }>(`/api/apps/${slug}/guests`, { email, name, ends_at: endOfDay(until) })
      onDone(`Invitation sent to ${guest.email}. Their access ends on ${showDay(guest.access_ends_at)}.`)
    } catch (x) { setErr(errText(x)) }
    setBusy(false)
  }

  return (
    <form className="am2-guest" onSubmit={send}>
      <p className="am2-small am2-dim" style={{ margin: 0 }}>
        For someone outside the company. They sign in with a code we e-mail them, open {appName}, and see nothing else on this server.
      </p>
      <label>E-mail<input className="am2-input" type="email" required maxLength={254} value={email} onChange={e => setEmail(e.target.value)} autoFocus /></label>
      <label>Name<input className="am2-input" maxLength={100} value={name} onChange={e => setName(e.target.value)} placeholder="Optional" /></label>
      <label>Access ends on<input className="am2-input" type="date" required min={dayFromNow(0)} max={dayFromNow(366)} value={until} onChange={e => setUntil(e.target.value)} /></label>
      <span className="am2-row">
        {[7, 30, 90].map(d => <button key={d} type="button" className="btn btn-xs" aria-pressed={until === dayFromNow(d)} onClick={() => setUntil(dayFromNow(d))}>{d} days</button>)}
      </span>
      {err && <div role="alert" style={{ color: 'var(--red)', fontSize: '.85rem' }}>{err}</div>}
      <span className="am2-row">
        <button className="btn btn-sm btn-accent" disabled={busy}>{busy ? 'Sending…' : 'Send invitation'}</button>
        <button type="button" className="btn btn-sm" onClick={onClose}>Cancel</button>
      </span>
    </form>
  )
}
