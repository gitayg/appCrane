import { useState } from 'react'
import { adminApi } from '../../adminApi'
import { FocusInput } from '../formHelpers'
import { LICENCE_TERMS_URL } from './appsLimit'
import type { Status } from './ProCard'

export type LicenceRequest = {
  status: 'pending' | 'declined' | 'expired'
  company: string
  email: string
  plan: 'pro' | 'unlimited'
  billing: 'yearly' | 'monthly'
  requested_at: string
  /** The link we e-mailed has not been opened yet. */
  confirm?: boolean
}

const PRICES_URL = 'https://appcrane.dev/pricing.html'
const dim = { color: 'var(--dim)', fontSize: '.82rem' } as const
const PLAN = { pro: 'Pro (up to 25 apps)', unlimited: 'Unlimited apps' } as const
const CHECKED: Record<string, string> = {
  pending: 'No answer yet.', unreachable: 'The licence service could not be reached. AppCrane keeps trying.',
  refused: 'A licence arrived but this server did not accept it. Update AppCrane, or contact us.',
}

/** Ask for a licence (POST /api/pro/licence-request). It turns on by itself once approved. */
export function UpgradeForm({ request, renew, soon, onStatus }: { request: LicenceRequest | null; renew: boolean; soon: boolean; onStatus: (s: Status) => void }) {
  const [asked, setAsked] = useState(false)
  const [company, setCompany] = useState(request?.company ?? '')
  const [email, setEmail] = useState(request?.email ?? '')
  const [plan, setPlan] = useState<LicenceRequest['plan']>(request?.plan ?? 'pro')
  const [billing, setBilling] = useState<LicenceRequest['billing']>(request?.billing ?? 'yearly')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [said, setSaid] = useState('')
  const open = asked || !renew || soon

  async function run(action: () => Promise<Status & { result?: string }>) {
    setBusy(true); setError(''); setSaid('')
    try {
      const r = await action()
      setSaid(r.result ? CHECKED[r.result] ?? '' : '')
      onStatus(r)
    } catch (e) { setError(e instanceof Error ? e.message : 'Request failed') }
    setBusy(false)
  }

  if (request?.status === 'pending') {
    return (
      <div style={{ margin: '10px 0', fontSize: '.85rem' }} role="status">
        <div style={{ fontWeight: 600 }}>Licence requested on {request.requested_at.slice(0, 10)}</div>
        {request.confirm && <div style={{ color: 'var(--yellow, #f59e0b)', margin: '4px 0' }}>One more step: open the link we e-mailed to {request.email} and press the button. Your request is sent after that.</div>}
        <div style={{ ...dim, margin: '4px 0 6px' }}>
          {PLAN[request.plan]}, {request.billing}, for {request.company}. The invoice goes to {request.email}. This server turns the licence on by itself once it is approved.
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          <button className="btn" disabled={busy} onClick={() => run(() => adminApi.post<Status & { result: string }>('/api/pro/licence-request/check', {}))}>{busy ? 'Checking...' : 'Check now'}</button>
          <button className="btn" disabled={busy} onClick={() => { if (window.confirm('Stop waiting for this licence? If it is approved later, this server will not pick it up.')) run(() => adminApi.del<Status>('/api/pro/licence-request')) }}>Cancel request</button>
          {said && <span style={dim}>{said}</span>}
        </div>
        {error && <div role="alert" style={{ color: 'var(--red)', marginTop: 6 }}>{error}</div>}
      </div>
    )
  }
  if (!open) return <div style={{ margin: '10px 0' }}><button className="btn" onClick={() => setAsked(true)}>Renew or change the licence</button></div>

  const send = (e: React.FormEvent) => {
    e.preventDefault()
    void run(() => adminApi.post<Status>('/api/pro/licence-request', { company: company.trim(), email: email.trim(), plan, billing }))
  }
  return (
    <form onSubmit={send} style={{ margin: '10px 0', fontSize: '.85rem' }}>
      <div style={{ fontWeight: 600, marginBottom: 4 }}>{renew ? 'Renew or change the licence' : 'Upgrade'}</div>
      {request?.status === 'declined' && <div style={{ color: 'var(--yellow, #f59e0b)', marginBottom: 6 }}>Your last request was not approved. You can send a new one.</div>}
      {request?.status === 'expired' && <div style={{ color: 'var(--yellow, #f59e0b)', marginBottom: 6 }}>Your last request ended without an answer. The link in the e-mail has to be opened within 3 days. You can send a new one.</div>}
      <div style={{ ...dim, marginBottom: 6 }}>
        We e-mail you a link to confirm the request. Nothing is charged now: we send an invoice. Once approved, this server turns the licence on by itself. <a href={PRICES_URL} target="_blank" rel="noopener noreferrer">See prices</a>
      </div>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
        <select className="am-input" style={{ width: 'auto' }} aria-label="Plan" value={plan} onChange={e => setPlan(e.target.value as LicenceRequest['plan'])}>
          <option value="pro">{PLAN.pro}</option><option value="unlimited">{PLAN.unlimited}</option>
        </select>
        <select className="am-input" style={{ width: 'auto' }} aria-label="Billing" value={billing} onChange={e => setBilling(e.target.value as LicenceRequest['billing'])}>
          <option value="yearly">Yearly</option><option value="monthly">Monthly</option>
        </select>
        <FocusInput required minLength={2} maxLength={100} value={company} onChange={e => setCompany(e.target.value)} placeholder="Company" aria-label="Company" style={{ flex: '1 1 160px', maxWidth: 240 }} />
        <FocusInput type="email" required value={email} onChange={e => setEmail(e.target.value)} placeholder="you@example.com" aria-label="E-mail address for the invoice" style={{ flex: '1 1 200px', maxWidth: 280 }} />
        <button type="submit" className="btn btn-accent" disabled={busy || !company.trim() || !email.trim()}>{busy ? 'Sending...' : 'Request licence'}</button>
      </div>
      <div style={{ ...dim, marginTop: 6 }}>
        Sends what you entered, this server's install ID and its AppCrane version. Requesting accepts the <a href={LICENCE_TERMS_URL} target="_blank" rel="noopener noreferrer">licence key terms</a>.
      </div>
      {error && <div role="alert" style={{ color: 'var(--red)', marginTop: 6 }}>{error}</div>}
    </form>
  )
}
