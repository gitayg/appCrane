import { useCallback, useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { adminApi } from '../adminApi'
import type { PromotionRequest, ProductionApprovalState } from '../components/appManage/productionApproval'

// /decide?app=<slug>&release=<id> or &access=<id>: one waiting request with its
// buttons, for someone who comes from a mail or a Teams message on a phone.
// The server checks the role, and for a release a recent sign-in.

type Access = { id: number; requested_by: { name: string | null }; note: string | null; created_at: string; status: 'open' | 'approved' | 'closed'; role: string | null }
type Loaded = { name: string; release: PromotionRequest | null } | { name: string; access: Access; canManage: boolean }

const dim = { color: 'var(--dim)', fontSize: '.85rem' } as const
const text = (e: unknown) => (e instanceof Error ? e.message : 'Request failed')
const DONE: Record<string, string> = {
  promoting: 'Approved. It is going to production now.', promoted: 'Approved and sent to production.', rejected: 'Rejected.',
  cancelled: 'Cancelled by the person who asked.', superseded: 'Replaced by a newer request.', expired: 'Expired.', failed: 'Approved, but it did not go to production.',
}

export function Decide() {
  const [q] = useSearchParams()
  const slug = q.get('app') ?? ''
  const release = Number(q.get('release')) || 0
  const access = Number(q.get('access')) || 0
  const [data, setData] = useState<Loaded | null>(null)
  const [error, setError] = useState('')
  const [said, setSaid] = useState('')
  const [reason, setReason] = useState('')
  const [refusing, setRefusing] = useState(false)
  const [busy, setBusy] = useState(false)
  const base = `/api/apps/${encodeURIComponent(slug)}`

  const load = useCallback(async () => {
    if (access) {
      const r = await adminApi.get<{ request: Access; app: { name: string; can_manage: boolean } }>(`${base}/access-requests/${access}`)
      setData({ name: r.app.name, access: r.request, canManage: r.app.can_manage })
    } else {
      const r = await adminApi.get<ProductionApprovalState>(`${base}/production-approval`)
      setData({ name: slug, release: [r.pending, ...r.recent].find(x => x?.id === release) ?? null })
    }
  }, [base, slug, access, release])
  useEffect(() => {
    if (!slug || (!access && !release)) { setError('This link is not complete.'); return }
    load().catch(e => setError(text(e)))
  }, [load, slug, access, release])

  async function decide(yes: boolean) {
    setBusy(true); setError('')
    const why = reason.trim()
    try {
      if (access) await adminApi.post(`${base}/access-requests/${access}/decide`, { decision: yes ? 'approve' : 'deny', reason: why || undefined })
      else {
        const r = await adminApi.post<{ message?: string }>(`${base}/promotion-requests/${release}/${yes ? 'approve' : 'reject'}`, yes || !why ? {} : { note: why })
        setSaid(r.message ?? '')
      }
      setRefusing(false)
    } catch (e) { setError(text(e)) }
    await load().catch(() => {})
    setBusy(false)
  }

  let title = 'Decide'
  let body = null
  let open = false
  if (data && 'access' in data) {
    const a = data.access
    const who = a.requested_by.name || 'Someone'
    title = `${who} asks for access to ${data.name}`
    open = a.status === 'open'
    body = <>
      {a.note && <blockquote style={{ margin: '8px 0', paddingLeft: 12, borderLeft: '3px solid var(--border)', whiteSpace: 'pre-wrap' }}>{a.note}</blockquote>}
      {a.status === 'approved' && <p>{who} has access.</p>}
      {a.status === 'closed' && <p>This request was closed without access.</p>}
      {open && <p style={dim}>Approving lets them open the app as a user.{data.canManage ? " You can change their role later in the app's Access tab." : ''}</p>}
    </>
  } else if (data) {
    const r = data.release
    title = `Release ${data.name} to production`
    open = !!(r?.can_approve_owner || r?.can_approve_admin || r?.can_reject)
    body = !r ? <p>This request is no longer open.</p> : <>
      <p>{r.version ? `Version ${r.version}` : `Sandbox deployment #${r.sandbox_deployment_id}`}, asked for by {r.requested_by?.name || 'AppCrane'}.</p>
      <p style={dim}>
        App owner: {r.owner.approved ? `approved by ${r.owner.by?.name || 'someone'}` : 'waiting'}<br />
        Platform admin: {r.admin.approved ? `approved by ${r.admin.by?.name || 'someone'}` : 'waiting'}
      </p>
      {r.status !== 'pending' && <p>{DONE[r.status] ?? r.status}{r.note ? ` ${r.note}` : ''}</p>}
    </>
  }
  const canApprove = !data || 'access' in data ? open : !!(data.release?.can_approve_owner || data.release?.can_approve_admin)
  const no = access ? 'Deny' : 'Reject'

  return (
    <div className="container" style={{ maxWidth: 560 }}>
      <h2 style={{ marginTop: 0 }}>{title}</h2>
      {!data && !error && <p style={dim}>Loading...</p>}
      {body}
      {open && !refusing && (
        <div style={{ display: 'flex', gap: 8, margin: '16px 0' }}>
          {canApprove && <button className="btn btn-accent" disabled={busy} onClick={() => decide(true)}>{busy ? 'Working...' : 'Approve'}</button>}
          <button className="btn" disabled={busy} onClick={() => setRefusing(true)}>{no}</button>
        </div>
      )}
      {open && refusing && (
        <div style={{ margin: '16px 0', display: 'grid', gap: 8 }}>
          <label style={{ display: 'grid', gap: 4, fontSize: '.85rem' }}>Reason (optional{access ? ', sent to them' : ''})
            <textarea className="am-input" rows={3} maxLength={500} value={reason} onChange={e => setReason(e.target.value)} /></label>
          <div style={{ display: 'flex', gap: 8 }}>
            <button className="btn btn-red" disabled={busy} onClick={() => decide(false)}>{busy ? 'Working...' : no}</button>
            <button className="btn" disabled={busy} onClick={() => setRefusing(false)}>Back</button>
          </div>
        </div>
      )}
      {said && <p role="status">{said}</p>}
      {error && <p role="alert" style={{ color: 'var(--red)' }}>{error}</p>}
      {data && !('canManage' in data && !data.canManage) && <p style={dim}><Link style={{ color: 'var(--accent)' }} to={`/app?slug=${encodeURIComponent(slug)}&tab=${access ? 'access' : 'overview'}`}>Open the app's page</Link></p>}
    </div>
  )
}
