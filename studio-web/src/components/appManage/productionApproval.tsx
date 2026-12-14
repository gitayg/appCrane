import { useCallback, useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { errText, relTime } from './format'
import type { Msg } from './types'

interface Side { approved: boolean; by: { id: number; name: string | null } | null; at: string | null }

export interface PromotionRequest {
  id: number
  status: string
  sandbox_deployment_id: number
  version: string | null
  commit: string | null
  source: 'user' | 'auto-patch' | 'runtime-patch' | 'image-patch'
  requested_by: { id: number; name: string | null } | null
  owner: Side
  admin: Side
  decided_by: { id: number; name: string | null } | null
  note: string | null
  result_deployment_id: number | null
  created_at: string
  expires_at: string
  can_approve_owner?: boolean
  can_approve_admin?: boolean
  can_reject?: boolean
  can_cancel?: boolean
}

export interface ProductionApprovalState {
  enabled: boolean
  can_change: boolean
  you: { owner: boolean; admin: boolean }
  pending: PromotionRequest | null
  recent: PromotionRequest[]
}

const dim = { fontSize: '.75rem', color: 'var(--dim)' }

/** GET /api/apps/:slug/production-approval, reloaded with the page. */
export function useProductionApproval(slug: string, reload: number) {
  const [data, setData] = useState<ProductionApprovalState | null>(null)
  const load = useCallback(() => {
    adminApi.get<ProductionApprovalState>(`/api/apps/${encodeURIComponent(slug)}/production-approval`)
      .then(setData)
      .catch(() => setData(null))
  }, [slug])
  useEffect(() => { load() }, [load, reload])
  return { data, setData, refresh: load }
}

/** Security tab: the switch. Only a platform admin can change it; everyone else sees it. */
export function ProductionApprovalSetting({ slug, reload, onMsg }: { slug: string; reload: number; onMsg: (m: Msg) => void }) {
  const { data, setData } = useProductionApproval(slug, reload)
  const [busy, setBusy] = useState(false)
  if (!data) return null

  async function set(enabled: boolean) {
    if (!enabled && !confirm('Turn off dual approval for production? Owners will be able to promote and deploy to production on their own again, and any waiting request is cancelled.')) return
    setBusy(true)
    try {
      const r = await adminApi.put<ProductionApprovalState>(`/api/apps/${encodeURIComponent(slug)}/production-approval`, { enabled })
      setData(r)
      onMsg({ text: enabled ? 'Dual approval for production is on.' : 'Dual approval for production is off.', ok: true })
    } catch (e) {
      onMsg({ text: errText(e), ok: false })
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="am-card">
      <h3 style={{ marginBottom: 6 }}>Dual approval for production</h3>
      <p style={{ ...dim, margin: '0 0 8px' }}>
        When on, every new release into production needs two approvals: one from an app owner and one from a
        platform admin. Releases go to sandbox first; promoting creates a request, and production changes only
        when both have approved. Direct production deploys and deploy-on-push to production are turned away.
        Rollbacks and restarts are not affected.
      </p>
      <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: busy ? 'wait' : data.can_change ? 'pointer' : 'default' }}>
        <input type="checkbox" checked={data.enabled} disabled={busy || !data.can_change} onChange={e => set(e.target.checked)} />
        Require an owner and a platform admin to approve production releases
      </label>
      {!data.can_change && <div style={{ ...dim, marginTop: 6 }}>Only a platform admin can change this.</div>}
    </div>
  )
}

function sideText(s: Side) {
  if (!s.approved) return <span className="am2-pill warn">Waiting</span>
  return <span className="am2-pill ok">Approved{s.by?.name ? ` by ${s.by.name}` : ''}</span>
}

/** Overview tab, next to Promote: the waiting request, who approved which side, and the actions this person can take. */
export function PromotionRequestCard({ slug, state, refresh, onMsg, onPromoted }: {
  slug: string
  state: ProductionApprovalState | null
  refresh: () => void
  onMsg: (m: Msg) => void
  onPromoted: () => void
}) {
  const [busy, setBusy] = useState(false)
  if (!state || (!state.enabled && !state.pending)) return null
  const p = state.pending
  const last = state.recent[0]
  const base = `/api/apps/${encodeURIComponent(slug)}/promotion-requests`

  async function act(path: string, body: Record<string, unknown> = {}) {
    setBusy(true)
    try {
      const r = await adminApi.post<{ message?: string; deployment?: { id: number } }>(`${base}/${p!.id}/${path}`, body)
      onMsg({ text: r.message || 'Done', ok: true })
      if (r.deployment) onPromoted()
    } catch (e) {
      onMsg({ text: errText(e), ok: false })
    } finally {
      setBusy(false)
      refresh()
    }
  }

  function reject() {
    const note = prompt('Reason for rejecting (optional, shown on the request):', '')
    if (note === null) return
    void act('reject', note.trim() ? { note: note.trim() } : {})
  }

  return (
    <div className="am-card">
      <h3 style={{ marginBottom: 6 }}>Production approval</h3>
      {!p ? (
        <div style={dim}>
          No release is waiting. Promote sandbox to ask an app owner and a platform admin to approve it.
          {last && <> Last request #{last.id}: {last.status}{last.note ? ` (${last.note})` : ''}.</>}
        </div>
      ) : (
        <>
          <div className="am2-row" style={{ marginBottom: 8 }}>
            <span>Sandbox release #{p.sandbox_deployment_id}{p.version ? ` · v${p.version}` : ''}{p.commit ? ` · ${p.commit.slice(0, 10)}` : ''}</span>
            <span className="am2-pill">{p.status === 'promoting' ? 'Promoting' : 'Waiting for approval'}</span>
          </div>
          <div style={{ ...dim, marginBottom: 8 }}>
            Requested by {p.requested_by?.name || (p.source === 'user' ? 'someone' : 'AppCrane auto-patch')} {relTime(p.created_at)}. Expires on {p.expires_at.slice(0, 10)} if not approved.
          </div>
          <div style={{ display: 'grid', gap: 6, marginBottom: 10 }}>
            <div className="am2-row"><span style={{ minWidth: 120 }}>App owner</span>{sideText(p.owner)}</div>
            <div className="am2-row"><span style={{ minWidth: 120 }}>Platform admin</span>{sideText(p.admin)}</div>
          </div>
          <div className="am2-row">
            {p.can_approve_owner && <button className="btn btn-sm btn-accent" disabled={busy} onClick={() => act('approve', { side: 'owner' })}>Approve as owner</button>}
            {p.can_approve_admin && <button className="btn btn-sm btn-accent" disabled={busy} onClick={() => act('approve', { side: 'admin' })}>Approve as platform admin</button>}
            {p.can_reject && <button className="btn btn-sm" disabled={busy} onClick={reject}>Reject</button>}
            {p.can_cancel && <button className="btn btn-sm" disabled={busy} onClick={() => { if (confirm('Cancel this promotion request?')) void act('cancel') }}>Cancel request</button>}
          </div>
          <div style={{ ...dim, marginTop: 8 }}>
            If sandbox changes before both approve, nothing is promoted and a new request is needed.
          </div>
        </>
      )}
    </div>
  )
}
