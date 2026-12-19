import { useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { errText } from '../appManage/format'
import type { Msg } from '../appManage/types'
import { TableScroll } from '../TableScroll'

type Event = { ts: string; kind: 'egress.allowed' | 'egress.refused'; host?: string; port?: number; reason?: string }
type View = {
  platform_mode: 'open' | 'enforced'
  app_enforced: boolean
  enforced: boolean
  allowed_hosts: string[]
  takes_effect: string
  recent: Event[]
}

/**
 * Outbound access for this app's own containers (/api/apps/:slug/egress).
 * Enforced: the container has no route out and reaches only the hosts of its
 * approved egress grants, through AppCrane's proxy. Owners and app admins see
 * it; only a platform admin switches it.
 */
export function AppEgressCard({ slug, isPlatformAdmin, reload, onMsg }: { slug: string; isPlatformAdmin: boolean; reload: number; onMsg: (m: Msg) => void }) {
  const [view, setView] = useState<View | null>(null)
  const [busy, setBusy] = useState(false)
  const [changed, setChanged] = useState(false)

  useEffect(() => {
    adminApi.get<View>(`/api/apps/${slug}/egress`).then(setView).catch(() => setView(null))
  }, [slug, reload])

  async function set(enforced: boolean) {
    const what = enforced
      ? `Limit ${slug} to its allowed hosts?\n\n${view?.allowed_hosts.length ? view.allowed_hosts.join('\n') : '(no hosts: the app will reach nothing outside AppCrane)'}\n\nApplies when each environment next deploys or restarts.`
      : `Let ${slug} reach any host again?\n\nApplies when each environment next deploys or restarts.`
    if (!confirm(what)) return
    setBusy(true)
    try {
      setView(await adminApi.put<View>(`/api/apps/${slug}/egress`, { enforced }))
      setChanged(true)
      onMsg({ text: enforced ? 'Outbound access limited. Redeploy or restart each environment to apply it.' : 'Outbound limit removed. Redeploy or restart each environment to apply it.', ok: true })
    } catch (e) {
      onMsg({ text: 'Failed: ' + errText(e), ok: false })
    } finally {
      setBusy(false)
    }
  }

  if (!view) return null
  const platformWide = view.platform_mode === 'enforced'
  return (
    <div className="am-card">
      <h3 style={{ marginBottom: 6 }}>Outbound access</h3>
      <p className="am2-small am2-dim" style={{ marginBottom: 8 }}>
        When limited, this app's containers have no route to the internet: they reach only the hosts below, through
        AppCrane's egress proxy, and every other connection fails. Hosts come from the app's approved egress capability.
      </p>
      <div className="am2-row" style={{ marginBottom: 6 }}>
        <span className={'am2-pill' + (view.enforced ? '' : ' warn')}>{view.enforced ? 'Limited to allowed hosts' : 'Any host'}</span>
        {platformWide && <span className="am2-small am2-dim">Limited for every app by the platform setting</span>}
        {isPlatformAdmin && !platformWide && (
          <button className="btn btn-xs" disabled={busy} onClick={() => set(!view.app_enforced)}>
            {view.app_enforced ? 'Allow any host…' : 'Limit to allowed hosts…'}
          </button>
        )}
      </div>
      <div className="am2-small" style={{ marginBottom: 6 }}>
        Allowed hosts:{' '}
        {view.allowed_hosts.length
          ? view.allowed_hosts.map(h => <code key={h} className="am2-mono" style={{ marginRight: 6 }}>{h}</code>)
          : <span className="am2-dim">none (request the egress capability)</span>}
      </div>
      {changed && <p className="am2-small" style={{ color: 'var(--yellow, #f59e0b)' }}>Redeploy or restart each environment to apply this.</p>}
      {view.recent.length > 0 && (
        <details className="am2-small">
          <summary>Recent outbound connections ({view.recent.filter(e => e.kind === 'egress.refused').length} refused)</summary>
          <TableScroll><table style={{ width: '100%', marginTop: 4 }}>
            <thead><tr><th align="left">When</th><th align="left">Destination</th><th align="left">Verdict</th></tr></thead>
            <tbody>
              {view.recent.map((e, i) => (
                <tr key={i}>
                  <td>{e.ts}</td>
                  <td><code>{e.host}{e.port ? `:${e.port}` : ''}</code></td>
                  <td style={{ color: e.kind === 'egress.refused' ? 'var(--red)' : undefined }}>{e.kind === 'egress.refused' ? 'refused' : 'allowed'}{e.reason ? ` (${e.reason})` : ''}</td>
                </tr>
              ))}
            </tbody>
          </table></TableScroll>
        </details>
      )}
    </div>
  )
}
