import type { ReportApp } from './reportTypes'
import { STATE_COLOR, STATE_LABEL, SOURCE_LABEL, daysAgo, shortDate } from './reportTypes'

const cell = { padding: 6, verticalAlign: 'top' as const }
const dim = { color: 'var(--dim)', fontSize: '.78rem' }
const appUrl = (slug: string) => `/app?slug=${encodeURIComponent(slug)}`

function Owners({ app }: { app: ReportApp }) {
  if (!app.owners.length) return <span style={{ color: 'var(--red)' }}>None</span>
  return (
    <div style={{ display: 'grid', gap: 4 }}>
      {app.owners.map(o => (
        <div key={o.id} style={o.active ? undefined : { opacity: 0.6 }}>
          <div>
            {o.name || o.email || `#${o.id}`}
            {!o.active && <span style={{ color: 'var(--red)' }}> (deactivated)</span>}
            {o.kind === 'agent' && <span style={dim}> (agent identity)</span>}
          </div>
          {o.email && o.name && <div style={dim}>{o.email}</div>}
          <div style={dim} title={o.last_activity_at || ''}>
            Last activity: {daysAgo(o.last_activity_at)}
            {o.last_activity_source && ` (${SOURCE_LABEL[o.last_activity_source]})`}
            {' · '}Last sign-in: {shortDate(o.last_sign_in_at)}
          </div>
        </div>
      ))}
    </div>
  )
}

/** One row per app: state, owners with their last activity, last production deploy, links. */
export function OwnershipReportTable({ apps }: { apps: ReportApp[] }) {
  if (!apps.length) return <div style={{ color: 'var(--dim)' }}>No apps match this filter.</div>
  return (
    <div style={{ overflowX: 'auto' }}>
      <table style={{ width: '100%', fontSize: '.85rem' }}>
        <thead>
          <tr style={{ textAlign: 'left', color: 'var(--dim)' }}>
            <th style={cell}>App</th><th style={cell}>State</th><th style={cell}>Owners</th>
            <th style={cell}>Last owner activity</th><th style={cell}>Last production deploy</th><th style={cell}></th>
          </tr>
        </thead>
        <tbody>
          {apps.map(a => (
            <tr key={a.id} style={{ borderTop: '1px solid var(--border)' }}>
              <td style={cell}>
                <a href={appUrl(a.slug)}>{a.name || a.slug}</a>
                <div style={dim}>{a.slug}</div>
              </td>
              <td style={cell}>
                <span style={{ color: STATE_COLOR[a.state], fontWeight: 600 }}>{STATE_LABEL[a.state]}</span>
                {a.single_owner && <div style={dim}>Single owner</div>}
                {a.dormant_since && <div style={dim}>Flagged {shortDate(a.dormant_since)}</div>}
              </td>
              <td style={cell}><Owners app={a} /></td>
              <td style={cell} title={a.last_owner_activity_at || ''}>
                {a.state === 'orphaned' ? '-' : daysAgo(a.last_owner_activity_at)}
              </td>
              <td style={cell}>
                {a.last_production_deploy
                  ? <span title={a.last_production_deploy.at || ''}>{shortDate(a.last_production_deploy.at)}{a.last_production_deploy.version ? ` (${a.last_production_deploy.version})` : ''}</span>
                  : <span style={dim}>Never</span>}
              </td>
              <td style={{ ...cell, whiteSpace: 'nowrap' }}>
                <a className="btn btn-sm btn-dim" href={`${appUrl(a.slug)}&tab=overview`}>
                  {a.state === 'orphaned' ? 'Assign an owner' : 'Hand over'}
                </a>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
