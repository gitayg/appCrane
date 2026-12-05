import { AppLink, Marker, Section, To, age, tableWrap } from './parts'
import type { Approvals } from './types'

export function ApprovalsSection({ approvals }: { approvals: Approvals }) {
  return (
    <Section id="approvals" title="Open approvals">
      <div style={tableWrap}>
        <table>
          <thead><tr><th>Waiting on a decision</th><th style={{ width: 90 }}>Open</th><th>Oldest first</th></tr></thead>
          <tbody>
            {approvals.kinds.map(k => (
              <tr key={k.key} id={`approvals-${k.key}`}>
                <td style={{ verticalAlign: 'top' }}>
                  {k.link ? <To href={k.link}>{k.label}</To> : k.label}
                  {k.overdue ? <div style={{ marginTop: 4 }}><Marker level="bad">{k.overdue} overdue</Marker></div> : null}
                </td>
                <td style={{ verticalAlign: 'top' }}>{k.count > 0 ? <Marker level="warn">{k.count}</Marker> : <span style={{ color: 'var(--dim)' }}>0</span>}</td>
                <td style={{ fontSize: '.8rem' }}>
                  {k.items.length === 0 && <span style={{ color: 'var(--dim)' }}>Nothing waiting</span>}
                  {k.items.map(i => (
                    <div key={i.id} style={{ marginBottom: 4 }}>
                      <To href={i.link}>{i.title}</To>
                      {i.app && <> for <AppLink app={i.app} /></>}
                      <span style={{ color: 'var(--dim)' }}> | {age(i.age_days)}{i.requested_by ? ` | ${i.requested_by}` : ''}</span>
                      {i.overdue && <> <Marker level="bad">overdue</Marker></>}
                      {i.detail && <div style={{ color: 'var(--dim)' }}>{i.detail}</div>}
                    </div>
                  ))}
                  {k.count > k.items.length && <div style={{ color: 'var(--dim)' }}>and {k.count - k.items.length} more{k.link ? <> on <To href={k.link}>its page</To></> : ''}</div>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Section>
  )
}
