import type { UserUsageRow } from './llmTypes'
import { TableScroll } from '../TableScroll'

// LLM gateway usage per AppCrane user, over the same period as the table above.
// A call is attributed when the app passed on the signed X-AppCrane-* identity
// headers of the user it was made for; the rest form one unattributed row.
// Tracking only: the app holds its identity secret, so attribution is as
// trustworthy as the app.

const fmt = (n: number | null | undefined) => (n == null ? '—' : n.toLocaleString())
const usd = (n: number | null | undefined) => (n == null ? '—' : `$${n.toFixed(n < 1 ? 4 : 2)}`)

function who(u: UserUsageRow) {
  if (u.unattributed) return <span style={{ color: 'var(--dim)' }}>Unattributed (no user passed on)</span>
  if (!u.user_name && !u.user_email) return <span className="am-mono">user #{u.user_id}</span>
  return <>{u.user_name || u.user_email}{u.user_name && u.user_email && <span style={{ color: 'var(--dim)' }}> · {u.user_email}</span>}</>
}

export function LlmUserUsageTable({ users }: { users: UserUsageRow[] }) {
  if (users.length === 0) return null
  return (
    <div style={{ marginTop: 12 }}>
      <h5 style={{ margin: '6px 0' }}>By user</h5>
      <TableScroll><table>
        <thead>
          <tr><th>User</th><th>Requests</th><th>Failed</th><th>Input tokens</th><th>Output tokens</th><th>Est. cost</th></tr>
        </thead>
        <tbody>
          {users.map(u => (
            <tr key={u.user_id ?? 'unattributed'}>
              <td>{who(u)}</td>
              <td>{fmt(u.requests)}</td>
              <td>{u.failed ? `${fmt(u.failed)}${u.refused ? ` (${fmt(u.refused)} refused)` : ''}` : '0'}</td>
              <td>{fmt(u.input_tokens)}</td>
              <td>{fmt(u.output_tokens)}</td>
              <td>{usd(u.cost_usd)}</td>
            </tr>
          ))}
        </tbody>
      </table></TableScroll>
    </div>
  )
}
