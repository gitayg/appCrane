import { useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { memory, monthName, size, usd, type CostRow } from '../../lib/costs'
import { TableScroll } from '../TableScroll'
import type { ManageCtx } from './types'

type Month = CostRow & { month: string; running: boolean }

/** What this app cost per month (/api/apps/:slug/costs). Owner and platform admins only. */
export function CostCard({ ctx }: { ctx: ManageCtx }) {
  const [months, setMonths] = useState<Month[]>([])
  useEffect(() => {
    let on = true
    adminApi.get<{ months: Month[] }>(`/api/apps/${encodeURIComponent(ctx.slug)}/costs`).then(r => { if (on) setMonths(r.months) }).catch(() => {})
    return () => { on = false }
  }, [ctx.slug, ctx.reload])
  const m = months[0]
  if (!m) return null
  const hosting = months.some(x => x.hosting_usd !== null)
  return (
    <section className="am-card" aria-label="Cost">
      <h3 style={{ marginBottom: 6 }}>Cost in {monthName(m.month)} so far</h3>
      <dl className="uptime-nums">
        <div><dt>AI in the app</dt><dd>{usd(m.ai_app_usd)}</dd></div>
        <div><dt>Building with AI</dt><dd>{usd(m.ai_build_usd)}</dd></div>
        {hosting ? <div><dt>Share of the server</dt><dd>{usd(m.hosting_usd)}</dd></div> : <div><dt>Memory, average</dt><dd>{memory(m.mem_avg_mb)}</dd></div>}
        {hosting ? <div><dt>Total</dt><dd>{usd(m.total_usd)}</dd></div> : <div><dt>Disk</dt><dd>{size(m.disk_bytes)}</dd></div>}
      </dl>
      <p className="am2-small am2-dim" style={{ margin: 0 }}>AI amounts are estimates at list prices; with a Claude subscription nobody is billed for them.{hosting ? ` This app used ${memory(m.mem_avg_mb)} of memory on average and ${size(m.disk_bytes)} of disk.` : ''}{m.ai_unpriced > 0 ? ` ${m.ai_unpriced} AI requests used a model with no known price and are not counted.` : ''}</p>
      {months.length > 1 && (
        <details style={{ marginTop: 8 }}><summary className="am2-small">Earlier months</summary>
          <TableScroll><table className="am2-small" style={{ width: '100%', marginTop: 6 }}>
            <thead><tr style={{ textAlign: 'left' }}><th>Month</th><th>AI in the app</th><th>Building with AI</th>{hosting && <th>Server</th>}<th>Total</th></tr></thead>
            <tbody>{months.slice(1).map(x => <tr key={x.month}><td>{monthName(x.month)}</td><td>{usd(x.ai_app_usd)}</td><td>{usd(x.ai_build_usd)}</td>{hosting && <td>{usd(x.hosting_usd)}</td>}<td>{usd(x.total_usd)}</td></tr>)}</tbody>
          </table></TableScroll>
        </details>
      )}
    </section>
  )
}
