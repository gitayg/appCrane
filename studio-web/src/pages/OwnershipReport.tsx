import { useCallback, useEffect, useMemo, useState } from 'react'
import { adminApi } from '../adminApi'
import { serverDate } from '../utils/serverDate'
import type { OwnershipReportData } from '../components/ownership/reportTypes'
import { OwnershipSummaryChips, type ReportFilter } from '../components/ownership/OwnershipSummaryChips'
import { OwnershipReportTable } from '../components/ownership/OwnershipReportTable'
import { DormantWindowSetting } from '../components/ownership/DormantWindowSetting'

/** /ownership: every app, who owns it, and whether its owners are still active. Platform admins. */
export function OwnershipReport() {
  const [data, setData] = useState<OwnershipReportData | null>(null)
  const [error, setError] = useState('')
  const [filter, setFilter] = useState<ReportFilter>('all')
  const [query, setQuery] = useState('')

  const load = useCallback(() => {
    adminApi.get<OwnershipReportData>('/api/admin/ownership-report')
      .then(d => { setData(d); setError('') })
      .catch(e => setError((e as { status?: number }).status === 403 ? 'Only platform admins can see the ownership report.' : (e as Error).message))
  }, [])
  useEffect(() => { load() }, [load])

  const rows = useMemo(() => {
    if (!data) return []
    const q = query.trim().toLowerCase()
    return data.apps.filter(a =>
      (filter === 'all' || (filter === 'single_owner' ? a.single_owner : a.state === filter)) &&
      (!q || [a.slug, a.name, ...a.owners.flatMap(o => [o.name, o.email])].some(v => v?.toLowerCase().includes(q))))
  }, [data, filter, query])

  async function downloadCsv() {
    try {
      const text = await adminApi.getText('/api/admin/ownership-report.csv')
      const url = URL.createObjectURL(new Blob([text], { type: 'text/csv' }))
      const a = document.createElement('a')
      a.href = url
      a.download = `ownership-report-${new Date().toISOString().slice(0, 10)}.csv`
      a.click()
      URL.revokeObjectURL(url)
    } catch (e) {
      setError((e as Error).message)
    }
  }

  return (
    <div className="container">
      <h2 style={{ marginTop: 0 }}>App ownership</h2>
      <p style={{ color: 'var(--dim)', fontSize: '.85rem', marginTop: 0 }}>
        Every app needs an owner who looks after it. An app is flagged when it has no active owner, or when none of
        its owners has made a change, deployed or run an agent on it for the number of days below. Signing in alone
        does not count. Platform admins get one e-mail when an app is flagged.
      </p>
      {error && <div className="am-card" style={{ color: 'var(--red)', marginBottom: 12 }}>{error}</div>}
      {data && (
        <>
          <div className="am-card" style={{ marginBottom: 12 }}>
            <DormantWindowSetting key={data.dormant_after_days} days={data.dormant_after_days} onSaved={load} />
          </div>
          <div className="am-card">
            <OwnershipSummaryChips summary={data.summary} filter={filter} onFilter={setFilter} />
            <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', marginBottom: 10 }}>
              <input className="am-input" style={{ maxWidth: 280 }} placeholder="Search apps or owners"
                aria-label="Search apps or owners" value={query} onChange={e => setQuery(e.target.value)} />
              <button className="btn btn-sm btn-dim" onClick={downloadCsv}>Download CSV</button>
              <span style={{ color: 'var(--dim)', fontSize: '.78rem' }}>
                {rows.length} of {data.apps.length} apps · as of {serverDate(data.generated_at).toLocaleString()}
              </span>
            </div>
            <OwnershipReportTable apps={rows} />
          </div>
        </>
      )}
      {!data && !error && <div style={{ color: 'var(--dim)' }}>Loading...</div>}
    </div>
  )
}
