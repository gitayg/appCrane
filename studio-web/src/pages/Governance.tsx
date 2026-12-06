import { useCallback, useEffect, useState } from 'react'
import { adminApi } from '../adminApi'
import { downloadExport } from '../components/accessReviews/types'
import type { Overview } from '../components/governance/types'
import { Tile, when } from '../components/governance/parts'
import { RiskSection } from '../components/governance/RiskSection'
import { ApprovalsSection } from '../components/governance/ApprovalsSection'
import { PatchSection } from '../components/governance/PatchSection'
import { ChangesSection } from '../components/governance/ChangesSection'
import { AttestationSection } from '../components/governance/AttestationSection'

// The dashboard has no global link colour; the browser default is unreadable on the dark theme.
const GOV_CSS = '.gov a:not(.stat) { color: var(--accent); } .gov a.stat:hover { border-color: var(--accent); } .gov details > summary { color: var(--accent); }'

function Tiles({ o }: { o: Overview }) {
  const annex = o.risk.ai_act.find(c => c.key === 'annex_iii')?.count ?? 0
  const reviews = o.approvals.kinds.find(k => k.key === 'access_reviews')
  const ch = o.production_changes
  const integ = o.audit_integrity
  const own = o.ownership
  return (
    <div className="grid">
      <Tile label="Apps" value={o.risk.apps_total} sub={`${o.risk.apps_with_signals} carry a risk signal`} href="#risk" />
      <Tile label="High-risk AI (Annex III)" value={annex} level={annex > 0 ? 'bad' : 'ok'} sub="EU AI Act classification" href="/intake" />
      <Tile label="Open approvals" value={o.approvals.total} level={o.approvals.total > 0 ? 'warn' : 'ok'}
        sub={o.approvals.oldest_age_days != null ? `oldest ${o.approvals.oldest_age_days} days` : 'nothing waiting'} href="#approvals" />
      <Tile label="Overdue access reviews" value={reviews?.overdue ?? 0} level={(reviews?.overdue ?? 0) > 0 ? 'bad' : 'ok'}
        sub={`${reviews?.count ?? 0} campaign(s) open`} href="/access-reviews/campaigns" />
      <Tile label="Open advisories" value={o.patch.open_advisories.count} level={o.patch.open_advisories.count > 0 ? 'warn' : 'ok'}
        sub={o.patch.open_advisories.oldest[0] ? `oldest ${o.patch.open_advisories.oldest[0].age_days} days` : 'none open'} href="#patch" />
      <Tile label={`Production changes (${o.window.days}d)`} value={ch.total}
        sub={`${ch.shown_by_actor.automatic} automatic, ${ch.shown_by_actor.agent} by agents`} href="#changes" />
      <Tile label="Audit integrity" value={integ.status === 'verified' ? 'Verified' : integ.status === 'problems' ? `${integ.problems} problem(s)` : 'Not verified'}
        level={integ.status === 'verified' ? 'ok' : integ.status === 'problems' ? 'bad' : 'warn'}
        sub={integ.last_verified_at ? `checked ${when(integ.last_verified_at)}` : 'no verification yet'} href={integ.link} />
      <Tile label="Apps without an owner" value={own.orphaned} level={own.orphaned > 0 ? 'bad' : 'ok'}
        sub={`${own.dormant} dormant, ${own.single_owner} with a single owner`} href={own.link} />
    </div>
  )
}

/** Platform admin: one screen for apps by risk class, open approvals, patch status and production changes. */
export function Governance() {
  const [o, setO] = useState<Overview | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const load = useCallback(() => {
    setBusy(true)
    adminApi.get<Overview>('/api/governance/overview')
      .then(r => { setO(r); setError('') })
      .catch(e => setError(e instanceof Error ? e.message : String(e)))
      .finally(() => setBusy(false))
  }, [])
  useEffect(() => { load() }, [load])

  const fail = (e: unknown) => setError(e instanceof Error ? e.message : String(e))

  return (
    <div className="container gov">
      <style>{GOV_CSS}</style>
      <div style={{ display: 'flex', alignItems: 'baseline', gap: 12, flexWrap: 'wrap', marginBottom: 6 }}>
        <h2 style={{ margin: 0 }}>Governance</h2>
        {o && <span style={{ color: 'var(--dim)', fontSize: '.85rem' }}>Generated {when(o.generated_at)}</span>}
        <div style={{ marginLeft: 'auto', display: 'flex', gap: 8 }}>
          <button className="btn" disabled={busy} onClick={load}>{busy ? 'Loading...' : 'Refresh'}</button>
          <button className="btn" onClick={() => downloadExport('/api/governance/export.json', 'governance.json').catch(fail)}>Download JSON</button>
        </div>
      </div>
      <p className="settings-hint" style={{ marginTop: 0 }}>
        Apps by risk class, open approvals, patch status and who changed what in production. Every number links to the page with the detail.
      </p>
      {error && <p style={{ color: 'var(--red)' }}>{error}</p>}
      {!o && !error && <p style={{ color: 'var(--dim)' }}>Loading...</p>}
      {o && (
        <>
          <Tiles o={o} />
          <RiskSection risk={o.risk} />
          <ApprovalsSection approvals={o.approvals} />
          <PatchSection patch={o.patch} days={o.window.days} />
          <ChangesSection
            changes={o.production_changes}
            integrity={o.audit_integrity}
            days={o.window.days}
            onCsv={() => downloadExport('/api/governance/production-changes.csv', 'production-changes.csv').catch(fail)}
          />
          <AttestationSection />
        </>
      )}
    </div>
  )
}
