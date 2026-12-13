import { AppLink, CountApps, Marker, Section, To, age, tableWrap, when } from './parts'
import type { Patch } from './types'
import { runStatusLabel } from '../autoPatch/runStatus'

const RUN_ROWS: { key: string; label: string; level: 'ok' | 'warn' | 'bad' | 'none' }[] = [
  { key: 'applied', label: 'Applied to production', level: 'ok' },
  { key: 'applied_sandbox', label: 'Fixed in sandbox only (no production release)', level: 'ok' },
  { key: 'awaiting_approval', label: 'Waiting for production approval', level: 'warn' },
  { key: 'fallback', label: 'Handed back to a person', level: 'warn' },
  { key: 'rolled_back', label: 'Rolled back after a failed health check', level: 'bad' },
  { key: 'deferred', label: 'Deferred (cooldown)', level: 'none' },
  { key: 'running', label: 'Running', level: 'none' },
]

const STATUS_LEVEL: Record<string, 'ok' | 'warn' | 'bad'> = { applied: 'ok', applied_sandbox: 'ok', awaiting_approval: 'warn', fallback: 'warn', rolled_back: 'bad' }

export function PatchSection({ patch, days }: { patch: Patch; days: number }) {
  const adv = patch.open_advisories
  return (
    <Section id="patch" title="Patch status">
      <p className="settings-hint" style={{ marginTop: 0 }}>{patch.severity_note}</p>
      <div style={{ display: 'flex', gap: 14, flexWrap: 'wrap' }}>
        <div style={{ ...tableWrap, flex: '1 1 380px', minWidth: 0 }}>
          <table>
            <thead><tr><th>Latest scan</th>{patch.scans.by_env.map(e => <th key={e.env} style={{ textTransform: 'capitalize' }}>{e.env}</th>)}</tr></thead>
            <tbody>
              <tr><td>Apps with findings</td>{patch.scans.by_env.map(e => <td key={e.env}><CountApps count={e.apps_with_findings} apps={e.apps} tab="security" /></td>)}</tr>
              <tr><td>Vulnerable packages</td>{patch.scans.by_env.map(e => <td key={e.env}>{e.findings > 0 ? <Marker level="warn">{e.findings}</Marker> : 0}</td>)}</tr>
              <tr><td>Advisories</td>{patch.scans.by_env.map(e => <td key={e.env}>{e.advisories}</td>)}</tr>
              <tr><td>Fix published</td>{patch.scans.by_env.map(e => <td key={e.env}>{e.fixable}</td>)}</tr>
              <tr><td>No fix yet</td>{patch.scans.by_env.map(e => <td key={e.env}>{e.no_fix}</td>)}</tr>
              <tr><td>Scan errors</td>{patch.scans.by_env.map(e => <td key={e.env}>{e.errors > 0 ? <Marker level="bad">{e.errors}</Marker> : 0}</td>)}</tr>
              <tr>
                <td>Never scanned</td>
                <td colSpan={patch.scans.by_env.length}><CountApps count={patch.scans.never_scanned} apps={patch.scans.never_scanned_apps} tab="security" /></td>
              </tr>
            </tbody>
          </table>
        </div>
        <div style={{ ...tableWrap, flex: '1 1 380px', minWidth: 0 }}>
          <table>
            <thead><tr><th>Auto-patch, last {days} days</th><th>Dependency</th><th>Runtime</th></tr></thead>
            <tbody>
              {RUN_ROWS.map(r => {
                const c = patch.runs.counts[r.key] || { dependency: 0, runtime: 0, total: 0 }
                return (
                  <tr key={r.key}>
                    <td>{c.total > 0 && r.level !== 'none' ? <Marker level={r.level}>{r.label}</Marker> : r.label}</td>
                    <td><a href="#patch-runs">{c.dependency}</a></td>
                    <td><a href="#patch-runs">{c.runtime}</a></td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      </div>

      <h3 style={{ margin: '8px 0' }}>Oldest open advisories ({adv.count} open in {adv.apps} app{adv.apps === 1 ? '' : 's'})</h3>
      {adv.oldest.length === 0
        ? <p style={{ color: 'var(--dim)' }}>No open advisory.</p>
        : (
          <div style={tableWrap}>
            <table>
              <thead><tr><th>App</th><th>Package</th><th>Advisory</th><th>Open for</th></tr></thead>
              <tbody>
                {adv.oldest.map(a => (
                  <tr key={`${a.app.slug}-${a.package}-${a.advisory}`}>
                    <td><AppLink app={a.app} tab="security" /></td>
                    <td>{a.package} <span style={{ color: 'var(--dim)' }}>({a.ecosystem})</span></td>
                    <td>{a.advisory}</td>
                    <td><Marker level={(a.age_days ?? 0) > 30 ? 'bad' : (a.age_days ?? 0) > 7 ? 'warn' : 'none'}>{age(a.age_days)}</Marker></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

      <h3 id="patch-runs" style={{ margin: '8px 0', scrollMarginTop: 16 }}>Recent auto-patch outcomes</h3>
      {patch.runs.recent.length === 0
        ? <p style={{ color: 'var(--dim)' }}>No auto-patch outcome in the last {days} days.</p>
        : (
          <div style={tableWrap}>
            <table>
              <thead><tr><th>Started</th><th>App</th><th>What</th><th>Outcome</th></tr></thead>
              <tbody>
                {patch.runs.recent.map(r => (
                  <tr key={`${r.kind}-${r.id}`}>
                    <td style={{ whiteSpace: 'nowrap' }}>{when(r.started_at)}</td>
                    <td><AppLink app={r.app} tab="security" /></td>
                    <td>
                      {r.kind === 'runtime' ? 'Runtime' : 'Package'} {r.subject}
                      {r.from_version || r.to_version ? ` ${r.from_version || '?'} to ${r.to_version || '?'}` : ''}
                      <div style={{ color: 'var(--dim)', fontSize: '.8rem' }}>{r.advisory}</div>
                    </td>
                    <td>
                      <To href={r.link}><Marker level={STATUS_LEVEL[r.status] || 'none'}>{runStatusLabel(r.status)}</Marker></To>
                      {r.reason && <div style={{ color: 'var(--dim)', fontSize: '.8rem' }}>{r.reason}</div>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
    </Section>
  )
}
