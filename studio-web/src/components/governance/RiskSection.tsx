import type { ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { AppLink, CountApps, Marker, Section, tableWrap, type Level } from './parts'
import type { CountRow, Risk } from './types'

const AI_LEVEL: Record<string, Level> = { annex_iii: 'bad', decisions_about_people: 'warn', not_answered: 'warn' }
const DATA_LEVEL: Record<string, Level> = { restricted: 'bad', confidential: 'warn' }
// For these controls more apps is worse; for the rest more apps is better.
const BAD_WHEN_PRESENT = new Set(['no_sign_in', 'open_to_all', 'undeclared_ai', 'no_owner'])

function ClassTable({ title, rows, levels, foot }: { title: string; rows: CountRow[]; levels: Record<string, Level>; foot?: ReactNode }) {
  return (
    <div style={{ ...tableWrap, flex: '1 1 260px', minWidth: 0 }}>
      <table>
        <thead><tr><th>{title}</th><th style={{ width: 110 }}>Apps</th></tr></thead>
        <tbody>
          {rows.map(r => (
            <tr key={r.key}>
              <td>{levels[r.key] && r.count > 0 ? <Marker level={levels[r.key]}>{r.label}</Marker> : r.label}</td>
              <td><CountApps count={r.count} apps={r.apps} tab="security" /></td>
            </tr>
          ))}
        </tbody>
      </table>
      {foot && <div style={{ fontSize: '.8rem', marginTop: 4 }}>{foot}</div>}
    </div>
  )
}

export function RiskSection({ risk }: { risk: Risk }) {
  return (
    <Section id="risk" title="Apps by risk class">
      <div style={{ display: 'flex', gap: 14, flexWrap: 'wrap' }}>
        <ClassTable title="EU AI Act use" rows={risk.ai_act} levels={AI_LEVEL} foot={<Link to="/intake">AI inventory and intake</Link>} />
        <ClassTable title="Data classification" rows={risk.data_classification} levels={DATA_LEVEL} foot={<Link to="/intake">Intake queue</Link>} />
        <div style={{ ...tableWrap, flex: '1 1 320px', minWidth: 0 }}>
          <table>
            <thead><tr><th>Exposure and controls</th><th style={{ width: 110 }}>Apps</th></tr></thead>
            <tbody>
              {risk.controls.map(c => {
                if (c.pro_required) {
                  return (
                    <tr key={c.key} data-testid="requires-pro">
                      <td><Marker level="none">{c.label}</Marker></td>
                      <td style={{ fontSize: '.8rem', color: 'var(--dim)' }}>Requires AppCrane Pro</td>
                    </tr>
                  )
                }
                const bad = BAD_WHEN_PRESENT.has(c.key) ? c.count > 0 : c.count < c.of
                return (
                  <tr key={c.key}>
                    <td><Marker level={c.of === 0 ? 'none' : bad ? 'warn' : 'ok'}>{c.label}</Marker></td>
                    <td><CountApps count={c.count} of={c.of} apps={c.apps} tab="security" /></td>
                  </tr>
                )
              })}
            </tbody>
          </table>
          <div style={{ fontSize: '.8rem', marginTop: 4, color: 'var(--dim)' }}>
            Platform egress: {risk.platform.egress_mode ?? 'requires AppCrane Pro'}. Image trust: {risk.platform.image_trust_mode}.
          </div>
        </div>
      </div>

      <h3 style={{ margin: '8px 0' }}>Riskiest apps</h3>
      <p className="settings-hint" style={{ marginTop: 0 }}>
        Ranked by the risk signals each app carries, weighted (AI Act high risk and restricted data count 3, most others 2 or 1).
        Every signal counted is listed. {risk.apps_with_signals} of {risk.apps_total} apps carry at least one.
      </p>
      {risk.riskiest.length === 0
        ? <p style={{ color: 'var(--dim)' }}>No app carries a risk signal.</p>
        : (
          <div style={tableWrap}>
            <table>
              <thead><tr><th>App</th><th style={{ width: 70 }}>Score</th><th>Signals</th></tr></thead>
              <tbody>
                {risk.riskiest.map(a => (
                  <tr key={a.slug}>
                    <td><AppLink app={a} tab="security" /></td>
                    <td>{a.score}</td>
                    <td style={{ fontSize: '.8rem' }}>
                      {a.signals.map(s => (
                        <span key={s.key} style={{ display: 'inline-block', marginRight: 10 }}>
                          <Marker level={s.weight >= 3 ? 'bad' : s.weight === 2 ? 'warn' : 'none'}>{s.label}</Marker>
                        </span>
                      ))}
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
