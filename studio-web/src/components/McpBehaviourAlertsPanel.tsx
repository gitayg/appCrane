import { useCallback, useEffect, useState } from 'react'
import { adminApi } from '../adminApi'
import { TableScroll } from './TableScroll'

// Settings -> Security (platform admin): MCP behaviour alerts (v2.193.0).
// GET /api/behaviour-alerts, POST /api/behaviour-alerts/:id/ack; the
// thresholds are protected settings (PUT /api/settings/protected/:key).
// Alerting only: nothing here blocks a call.

interface Rule { id: string; label: string; severity: string; about: string }
interface Setting { key: string; value: string | null; effective: number | boolean; kind: 'switch' | 'integer'; default: number | boolean; min?: number; max?: number }
interface Alert {
  id: number; rule: string; severity: string; summary: string; count: number
  credential_kind: string; credential_label: string | null; credential_key: string
  owner_name: string | null; owner_username: string | null
  first_at: string; last_at: string; acked_at: string | null; acked_by_name: string | null
  evidence: Record<string, unknown>
}
interface Overview { blocking: boolean; note: string; rules: Rule[]; settings: Setting[]; open: number; alerts: Alert[] }

const SETTING_LABELS: Record<string, string> = {
  mcp_alerts_enabled: 'Watch MCP calls and raise alerts',
  mcp_alert_burst_floor: 'Burst: alert above this many calls in one minute',
  mcp_alert_burst_multiplier: 'Burst: and above this many times the credential\'s usual rate',
  mcp_alert_exfil_minutes: 'Secret read then data out: within this many minutes',
  mcp_alert_denials_count: 'Refusal storm: this many refusals',
  mcp_alert_denials_minutes: 'Refusal storm: within this many minutes',
}
const KIND_WORDS: Record<string, string> = {
  mcp_key: 'MCP key', oauth: 'OAuth connection', api_key: 'API key', crew_token: 'Crew agent', session: 'session',
}

const dim = { color: 'var(--dim)', fontSize: '.78rem' } as const
const cell = { padding: '4px 12px 4px 0', verticalAlign: 'top' } as const
const when = (s: string | null) => (s ? new Date(s.includes('T') ? s : s.replace(' ', 'T') + 'Z').toLocaleString() : '')
const sevColor = (s: string) => (s === 'critical' ? 'var(--red)' : 'var(--amber, #b7791f)')

export function McpBehaviourAlertsPanel() {
  const [data, setData] = useState<Overview | null>(null)
  const [status, setStatus] = useState<'open' | 'all'>('open')
  const [form, setForm] = useState<Record<string, string | boolean>>({})
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)

  const load = useCallback(() => {
    adminApi.get<Overview>(`/api/behaviour-alerts?status=${status}`).then((d) => {
      setData(d)
      setForm(Object.fromEntries(d.settings.map((s) => [s.key, typeof s.effective === 'boolean' ? s.effective : String(s.effective)])))
    }).catch((e) => setMsg({ ok: false, text: (e as Error).message }))
  }, [status])
  useEffect(load, [load])

  async function act(fn: () => Promise<unknown>, ok: string) {
    setBusy(true)
    setMsg(null)
    try {
      await fn()
      setMsg({ ok: true, text: ok })
      load()
    } catch (e) {
      setMsg({ ok: false, text: (e as Error).message })
    } finally {
      setBusy(false)
    }
  }

  async function saveSettings() {
    if (!data) return
    const changed = data.settings.filter((s) => {
      const v = form[s.key]
      return s.kind === 'switch' ? v !== s.effective : Number(v) !== s.effective
    })
    await act(async () => {
      for (const s of changed) {
        await adminApi.put(`/api/settings/protected/${s.key}`, { value: s.kind === 'switch' ? form[s.key] === true : Number(form[s.key]) })
      }
    }, changed.length ? 'Saved.' : 'Nothing changed.')
  }

  if (!data) return msg ? <div className="setting-card"><h3>MCP behaviour alerts</h3><p style={{ color: 'var(--red)' }}>{msg.text}</p></div> : null
  const ruleLabel = Object.fromEntries(data.rules.map((r) => [r.id, r.label]))

  return (
    <div className="setting-card">
      <h3>MCP behaviour alerts {data.open > 0 && <span style={{ color: 'var(--red)', fontSize: '.85rem' }}>({data.open} open)</span>}</h3>
      <p style={{ ...dim, margin: '4px 0 12px' }}>
        Watches each MCP key, OAuth connection, API key and Crew agent token on the MCP endpoints. An alert is e-mailed to the
        platform admins and the credential's owner and recorded as an mcp.alert event (SIEM streaming carries it); repeats of a
        rule for one credential within the hour are counted on the same alert. Alerting only: no call is refused or slowed.
      </p>
      <ul style={{ ...dim, margin: '0 0 12px', paddingLeft: 18 }}>
        {data.rules.map((r) => <li key={r.id}><strong>{r.label}</strong>: {r.about}</li>)}
      </ul>

      <div style={{ display: 'flex', gap: 8, alignItems: 'center', margin: '0 0 6px' }}>
        <h4 style={{ margin: 0 }}>Alerts</h4>
        <select className="am-input" value={status} onChange={(e) => setStatus(e.target.value as 'open' | 'all')}>
          <option value="open">Open</option>
          <option value="all">All</option>
        </select>
      </div>
      {data.alerts.length === 0 ? <p style={dim}>None.</p> : (
        <div style={{ maxHeight: 360, overflowY: 'auto' }}>
          <TableScroll><table style={{ fontSize: '.8rem', borderCollapse: 'collapse' }}>
            <tbody>
              {data.alerts.map((a) => (
                <tr key={a.id}>
                  <td style={{ ...cell, whiteSpace: 'nowrap' }}>{when(a.first_at)}{a.count > 1 && <div style={dim}>x{a.count}, last {when(a.last_at)}</div>}</td>
                  <td style={{ ...cell, color: sevColor(a.severity), whiteSpace: 'nowrap' }}>{ruleLabel[a.rule] || a.rule}</td>
                  <td style={cell}>
                    {a.summary}
                    <div style={dim}>
                      {KIND_WORDS[a.credential_kind] || a.credential_kind} {a.credential_label ? `"${a.credential_label}"` : a.credential_key}
                      {(a.owner_name || a.owner_username) && <> of {a.owner_name || a.owner_username}</>}
                    </div>
                    <details><summary style={dim}>Evidence</summary><pre style={{ ...dim, whiteSpace: 'pre-wrap', margin: 0 }}>{JSON.stringify(a.evidence, null, 2)}</pre></details>
                  </td>
                  <td style={cell}>
                    {a.acked_at
                      ? <span style={dim}>acknowledged {when(a.acked_at)}{a.acked_by_name ? ` by ${a.acked_by_name}` : ''}</span>
                      : <button className="btn btn-sm" disabled={busy} onClick={() => act(() => adminApi.post(`/api/behaviour-alerts/${a.id}/ack`), 'Acknowledged.')}>Acknowledge</button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table></TableScroll>
        </div>
      )}

      <h4 style={{ margin: '12px 0 4px' }}>Thresholds</h4>
      <div style={{ display: 'grid', gap: 6 }}>
        {data.settings.map((s) => (
          <label key={s.key} style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            {s.kind === 'switch' ? (
              <input type="checkbox" checked={form[s.key] === true} onChange={(e) => setForm((p) => ({ ...p, [s.key]: e.target.checked }))} />
            ) : (
              <input className="editable" type="number" min={s.min} max={s.max} style={{ width: 90 }}
                value={String(form[s.key] ?? '')} onChange={(e) => setForm((p) => ({ ...p, [s.key]: e.target.value }))} />
            )}
            {SETTING_LABELS[s.key] || s.key}
            {s.kind === 'integer' && <span style={dim}>(default {String(s.default)}, {s.min} to {s.max})</span>}
          </label>
        ))}
      </div>
      <p style={{ ...dim, margin: '8px 0' }}>Turning alerts off, raising a count or shortening a window asks you to confirm it's you.</p>
      <button className="btn btn-primary" disabled={busy} onClick={saveSettings}>Save</button>
      {msg && <span style={{ marginLeft: 10, color: msg.ok ? 'var(--green)' : 'var(--red)', fontSize: '.85rem' }}>{msg.text}</span>}
    </div>
  )
}
