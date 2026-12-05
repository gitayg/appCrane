import { useState } from 'react'
import { adminApi } from '../../adminApi'
import { relTime } from '../appManage/format'
import type { AppAuditStream } from './types'

// Backlog, lag, last success and the stuck state of one owner audit stream
// (health from GET /api/apps/:slug/audit-streams), plus the two alert
// thresholds, saved with the stream's current config so its destination and
// credential stay as they are.

const lagText = (sec: number) => sec < 60 ? `${sec}s` : sec < 3600 ? `${Math.floor(sec / 60)}m` : `${Math.floor(sec / 3600)}h ${Math.floor((sec % 3600) / 60)}m`

interface Props { stream: AppAuditStream; base: string; disabled: boolean; onSaved: (msg: { text: string; ok: boolean }) => void }

export function StreamHealthLine({ stream, base, disabled, onSaved }: Props) {
  const h = stream.health
  const [editing, setEditing] = useState(false)
  const [alertAfter, setAlertAfter] = useState(String(h?.alert_after_sec ?? 300))
  const [maxLag, setMaxLag] = useState(String(h?.max_lag_sec ?? 900))
  const [busy, setBusy] = useState(false)
  if (!h) return null

  async function save() {
    setBusy(true)
    try {
      await adminApi.put(`${base}/${stream.id}`, { config: { ...stream.config, alert_after_sec: Number(alertAfter), max_lag_sec: Number(maxLag) } })
      setEditing(false)
      onSaved({ text: 'Alert settings saved.', ok: true })
    } catch (e) {
      onSaved({ text: (e as Error).message, ok: false })
    } finally { setBusy(false) }
  }

  const dim = { color: 'var(--text-dim)' }
  return (
    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10, alignItems: 'center', fontSize: '.8rem', padding: '0 0 6px 12px' }}>
      {h.stuck && (
        <span className="badge" style={{ background: 'var(--red)', color: '#fff', padding: '1px 6px', borderRadius: 4 }}
          title={h.problem || undefined}>stuck{h.stuck_since ? ` since ${relTime(h.stuck_since)}` : ''}</span>
      )}
      <span style={dim}>Backlog: {h.events_behind}{h.events_behind_capped ? '+' : ''} event{h.events_behind === 1 ? '' : 's'}</span>
      <span style={dim}>Lag: {h.oldest_undelivered_at ? lagText(h.lag_seconds) : 'none'}</span>
      <span style={dim}>Last success: {h.last_success_at ? relTime(h.last_success_at) : 'never'}</span>
      {h.stuck && h.last_error && <span style={{ color: 'var(--red)' }}>Last error: {h.last_error}</span>}
      {!editing && <button className="btn btn-xs" disabled={disabled} onClick={() => setEditing(true)}
        title="When this stream counts as stuck">Alerts: {h.alert_after_sec}s failing / {h.max_lag_sec}s lag</button>}
      {editing && (
        <span style={{ display: 'inline-flex', gap: 6, alignItems: 'center' }}>
          <label>Failing for (s) <input type="number" min={0} max={86400} style={{ width: 80 }} value={alertAfter} onChange={e => setAlertAfter(e.target.value)} /></label>
          <label>Max lag (s) <input type="number" min={60} max={604800} style={{ width: 90 }} value={maxLag} onChange={e => setMaxLag(e.target.value)} /></label>
          <button className="btn btn-xs" disabled={busy} onClick={save}>{busy ? 'Saving...' : 'Save'}</button>
          <button className="btn btn-xs" onClick={() => setEditing(false)}>Cancel</button>
        </span>
      )}
    </div>
  )
}
