import { useState } from 'react'
import { adminApi } from '../../adminApi'

interface Described { effective: number; min: number; max: number }

/** The platform setting owner_dormant_after_days (a protected setting). */
export function DormantWindowSetting({ days, onSaved }: { days: number; onSaved: () => void }) {
  const [value, setValue] = useState(String(days))
  const [msg, setMsg] = useState<{ text: string; ok: boolean } | null>(null)
  const [busy, setBusy] = useState(false)

  async function save() {
    setBusy(true)
    setMsg(null)
    try {
      const r = await adminApi.put<Described>('/api/settings/protected/owner_dormant_after_days', { value: Number(value) })
      setValue(String(r.effective))
      setMsg({ text: `Saved: ${r.effective} days.`, ok: true })
      onSaved()
    } catch (e) {
      setMsg({ text: (e as Error).message, ok: false })
    } finally {
      setBusy(false)
    }
  }

  return (
    <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', fontSize: '.85rem' }}>
      <label htmlFor="dormant-days">Flag an app when none of its owners has acted on it for</label>
      <input id="dormant-days" className="am-input" style={{ width: 80 }} type="number" min={14} max={730}
        value={value} onChange={e => setValue(e.target.value)} />
      <span>days (14 to 730)</span>
      <button className="btn btn-sm btn-dim" disabled={busy || value === String(days)} onClick={save}>Save</button>
      {msg && <span style={{ color: msg.ok ? 'var(--green)' : 'var(--red)' }}>{msg.text}</span>}
    </div>
  )
}
