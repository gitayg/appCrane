import { useEffect, useState } from 'react'
import { adminApi } from '../adminApi'

const dim = { color: 'var(--dim)', fontSize: '.82rem' }

interface Described { effective: number; min: number; max: number }

/** Settings → Security: apps_per_user_limit, the most apps one person may hold (0 = no limit). */
export function UserAppQuotaCard() {
  const [saved, setSaved] = useState<number | null>(null)
  const [value, setValue] = useState('')
  const [msg, setMsg] = useState<{ text: string; ok: boolean } | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    adminApi.get<Described>('/api/settings/protected/apps_per_user_limit')
      .then(r => { setSaved(r.effective); setValue(String(r.effective)) })
      .catch(e => setMsg({ text: String(e?.message || e), ok: false }))
  }, [])

  async function save() {
    setBusy(true)
    setMsg(null)
    try {
      const r = await adminApi.put<Described>('/api/settings/protected/apps_per_user_limit', { value: Number(value) })
      setSaved(r.effective)
      setValue(String(r.effective))
      setMsg({ text: r.effective === 0 ? 'Saved: no limit per person.' : `Saved: ${r.effective} apps per person.`, ok: true })
    } catch (e) {
      setMsg({ text: (e as Error).message, ok: false })
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="card">
      <h3>Apps per person</h3>
      <p style={{ ...dim, margin: '4px 0 10px' }}>
        The most apps one person may hold: the apps they created or own. Creating one more is refused until they
        delete one. Platform admins are not counted. 0 means no limit, the default. Use it on a server anyone can
        sign up to. Raising the number or setting 0 needs a recent sign-in.
      </p>
      <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', fontSize: '.85rem' }}>
        <label htmlFor="apps-per-user">At most</label>
        <input id="apps-per-user" className="am-input" style={{ width: 90 }} type="number" min={0} max={100000}
          value={value} onChange={e => setValue(e.target.value)} disabled={saved === null} />
        <span>apps per person (0 = no limit)</span>
        <button className="btn btn-sm btn-dim" disabled={busy || saved === null || value === String(saved)} onClick={save}>Save</button>
      </div>
      {msg && <p style={{ ...dim, color: msg.ok ? 'var(--green)' : 'var(--red)' }}>{msg.text}</p>}
    </div>
  )
}
