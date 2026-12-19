import { useCallback, useEffect, useState } from 'react'
import { adminApi } from '../adminApi'
import { sessionFetch } from '../sessionExpiry'

// Platform admins: idle reclaim, the platform default of inactive_days
// (/api/sleep/defaults). An environment with no visitors for this many days is
// stopped until the next visit starts it again; 0 turns it off. Apps can
// override it on their Sleep card.

interface Defaults { inactive_days: number }
interface Resp { defaults: Defaults; limits: { inactive_days: [number, number] } }

export function IdleReclaimSettingsCard() {
  const [data, setData] = useState<Resp | null>(null)
  const [hidden, setHidden] = useState(false)
  const [days, setDays] = useState('')
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState<{ text: string; ok: boolean } | null>(null)

  const load = useCallback(async () => {
    try {
      const r = await sessionFetch('/api/sleep/defaults', { headers: adminApi.authHeaders() })
      if (r.status === 401 || r.status === 403) { setHidden(true); return }
      const body = await r.json().catch(() => ({})) as Resp
      if (!r.ok) { setMsg({ text: `HTTP ${r.status}`, ok: false }); return }
      setData(body)
      setDays(String(body.defaults.inactive_days))
    } catch (e) {
      setMsg({ text: (e as Error).message, ok: false })
    }
  }, [])

  useEffect(() => { void load() }, [load])
  if (hidden) return null

  async function save() {
    setBusy(true)
    setMsg(null)
    try {
      await adminApi.put('/api/sleep/defaults', { inactive_days: Number(days) })
      setMsg({ text: 'Saved', ok: true })
      void load()
    } catch (e) {
      setMsg({ text: (e as Error).message, ok: false })
    } finally {
      setBusy(false)
    }
  }

  const lim = data?.limits.inactive_days
  return (
    <>
      <h2 className="am-h2">Idle reclaim</h2>
      <div className="am-card">
        <div style={{ color: 'var(--dim)', fontSize: '.8rem', marginBottom: 8 }}>
          An app environment, production included, that nobody visits for this many days is stopped to free memory. A visit is a
          request through the app's URL; deploys do not restart the count. The next visit starts it again, and the app's
          owners see a note on the app. Nobody is e-mailed. Environments AppCrane cannot fully see (headless apps, auth-bypass paths,
          raw TCP ports, production on a custom domain without AppCrane sign-in, production with cron jobs) are never stopped.
          Apps can set their own value on their Sleep card.
        </div>
        {!data ? 'Loading...' : (
          <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end', flexWrap: 'wrap' }}>
            <label>Stop apps with no visitors after N days ({lim![0]}-{lim![1]}, 0 = off)
              <input className="am-input" inputMode="numeric" style={{ width: 120 }} value={days} onChange={e => setDays(e.target.value)} />
            </label>
            <button className="btn btn-sm" disabled={busy || days.trim() === ''} onClick={save}>Save</button>
            <span style={{ fontSize: '.8rem', color: 'var(--dim)' }}>
              In effect: {data.defaults.inactive_days ? `${data.defaults.inactive_days} days` : 'off'}
            </span>
          </div>
        )}
        {msg && <div style={{ marginTop: 6, fontSize: '.8rem', color: msg.ok ? 'var(--green)' : 'var(--red)' }}>{msg.text}</div>}
      </div>
    </>
  )
}
