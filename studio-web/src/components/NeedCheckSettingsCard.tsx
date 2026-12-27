import { useCallback, useEffect, useState } from 'react'
import { adminApi } from '../adminApi'

interface Resp { settings: { enabled: boolean; days: number }; limits: { days: [number, number] } }

/** Platform admins: whether and when AppCrane asks owners about apps nobody uses (/api/need-check/settings). */
export function NeedCheckSettingsCard() {
  const [data, setData] = useState<Resp | null>(null)
  const [days, setDays] = useState('')
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState<{ text: string; ok: boolean } | null>(null)

  const take = (r: Resp) => { setData(r); setDays(String(r.settings.days)) }
  const load = useCallback(() => { adminApi.get<Resp>('/api/need-check/settings').then(take).catch(() => setData(null)) }, [])
  useEffect(() => { load() }, [load])
  if (!data) return null

  async function save(body: { enabled?: boolean; days?: number }) {
    setBusy(true)
    setMsg(null)
    try {
      take(await adminApi.put<Resp>('/api/need-check/settings', body))
      setMsg({ text: 'Saved', ok: true })
    } catch (e) {
      setMsg({ text: (e as Error).message, ok: false })
    } finally {
      setBusy(false)
    }
  }

  const [min, max] = data.limits.days
  return (
    <>
      <h2 className="am-h2">Still need this app?</h2>
      <div className="am-card">
        <div style={{ color: 'var(--dim)', fontSize: '.8rem', marginBottom: 8 }}>
          When nobody has used an app for this many days, AppCrane e-mails its owners once and asks whether they still need it,
          with one reminder after two weeks. Answers, and apps whose owners do not answer, show up under Needs attention.
          Nothing is stopped or deleted. Apps with scheduled jobs, with tools that agents can call, or whose visits AppCrane cannot see are never asked about.
        </div>
        <div style={{ display: 'flex', gap: 12, alignItems: 'flex-end', flexWrap: 'wrap' }}>
          <label style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
            <input type="checkbox" checked={data.settings.enabled} disabled={busy} onChange={e => save({ enabled: e.target.checked })} />
            Ask owners
          </label>
          <label>Days without use ({min}-{max})
            <input className="am-input" inputMode="numeric" style={{ width: 120 }} value={days} disabled={!data.settings.enabled} onChange={e => setDays(e.target.value)} />
          </label>
          <button className="btn btn-sm" disabled={busy || !data.settings.enabled || days.trim() === ''} onClick={() => save({ days: Number(days) })}>Save</button>
        </div>
        {msg && <div style={{ marginTop: 6, fontSize: '.8rem', color: msg.ok ? 'var(--green)' : 'var(--red)' }}>{msg.text}</div>}
      </div>
    </>
  )
}
