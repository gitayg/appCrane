import { useCallback, useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { serverDate } from '../../utils/serverDate'
import { confirmAndDeleteApp } from './deleteApp'

interface Check {
  status: 'open' | 'kept' | 'not_needed'
  quiet_since: string
  answered_at: string | null
  answered_by: string | null
  note: string | null
  opened_since: string | null
  can_delete: boolean
}

const day = (s: string) => serverDate(s).toLocaleDateString(undefined, { day: 'numeric', month: 'long', year: 'numeric' })

/**
 * "Still need this app?" (/api/apps/:slug/need-check): shown while AppCrane asks,
 * and after "No longer needed" until the app is deleted or kept. Answering never
 * stops or deletes the app.
 */
export function NeedCheckCard({ slug, name, reload, onMsg }: { slug: string; name: string; reload: number; onMsg: (m: { text: string; ok: boolean }) => void }) {
  const [check, setCheck] = useState<Check | null>(null)
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)
  const url = `/api/apps/${encodeURIComponent(slug)}/need-check`

  const load = useCallback(() => {
    adminApi.get<{ check: Check | null }>(url).then(r => setCheck(r.check)).catch(() => setCheck(null))
  }, [url])
  useEffect(() => { load() }, [load, reload])

  if (!check || check.status === 'kept') return null
  const open = check.status === 'open'

  async function run(fn: () => Promise<void>) {
    setBusy(true)
    try { await fn() } catch (e) { onMsg({ text: (e as Error).message, ok: false }) } finally { setBusy(false) }
  }
  const answer = (a: 'keep' | 'not_needed') => run(async () => {
    const r = await adminApi.post<{ check: Check | null }>(url, { answer: a, note: note.trim() || undefined })
    setCheck(r.check)
    setNote('')
    onMsg({ text: a === 'keep' ? 'Kept. AppCrane will not ask again for 6 months.' : 'Saved. The app keeps running until somebody deletes it.', ok: true })
  })

  return (
    <section className="am-card" style={{ marginBottom: 14, borderColor: 'var(--yellow)' }} aria-label="Still need this app?">
      <h3 style={{ marginBottom: 6 }}>{open ? 'Do you still need this app?' : 'This app is marked as no longer needed'}</h3>
      <p style={{ margin: '0 0 10px' }}>
        {open
          ? `Nobody has used it since ${day(check.quiet_since)}. Whatever you answer, nothing is stopped or deleted.`
          : `${check.answered_by || 'An owner'} said so on ${check.answered_at ? day(check.answered_at) : ''}. It keeps running until somebody deletes it.`}
        {check.note && <><br />Note: {check.note}</>}
        {check.opened_since && <><br /><strong>Somebody has opened it since, on {day(check.opened_since)}.</strong></>}
      </p>
      {open && (
        <label style={{ display: 'block', fontSize: '.85rem', marginBottom: 10, maxWidth: 460 }}>
          Note (optional)
          <input className="input" style={{ display: 'block', width: '100%', marginTop: 4 }} maxLength={300} value={note} disabled={busy}
            placeholder="For example: used once a year for the audit" onChange={e => setNote(e.target.value)} />
        </label>
      )}
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        <button className="btn btn-sm" disabled={busy} onClick={() => answer('keep')}>Keep it</button>
        {open && <button className="btn btn-sm" disabled={busy} onClick={() => answer('not_needed')}>No longer needed</button>}
        {!open && check.can_delete && <button className="btn btn-sm btn-danger" disabled={busy} onClick={() => run(() => confirmAndDeleteApp(slug, name))}>Delete app…</button>}
      </div>
    </section>
  )
}
