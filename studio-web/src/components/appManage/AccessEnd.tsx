import { useState } from 'react'
import { adminApi } from '../../adminApi'
import { dayFromNow, dayOf, endOfDay, showDay } from '../../utils/endDate'
import { errText } from './format'

/** One member's end date: shown as text, a date field after a click (PUT /api/apps/:slug/access-end). */
export function AccessEnd({ slug, userId, name, guest, value, onSaved, onError }: {
  slug: string; userId: number; name: string; guest: boolean; value: string | null
  onSaved: (at: string | null) => void; onError: (text: string) => void
}) {
  const [edit, setEdit] = useState(false)
  const [day, setDay] = useState('')
  const [busy, setBusy] = useState(false)

  async function save(at: string | null) {
    setBusy(true)
    try {
      const r = await adminApi.put<{ access_ends_at: string | null }>(`/api/apps/${slug}/access-end`, { user_id: userId, ends_at: at })
      onSaved(r.access_ends_at); setEdit(false)
    } catch (e) { onError(errText(e)) }
    setBusy(false)
  }

  if (!edit) {
    const soon = value && dayOf(value) <= dayFromNow(3)
    return (
      <button className="am2-end" onClick={() => { setDay(dayOf(value) || dayFromNow(30)); setEdit(true) }}
        aria-label={value ? `Access of ${name} ends ${showDay(value)}. Change` : `Set an end date for ${name}`} style={soon ? { color: 'var(--yellow)' } : undefined}>
        {value ? showDay(value) : 'No end'}
      </button>
    )
  }
  return (
    <span className="am2-row">
      <input className="am2-input" type="date" autoFocus min={dayFromNow(0)} max={dayFromNow(guest ? 366 : 1100)} value={day} onChange={e => setDay(e.target.value)} aria-label={`Access of ${name} ends on`} />
      <button className="btn btn-xs btn-accent" disabled={busy || !day} onClick={() => save(endOfDay(day))}>Save</button>
      {value && !guest && <button className="btn btn-xs" disabled={busy} onClick={() => save(null)}>No end</button>}
      <button className="btn btn-xs" disabled={busy} onClick={() => setEdit(false)}>Cancel</button>
    </span>
  )
}
