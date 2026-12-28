import { useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { setVisibleInterval } from '../../utils/visibleInterval'

interface Message { id: number; body: string; from_name: string | null }
const seenKey = (slug: string) => `cc_app_message_${slug}`

/** The owner's message to people who use the app, above the app until they close it (/api/apps/:slug/message). */
export function AppMessageBar({ slug, active }: { slug: string; active: boolean }) {
  const [m, setM] = useState<Message | null>(null)
  useEffect(() => {
    if (!active) return
    let on = true
    const load = () => adminApi.get<{ message: Message | null }>(`/api/apps/${encodeURIComponent(slug)}/message`).then(r => {
      if (!on) return
      let seen = ''
      try { seen = localStorage.getItem(seenKey(slug)) || '' } catch { /* private mode */ }
      setM(r.message && String(r.message.id) !== seen ? r.message : null)
    }).catch(() => {})
    void load()
    const stop = setVisibleInterval(load, 5 * 60_000)
    return () => { on = false; stop() }
  }, [slug, active])
  if (!m) return null
  return (
    <div className="app-message-bar" role="status">
      <span>{m.body}{m.from_name && <small> {m.from_name}</small>}</span>
      <button className="btn btn-xs" aria-label="Close this message" onClick={() => { try { localStorage.setItem(seenKey(slug), String(m.id)) } catch { /* private mode */ } setM(null) }}>Close</button>
    </div>
  )
}
