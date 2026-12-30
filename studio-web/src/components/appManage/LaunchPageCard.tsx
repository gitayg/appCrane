import { useEffect, useRef, useState } from 'react'
import { adminApi } from '../../adminApi'
import { sessionFetch } from '../../sessionExpiry'
import { Screenshot, useAbout } from '../launch/AboutApp'
import { errText } from './format'
import type { ManageCtx } from './types'

/** What people see on the Applications page: tags to filter by, and screenshots under "About this app". */
export function LaunchPageCard({ ctx }: { ctx: ManageCtx }) {
  const { slug } = ctx
  const [about, , reload] = useAbout(slug)
  const [tags, setTags] = useState('')
  const [caption, setCaption] = useState('')
  const [busy, setBusy] = useState(false)
  const file = useRef<HTMLInputElement | null>(null)
  const saved = about?.tags.join(', ') ?? ''
  useEffect(() => { setTags(saved) }, [saved])
  if (!about?.can_edit) return null
  const url = `/api/apps/${encodeURIComponent(slug)}`

  async function run(what: () => Promise<unknown>, done: string) {
    setBusy(true)
    try { await what(); ctx.onMsg({ text: done, ok: true }); reload() } catch (e) { ctx.onMsg({ text: errText(e), ok: false }) }
    setBusy(false)
  }
  const upload = (f: File) => run(async () => {
    const fd = new FormData()
    fd.append('screenshot', f); fd.append('caption', caption)
    const r = await sessionFetch(`${url}/screenshots`, { method: 'POST', headers: adminApi.authHeaders(), body: fd })
    if (!r.ok) throw new Error((await r.json().catch(() => null))?.error?.message || `Upload failed (HTTP ${r.status})`)
    setCaption('')
  }, 'Screenshot added')

  return (
    <div className="am-card">
      <h3 style={{ marginBottom: 6 }}>On the Applications page</h3>
      <p className="am2-small am2-dim" style={{ marginBottom: 10 }}>People with access can filter by tags and see the screenshots under &ldquo;About this app&rdquo;.</p>
      <form className="am2-row" onSubmit={e => { e.preventDefault(); void run(() => adminApi.put(`${url}/tags`, { tags: tags.split(',') }), 'Tags saved') }}>
        <input type="text" className="am2-input" style={{ flex: 1, minWidth: 180 }} aria-label="Tags, separated by commas" placeholder="Tags, separated by commas" value={tags} onChange={e => setTags(e.target.value)} />
        <button className="btn btn-sm" disabled={busy || tags.trim() === saved}>Save tags</button>
      </form>
      {about.screenshots.length > 0 && (
        <div className="app-shot-grid">
          {about.screenshots.map((s, i) => (
            <figure key={s.id} className="app-shot-fig">
              <Screenshot slug={slug} id={s.id} alt={s.caption || `Screenshot ${i + 1}`} />
              <figcaption className="am2-small am2-dim">
                {s.caption}{' '}
                <button className="btn btn-xs" disabled={busy} aria-label={`Remove screenshot ${i + 1}`} onClick={() => void run(() => adminApi.del(`${url}/screenshots/${s.id}`), 'Screenshot removed')}>Remove</button>
              </figcaption>
            </figure>
          ))}
        </div>
      )}
      {about.screenshots.length < about.limits.screenshots && (
        <div className="am2-row" style={{ marginTop: 12 }}>
          <input type="text" className="am2-input" style={{ flex: 1, minWidth: 180 }} aria-label="Caption for the next screenshot" placeholder="Caption (optional)" maxLength={140} value={caption} onChange={e => setCaption(e.target.value)} />
          <button className="btn btn-sm" disabled={busy} onClick={() => file.current?.click()}>Add screenshot</button>
          <input ref={file} type="file" accept="image/png,image/jpeg,image/webp" hidden onChange={e => { const f = e.target.files?.[0]; e.target.value = ''; if (f) void upload(f) }} />
        </div>
      )}
      <p className="am2-small am2-dim" style={{ marginTop: 6 }}>Up to {about.limits.screenshots} pictures, 2 MB each. Use demo data: everybody with access to the app sees them.</p>
    </div>
  )
}
