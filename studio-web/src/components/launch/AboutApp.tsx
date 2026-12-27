import { useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { sessionFetch } from '../../sessionExpiry'
import { errText } from '../appManage/format'
import { Modal } from '../appManage/Modal'

/** GET /api/apps/:slug/about (server/services/launchPage.js). */
export interface About {
  slug: string
  name: string
  description: string | null
  category: string | null
  tags: string[]
  screenshots: { id: number; caption: string | null }[]
  owners: string[]
  in_production: boolean
  can_edit: boolean
  copy?: { allowed: boolean; why_not: string | null }
  limits: { tags: number; screenshots: number }
}

export function useAbout(slug: string): [About | null, string | null, () => void] {
  const [about, setAbout] = useState<About | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [round, setRound] = useState(0)
  useEffect(() => {
    let gone = false
    adminApi.get<{ about: About }>(`/api/apps/${encodeURIComponent(slug)}/about`)
      .then(r => { if (!gone) { setAbout(r.about); setError(null) } })
      .catch(e => { if (!gone) setError(errText(e)) })
    return () => { gone = true }
  }, [slug, round])
  return [about, error, () => setRound(n => n + 1)]
}

/** One screenshot. Fetched with the session, because only people with access may see it. */
export function Screenshot({ slug, id, alt }: { slug: string; id: number; alt: string }) {
  const [src, setSrc] = useState<string | null>(null)
  const [failed, setFailed] = useState(false)
  useEffect(() => {
    let gone = false
    sessionFetch(`/api/apps/${encodeURIComponent(slug)}/screenshots/${id}`, { headers: adminApi.authHeaders() })
      .then(async r => {
        if (!r.ok) throw new Error()
        const blob = await r.blob()
        const reader = new FileReader()
        reader.onload = () => { if (!gone) setSrc(String(reader.result)) }
        reader.readAsDataURL(blob)
      })
      .catch(() => { if (!gone) setFailed(true) })
    return () => { gone = true }
  }, [slug, id])
  if (failed) return <span className="am2-small am2-dim">This picture could not be loaded.</span>
  return src ? <img className="app-shot" src={src} alt={alt} /> : <span className="app-shot app-shot-wait" aria-label="Loading picture" />
}

export function AboutAppModal({ slug, name, onClose }: { slug: string; name: string; onClose: () => void }) {
  const [about, error] = useAbout(slug)
  return (
    <Modal title={`About ${name}`} onClose={onClose} width={720}>
      {error && <p role="alert">{error}</p>}
      {!error && !about && <p className="am2-dim">Loading…</p>}
      {about && (
        <>
          <p>{about.description || <span className="am2-dim">No description yet.</span>}</p>
          {about.owners.length > 0 && <p className="am2-small am2-dim">Owner: {about.owners.join(', ')}</p>}
          {(about.category || about.tags.length > 0) && (
            <p className="picker-tags">
              {about.category && <span className="picker-tag">{about.category}</span>}
              {about.tags.filter(t => t.toLowerCase() !== about.category?.toLowerCase()).map(t => <span key={t} className="picker-tag">{t}</span>)}
            </p>
          )}
          {about.screenshots.map((s, i) => (
            <figure key={s.id} className="app-shot-fig">
              <Screenshot slug={slug} id={s.id} alt={s.caption || `Screenshot ${i + 1} of ${name}`} />
              {s.caption && <figcaption className="am2-small am2-dim">{s.caption}</figcaption>}
            </figure>
          ))}
          {about.can_edit && about.screenshots.length === 0 && <p className="am2-small am2-dim">You can add screenshots and tags under Manage app, on the Overview tab.</p>}
        </>
      )}
    </Modal>
  )
}
