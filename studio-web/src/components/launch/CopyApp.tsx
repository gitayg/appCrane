import { useState } from 'react'
import { adminApi } from '../../adminApi'
import { errText } from '../appManage/format'
import { Modal } from '../appManage/Modal'
import { useAbout } from './AboutApp'

interface Copied { slug: string; name: string; code_from: string; variables_to_set: string[]; settings_copied?: string[] }

const slugOf = (s: string) => s.toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40)

/** "Copy this app": a new app with the same code (server/services/copyApp.js). */
export function CopyAppModal({ slug, name, onClose }: { slug: string; name: string; onClose: () => void }) {
  const [about, loadError] = useAbout(slug)
  const [newName, setName] = useState(`${name} copy`)
  const [typedSlug, setSlug] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState<Copied | null>(null)
  const newSlug = typedSlug ?? slugOf(newName)

  async function copy() {
    setBusy(true); setError(null)
    try {
      setDone((await adminApi.post<{ copy: Copied }>(`/api/apps/${encodeURIComponent(slug)}/copy`, { name: newName.trim(), slug: newSlug })).copy)
    } catch (e) { setError(errText(e)) }
    setBusy(false)
  }

  if (done) {
    return (
      <Modal title="The copy is ready" onClose={onClose}>
        <p><b>{done.name}</b> has the same code as {name}. Nothing is running yet.</p>
        {done.variables_to_set.length > 0 && (
          <>
            <p>Fill in these variables first. Their values were not copied:</p>
            <p className="am2-mono am2-small" style={{ overflowWrap: 'anywhere' }}>{done.variables_to_set.join(', ')}</p>
          </>
        )}
        {!!done.settings_copied?.length && <p className="am2-small am2-dim">Copied with their values, because they are marked as not secret: {done.settings_copied.join(', ')}.</p>}
        <a className="btn btn-sm btn-accent" href={`/app?slug=${encodeURIComponent(done.slug)}`}>Manage {done.name}</a>
      </Modal>
    )
  }
  return (
    <Modal title={`Copy ${name}`} onClose={onClose}>
      {loadError && <p role="alert">{loadError}</p>}
      {about?.copy && !about.copy.allowed
        ? <p>This app cannot be copied. {about.copy.why_not}</p>
        : (
          <form onSubmit={e => { e.preventDefault(); void copy() }}>
            <p>Makes a new app with the same code, description, tags and icon. You own the copy, and changing it does not change {name}.</p>
            <p className="am2-small am2-dim">Not copied: data, people, secrets, custom address and the code&rsquo;s history.</p>
            <label className="am2-small am2-dim" style={{ display: 'block', marginTop: 10 }}>Name
              <input type="text" className="am2-input" style={{ display: 'block', width: '100%', marginTop: 4 }} value={newName} onChange={e => setName(e.target.value)} />
            </label>
            <label className="am2-small am2-dim" style={{ display: 'block', marginTop: 10 }}>Address
              <input type="text" className="am2-input am2-mono" style={{ display: 'block', width: '100%', marginTop: 4 }} maxLength={48} value={newSlug} onChange={e => setSlug(e.target.value)} />
            </label>
            {error && <p role="alert" style={{ color: 'var(--red)' }}>{error}</p>}
            <button className="btn btn-sm btn-accent" style={{ marginTop: 14 }} disabled={busy || !about || !newName.trim() || !newSlug}>{busy ? 'Copying…' : 'Copy app'}</button>
          </form>
        )}
    </Modal>
  )
}
