import { useCallback, useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { Modal } from '../appManage/Modal'
import { errText } from '../appManage/format'
import type { Block } from '../appManage/BuildingBlockCard'

interface FileRow { path: string; size: number; link: boolean }
interface FileBody { path: string; size: number; binary: boolean; cut: boolean; content: string | null }

/** Platform admins read an offered building block's files and decide (server/services/buildingBlocks.js). */
export function BuildingBlockQueue() {
  const [all, setAll] = useState<Block[] | null>(null)
  const [error, setError] = useState('')
  const [open, setOpen] = useState<Block | null>(null)
  const load = useCallback(() => {
    adminApi.get<{ all?: Block[] }>('/api/building-blocks').then(d => { setAll(d.all || []); setError('') }).catch(e => setError(errText(e)))
  }, [])
  useEffect(load, [load])
  const shown = (all || []).filter(b => b.status === 'pending' || b.status === 'approved')
  return (
    <div className="card" style={{ marginTop: 20 }}>
      <h3 style={{ marginTop: 0 }}>Building blocks</h3>
      <p style={{ color: 'var(--dim)', fontSize: '.85rem' }}>Code from an app that new apps may start from. Approving lets everyone who may create apps copy it, so read the files first.</p>
      {error && <p role="alert" style={{ color: 'var(--red)' }}>{error}</p>}
      {all && !shown.length && <p style={{ color: 'var(--dim)' }}>None yet. An app owner offers one on the app&rsquo;s Manage page.</p>}
      {shown.map(b => (
        <div key={b.id} data-block={b.key} style={{ display: 'flex', flexWrap: 'wrap', gap: 10, alignItems: 'center', padding: '10px 0', borderTop: '1px solid var(--border)' }}>
          <span style={{ flex: 1, minWidth: 220 }}>
            <strong>{b.name}</strong> {b.status === 'pending' && <span className="badge badge-pending">To review</span>}
            <span style={{ display: 'block', fontSize: '.8rem', color: 'var(--dim)' }}>{b.description}</span>
            <span style={{ display: 'block', fontSize: '.75rem', color: 'var(--dim)' }}>
              From {b.source_slug}, by {b.proposed_by_name || 'someone who has left'} · {b.file_count} files{b.status === 'approved' && ` · used ${b.times_used} ${b.times_used === 1 ? 'time' : 'times'}`}
            </span>
          </span>
          <button className={`btn btn-sm${b.status === 'pending' ? ' btn-accent' : ''}`} onClick={() => setOpen(b)}>{b.status === 'pending' ? 'Read and decide' : 'Open'}</button>
        </div>
      ))}
      {open && <Review block={open} onClose={() => setOpen(null)} onDone={() => { setOpen(null); load() }} />}
    </div>
  )
}

function Review({ block, onClose, onDone }: { block: Block; onClose: () => void; onDone: () => void }) {
  const [files, setFiles] = useState<FileRow[] | null>(null)
  const [body, setBody] = useState<FileBody | null>(null)
  const [note, setNote] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const url = `/api/building-blocks/${block.id}`
  useEffect(() => { adminApi.get<{ files: FileRow[] }>(`${url}/files`).then(d => setFiles(d.files)).catch(e => setError(errText(e))) }, [url])
  const read = (path: string) => { setBody(null); adminApi.get<FileBody>(`${url}/files?path=${encodeURIComponent(path)}`).then(setBody).catch(e => setError(errText(e))) }
  async function decide(decision: 'approve' | 'decline' | 'retire') {
    if (decision === 'retire' && !confirm(`Retire ${block.name}? New apps can no longer start from it. Apps that did are not affected.`)) return
    setBusy(true); setError('')
    try { await adminApi.post(`${url}/decision`, { decision, note, commit: block.commit_sha }); onDone() } catch (e) { setError(errText(e)); setBusy(false) }
  }
  return (
    <Modal title={block.name} onClose={onClose} width={900}>
      <p>{block.description}</p>
      {error && <p role="alert" style={{ color: 'var(--red)' }}>{error}</p>}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 260px), 1fr))', gap: 12 }}>
        <div style={{ maxHeight: 360, overflow: 'auto', border: '1px solid var(--border)', borderRadius: 6, padding: 6 }}>
          {!files ? 'Loading…' : files.map(f => (
            <button key={f.path} className="btn btn-xs" aria-pressed={body?.path === f.path} style={{ display: 'block', width: '100%', textAlign: 'left', border: 'none', background: body?.path === f.path ? 'var(--surface2)' : 'transparent', overflowWrap: 'anywhere', whiteSpace: 'normal' }} onClick={() => read(f.path)}>
              {f.path}{f.link && ' (link)'} <span style={{ color: 'var(--dim)' }}>{f.size < 1024 ? `${f.size} B` : `${Math.round(f.size / 1024)} KB`}</span>
            </button>
          ))}
        </div>
        <pre style={{ maxHeight: 360, overflow: 'auto', margin: 0, border: '1px solid var(--border)', borderRadius: 6, padding: 10, fontSize: '.75rem', gridColumn: 'span 1' }}>
          {!body ? 'Pick a file to read it.' : body.binary ? 'Not a text file.' : `${body.content}${body.cut ? '\n… cut at 256 KB' : ''}`}
        </pre>
      </div>
      {block.status === 'pending' ? (
        <>
          <label style={{ display: 'block', marginTop: 12, fontSize: '.8rem', color: 'var(--dim)' }}>Note to the owner (optional)
            <input type="text" className="am2-input" style={{ display: 'block', width: '100%', marginTop: 4 }} maxLength={300} value={note} onChange={e => setNote(e.target.value)} />
          </label>
          <div style={{ display: 'flex', gap: 8, marginTop: 12 }}>
            <button className="btn btn-sm btn-accent" disabled={busy || !files} onClick={() => decide('approve')}>Approve</button>
            <button className="btn btn-sm" disabled={busy} onClick={() => decide('decline')}>Decline</button>
          </div>
        </>
      ) : <button className="btn btn-sm btn-red" style={{ marginTop: 12 }} disabled={busy} onClick={() => decide('retire')}>Retire</button>}
    </Modal>
  )
}
