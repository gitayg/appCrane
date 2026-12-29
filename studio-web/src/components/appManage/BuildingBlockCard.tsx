import { useCallback, useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { errText } from './format'
import type { ManageCtx } from './types'

export type BlockStatus = 'pending' | 'approved' | 'declined' | 'retired' | 'withdrawn'
export interface Block {
  id: number; key: string; name: string; description: string; source_slug: string; commit_sha: string; file_count: number; status: BlockStatus; note: string | null
  proposed_by_name: string | null; proposed_at: string; decided_by_name: string | null; decided_at: string | null; times_used: number
}
const SAYS: Record<BlockStatus, string> = { pending: 'Waiting for a platform admin', approved: 'Approved', declined: 'Declined', retired: 'Retired', withdrawn: 'Withdrawn' }

/** Offer this app's code as a starting point for new apps (server/services/buildingBlocks.js). */
export function BuildingBlockCard({ ctx }: { ctx: ManageCtx }) {
  const { slug } = ctx
  const url = `/api/apps/${encodeURIComponent(slug)}/building-blocks`
  const [data, setData] = useState<{ blocks: Block[]; why_not: string | null } | null>(null)
  const [open, setOpen] = useState(false)
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [busy, setBusy] = useState(false)
  const load = useCallback(() => { adminApi.get<{ blocks: Block[]; why_not: string | null }>(url).then(setData).catch(() => setData(null)) }, [url])
  useEffect(() => { setData(null); setOpen(false); load() }, [load])
  if (!data || (data.why_not && !data.blocks.length)) return null

  async function run(fn: () => Promise<unknown>, done: string) {
    setBusy(true)
    try { await fn(); ctx.onMsg({ text: done, ok: true }); setOpen(false); load() } catch (e) { ctx.onMsg({ text: errText(e), ok: false }) }
    setBusy(false)
  }
  const shown = data.blocks.filter((b, i) => b.status === 'pending' || b.status === 'approved' || (i === 0 && b.status === 'declined'))
  return (
    <div className="am-card">
      <h3 style={{ marginBottom: 6 }}>Building block for new apps</h3>
      <p className="am2-small am2-dim">Offer this app&rsquo;s code as a starting point, for example its sign-in or its look. A platform admin reads and approves it first. New apps get a frozen copy of the code: no data, secrets, people or history.</p>
      {shown.map(b => (
        <div key={b.id} className="am2-row" style={{ margin: '8px 0' }}>
          <span style={{ flex: 1, minWidth: 160 }}><strong>{b.name}</strong> <span className={`am2-pill ${b.status === 'approved' ? 'ok' : b.status === 'declined' ? 'bad' : 'warn'}`}>{SAYS[b.status]}</span>
            <span className="am2-small am2-dim" style={{ display: 'block' }}>{b.description}{b.status === 'approved' && ` · used ${b.times_used} ${b.times_used === 1 ? 'time' : 'times'}`}{b.note && ` · “${b.note}”`}</span>
          </span>
          {b.status === 'pending' && <button className="btn btn-xs" disabled={busy} onClick={() => run(() => adminApi.post(`/api/building-blocks/${b.id}/withdraw`), 'Taken back.')}>Take back</button>}
          {b.status !== 'pending' && !data.why_not && <button className="btn btn-xs" disabled={busy} onClick={() => { setName(b.name); setDescription(b.description); setOpen(true) }}>Offer the current code</button>}
        </div>
      ))}
      {open ? (
        <form onSubmit={e => { e.preventDefault(); void run(() => adminApi.post(url, { name, description }), 'Offered. A platform admin decides on it.') }}>
          <label className="am2-small am2-dim" style={{ display: 'block' }}>Name
            <input type="text" className="am2-input" style={{ display: 'block', width: '100%', marginTop: 4 }} maxLength={60} value={name} onChange={e => setName(e.target.value)} placeholder="Company sign-in and layout" />
          </label>
          <label className="am2-small am2-dim" style={{ display: 'block', marginTop: 8 }}>What it gives a new app
            <input type="text" className="am2-input" style={{ display: 'block', width: '100%', marginTop: 4 }} maxLength={300} value={description} onChange={e => setDescription(e.target.value)} placeholder="Our header, menu, colours and roles, with a page to copy" />
          </label>
          <div className="am2-row" style={{ marginTop: 10 }}>
            <button className="btn btn-sm btn-accent" disabled={busy || !name.trim() || !description.trim()}>{busy ? 'Offering…' : 'Offer it'}</button>
            <button type="button" className="btn btn-sm" onClick={() => setOpen(false)}>Cancel</button>
          </div>
        </form>
      ) : !shown.some(b => b.status !== 'declined') && !data.why_not && <button className="btn btn-sm" onClick={() => setOpen(true)}>Offer as a building block</button>}
    </div>
  )
}
