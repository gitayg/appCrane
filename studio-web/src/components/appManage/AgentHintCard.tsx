import { useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { errText } from './format'
import type { ManageCtx } from './types'

type Hint = { writable: boolean; present: boolean | null; text: string; files: { path: string; exists: boolean; mentions: boolean }[] | null; committed?: string[] }

/** A short section in AGENTS.md and CLAUDE.md that tells coding agents this app is hosted here (/api/apps/:slug/agent-hint). Owner and platform admins only. */
export function AgentHintCard({ ctx }: { ctx: ManageCtx }) {
  const { slug } = ctx
  const [hint, setHint] = useState<Hint | null>(null)
  const [busy, setBusy] = useState(false)
  useEffect(() => { let on = true; setHint(null); adminApi.get<Hint>(`/api/apps/${slug}/agent-hint`).then(h => { if (on) setHint(h) }).catch(() => {}); return () => { on = false } }, [slug])
  if (!hint || hint.present) return null

  async function add() {
    setBusy(true)
    try {
      const r = await adminApi.post<Hint>(`/api/apps/${slug}/agent-hint`, {})
      setHint(r)
      ctx.onMsg({ text: r.committed?.length ? `Added to ${r.committed.join(' and ')}.` : 'Already there.', ok: true })
    } catch (e) { ctx.onMsg({ text: errText(e), ok: false }) } finally { setBusy(false) }
  }
  async function copy() {
    try { await navigator.clipboard.writeText(hint!.text); ctx.onMsg({ text: 'Copied', ok: true }) } catch { ctx.onMsg({ text: 'Select the text and copy it', ok: false }) }
  }
  return (
    <div className="am-card">
      <h3 style={{ marginBottom: 6 }}>Tell AI coding tools this app lives here</h3>
      <p className="am2-small am2-dim">
        {hint.writable
          ? 'Without this note in the code, Claude Code, Cursor or Codex may suggest another host. Adding it changes AGENTS.md and CLAUDE.md only and starts no deploy.'
          : 'Paste this into AGENTS.md in your repository (and CLAUDE.md for Claude Code), so AI coding tools do not suggest another host.'}
      </p>
      <pre style={{ whiteSpace: 'pre-wrap', fontSize: '.78rem', background: 'var(--surface2)', border: '1px solid var(--border)', borderRadius: 6, padding: 10, margin: '8px 0' }}>{hint.text}</pre>
      <div className="am2-row">
        {hint.writable && <button className="btn btn-sm btn-accent" disabled={busy} onClick={add}>{busy ? 'Adding…' : 'Add it to the code'}</button>}
        <button className="btn btn-sm" onClick={copy}>Copy</button>
      </div>
    </div>
  )
}
