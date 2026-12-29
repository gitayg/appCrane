import { useCallback, useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { serverDate } from '../../utils/serverDate'
import { setVisibleInterval } from '../../utils/visibleInterval'
import { errText } from './format'
import type { ManageCtx } from './types'

type Agent = { id: number; agent_name: string | null; given_by: string; created_at: string; last_used_at: string | null; expires_at: string }
type State = { on: boolean; agents: Agent[]; shared_database: boolean }
type Code = { text: string; expires_at: string; code_minutes: number; key_hours: number }

const left = (s: string) => {
  const m = Math.max(0, Math.round((serverDate(s).getTime() - Date.now()) / 60_000))
  return m >= 60 ? `${Math.floor(m / 60)} h ${m % 60} min` : `${m} min`
}
const ago = (s: string | null) => {
  if (!s) return 'not used yet'
  const m = Math.max(0, Math.round((Date.now() - serverDate(s).getTime()) / 60_000))
  return m < 1 ? 'used just now' : m < 60 ? `used ${m} min ago` : `used ${Math.floor(m / 60)} h ago`
}

/** One line to paste into an AI agent's running session, and the agents that have access now (/api/apps/:slug/agent-access). Owner and platform admins only. */
export function AgentAccessCard({ ctx }: { ctx: ManageCtx }) {
  const { slug } = ctx
  const [state, setState] = useState<State | null>(null)
  const [code, setCode] = useState<Code | null>(null)
  const [busy, setBusy] = useState(false)
  const url = `/api/apps/${slug}/agent-access`
  const load = useCallback(() => adminApi.get<State>(url).then(setState).catch(() => {}), [url])
  useEffect(() => { setState(null); setCode(null); void load() }, [load])
  useEffect(() => setVisibleInterval(() => { void load() }, 20_000), [load])
  if (!state || !state.on) return null

  async function copy() {
    setBusy(true)
    try {
      const c = await adminApi.post<Code>(url, {})
      setCode(c)
      try { await navigator.clipboard.writeText(c.text); ctx.onMsg({ text: 'Copied. Paste it into your agent.', ok: true }) } catch { ctx.onMsg({ text: 'Select the text and copy it', ok: false }) }
    } catch (e) { ctx.onMsg({ text: errText(e), ok: false }) } finally { setBusy(false) }
  }
  async function end(a: Agent) {
    try { await adminApi.del(`${url}/${a.id}`); ctx.onMsg({ text: 'Access ended.', ok: true }) } catch (e) { ctx.onMsg({ text: errText(e), ok: false }) }
    void load()
  }

  return (
    <div className="am-card">
      <h3 style={{ marginBottom: 6 }}>Work on this app with an AI agent</h3>
      <p className="am2-small am2-dim">
        Copy one line and paste it into Claude Code, Codex, Cursor or another agent that can run commands. It gets this app's sandbox
        for 8 hours, in the same session. It cannot read secret values, reach other apps or change production.
        {state.shared_database && ' The sandbox of this app uses the production database, so code it deploys there can change real data.'}
      </p>
      <div className="am2-row" style={{ marginTop: 8 }}>
        <button className="btn btn-sm btn-accent" disabled={busy} onClick={copy}>{busy ? 'Copying…' : 'Copy for my agent'}</button>
      </div>
      {code && (
        <>
          <pre style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', fontSize: '.78rem', background: 'var(--surface2)', border: '1px solid var(--border)', borderRadius: 6, padding: 10, margin: '10px 0 4px' }}>{code.text}</pre>
          <p className="am2-small am2-dim">Works once, for {code.code_minutes} minutes. Anyone who has this line can use it, so paste it only into your own agent.</p>
        </>
      )}
      {state.agents.length > 0 && (
        <div style={{ marginTop: 12 }}>
          <h4 style={{ margin: '0 0 6px', fontSize: '.85rem' }}>Agents with access now</h4>
          {state.agents.map(a => (
            <div key={a.id} style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '6px 0', borderTop: '1px solid var(--border)' }}>
              <div style={{ flex: 1, minWidth: 0, fontSize: '.85rem' }}>
                <div style={{ overflowWrap: 'anywhere' }}>{a.agent_name || 'AI agent'}</div>
                <div className="am2-small am2-dim">From {a.given_by}, {ago(a.last_used_at)}, ends in {left(a.expires_at)}</div>
              </div>
              <button className="btn btn-sm" onClick={() => end(a)}>End access</button>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
