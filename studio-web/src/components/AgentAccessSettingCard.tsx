import { useEffect, useState } from 'react'
import { adminApi } from '../adminApi'

/** Settings > Security (platform admin): may app owners give an AI agent short access without a connector (/api/agent-access/setting)? */
export function AgentAccessSettingCard() {
  const [on, setOn] = useState<boolean | null>(null)
  const [msg, setMsg] = useState<{ text: string; ok: boolean } | null>(null)
  useEffect(() => { adminApi.get<{ on: boolean }>('/api/agent-access/setting').then(r => setOn(r.on)).catch(() => {}) }, [])
  if (on === null) return null
  async function save(next: boolean) {
    setMsg(null)
    try {
      const r = await adminApi.put<{ on: boolean }>('/api/agent-access/setting', { on: next })
      setOn(r.on)
      setMsg({ text: r.on ? 'Turned on.' : 'Turned off. Agents that had access lost it.', ok: true })
    } catch (e) { setMsg({ text: (e as Error).message, ok: false }) }
  }
  return (
    <div className="setting-card">
      <h3>Short access for AI agents</h3>
      <p style={{ fontSize: '.85rem', color: 'var(--dim)' }}>
        An app's owner can paste one line into an agent, or approve a link the agent shows. The agent gets that one app's sandbox for 8 hours,
        with no connector to set up. Every start is in the audit log, and turning this off ends all of them.
      </p>
      <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
        <input type="checkbox" checked={on} onChange={e => save(e.target.checked)} />
        Let app owners give agents access this way
      </label>
      {msg && <p style={{ fontSize: '.82rem', color: msg.ok ? 'var(--green)' : 'var(--red)' }}>{msg.text}</p>}
    </div>
  )
}
