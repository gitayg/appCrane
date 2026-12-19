import { PasswordInput } from '../secret/PasswordInput'
import { serverDate } from '../../utils/serverDate'
import { useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { errText } from './format'
import type { Msg } from './types'
import { TableScroll } from '../TableScroll'

type Dest = { id: number; name: string; kind: 'slack' | 'teams'; host: string; created_at: string; last_sent_at: string | null; last_status: string | null; sent_count: number }

const dim = { color: 'var(--dim)', fontSize: '.82rem' }

/**
 * Slack and Teams channels this app may post to (/api/apps/:slug/chat-destinations).
 * The app sends with POST {CRANE_INTERNAL_URL}/api/service/chat and a destination
 * name; AppCrane makes the call. Only the owner adds or removes one; the webhook
 * URL is never shown again.
 */
export function ChatDestinationsCard({ slug, reload, onMsg }: { slug: string; reload: number; onMsg: (m: Msg) => void }) {
  const [list, setList] = useState<Dest[] | null>(null)
  const [name, setName] = useState('')
  const [kind, setKind] = useState<'slack' | 'teams'>('slack')
  const [url, setUrl] = useState('')
  const [busy, setBusy] = useState(false)

  const load = () => adminApi.get<{ destinations: Dest[] }>(`/api/apps/${slug}/chat-destinations`).then(r => setList(r.destinations)).catch(() => setList(null))
  useEffect(() => { load() }, [slug, reload]) // eslint-disable-line react-hooks/exhaustive-deps

  async function add() {
    setBusy(true)
    try {
      await adminApi.post(`/api/apps/${slug}/chat-destinations`, { name, kind, url })
      setName(''); setUrl('')
      onMsg({ text: `Added ${kind === 'slack' ? 'Slack' : 'Teams'} destination ${name.toLowerCase()}.`, ok: true })
      await load()
    } catch (e) { onMsg({ text: errText(e), ok: false }) } finally { setBusy(false) }
  }

  async function remove(d: Dest) {
    if (!confirm(`Remove ${d.name}? The app can no longer post to it.`)) return
    try {
      await adminApi.del(`/api/apps/${slug}/chat-destinations/${d.id}`)
      await load()
    } catch (e) { onMsg({ text: errText(e), ok: false }) }
  }

  if (list === null) return null
  return (
    <div className="card">
      <h3>Slack and Teams</h3>
      <p style={{ ...dim, margin: '4px 0 10px' }}>
        Channels this app can post messages to. Add a Slack incoming webhook or a Teams channel webhook (from a Teams
        Workflow) and give it a name; the app then sends with <code>POST /api/service/chat</code> and that name. AppCrane
        makes the call, so the app needs no internet access. Each message ends with a line naming the app.
      </p>
      {list.length > 0 && (
        <TableScroll><table style={{ marginBottom: 10 }}>
          <thead><tr><th>Name</th><th>Service</th><th>Webhook host</th><th>Sent</th><th>Last result</th><th /></tr></thead>
          <tbody>
            {list.map(d => (
              <tr key={d.id}>
                <td><code>{d.name}</code></td>
                <td>{d.kind === 'slack' ? 'Slack' : 'Teams'}</td>
                <td style={dim}>{d.host}</td>
                <td>{d.sent_count}</td>
                <td style={dim}>{d.last_sent_at ? `${d.last_status === 'error' ? 'no answer' : `HTTP ${d.last_status}`}, ${serverDate(d.last_sent_at).toLocaleString()}` : 'not used yet'}</td>
                <td><button className="btn btn-sm btn-dim" onClick={() => remove(d)}>Remove</button></td>
              </tr>
            ))}
          </tbody>
        </table></TableScroll>
      )}
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center', fontSize: '.85rem' }}>
        <input className="am-input" style={{ width: 140 }} placeholder="name, e.g. ops" value={name} onChange={e => setName(e.target.value)} />
        <select className="am-input" value={kind} onChange={e => setKind(e.target.value as 'slack' | 'teams')}>
          <option value="slack">Slack</option>
          <option value="teams">Teams</option>
        </select>
        <PasswordInput label="Webhook URL" className="am-input" style={{ flex: '1 1 320px' }} autoComplete="off" placeholder="webhook URL" value={url} onChange={e => setUrl(e.target.value)} />
        <button className="btn btn-sm" disabled={busy || !name || !url} onClick={add}>Add</button>
      </div>
    </div>
  )
}
