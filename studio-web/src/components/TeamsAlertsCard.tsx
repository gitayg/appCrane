import { useEffect, useState } from 'react'
import { adminApi } from '../adminApi'
import { serverDate } from '../utils/serverDate'
import { PasswordInput } from './secret/PasswordInput'

type Channel = {
  id: number; name: string; kind: 'teams' | 'teams-bot'; host: string; events: string[]
  last_sent_at: string | null; last_status: string | null; last_error: string | null; sent_count: number
}
type EventDef = { key: string; label: string; default: boolean }
const dim = { color: 'var(--dim)', fontSize: '.82rem' } as const
const text = (e: unknown) => (e instanceof Error ? e.message : 'Request failed')

function EventBoxes({ defs, value, onChange, disabled }: { defs: EventDef[]; value: string[]; onChange: (v: string[]) => void; disabled?: boolean }) {
  return (
    <div style={{ display: 'grid', gap: 4, margin: '6px 0' }}>
      {defs.map(d => (
        <label key={d.key} style={{ display: 'flex', gap: 8, alignItems: 'center', fontSize: '.85rem' }}>
          <input type="checkbox" disabled={disabled} checked={value.includes(d.key)}
            onChange={e => onChange(e.target.checked ? [...value, d.key] : value.filter(k => k !== d.key))} />
          {d.label}
        </label>
      ))}
    </div>
  )
}

/** Settings > Mail & Teams: channels that get AppCrane's own alerts (/api/settings/teams-alerts). The webhook URL is never shown again. */
export function TeamsAlertsCard() {
  const [channels, setChannels] = useState<Channel[] | null>(null)
  const [defs, setDefs] = useState<EventDef[]>([])
  const [name, setName] = useState('')
  const [url, setUrl] = useState('')
  const [events, setEvents] = useState<string[]>([])
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)

  const load = () => adminApi.get<{ channels: Channel[]; events: EventDef[] }>('/api/settings/teams-alerts').then(r => { setChannels(r.channels); setDefs(r.events); return r })
  // The bot card changes this list (a removed bot takes its channels along).
  useEffect(() => {
    const again = () => { load().catch(() => {}) }
    window.addEventListener('teams-channels-changed', again)
    return () => window.removeEventListener('teams-channels-changed', again)
  }, [])
  useEffect(() => {
    load().then(r => setEvents(r.events.filter(e => e.default).map(e => e.key))).catch(e => setMsg({ ok: false, text: text(e) }))
  }, [])

  async function run(fn: () => Promise<unknown>, ok: string) {
    setBusy(true); setMsg(null)
    try { await fn(); setMsg({ ok: true, text: ok }) } catch (e) { setMsg({ ok: false, text: text(e) }) }
    await load().catch(() => {})
    setBusy(false)
  }
  const add = () => run(async () => {
    const { channel } = await adminApi.post<{ channel: Channel }>('/api/settings/teams-alerts', { name, url, events })
    setName(''); setUrl('')
    await adminApi.post(`/api/settings/teams-alerts/${channel.id}/test`, {}).catch(e => { throw new Error(`Added ${channel.name}, but the test message did not arrive. ${text(e)}`) })
  }, 'Added. A test message is in the channel.')

  if (channels === null) return msg ? <p style={{ color: 'var(--red)' }}>Teams alerts: {msg.text}</p> : null
  return (
    <div className="settings-section">
      <h2>Teams alerts</h2>
      <p className="settings-hint">
        AppCrane posts to your Microsoft Teams channels when something needs a person. Everyone in the channel sees the
        app's name and what happened. Error details stay in AppCrane, behind the button in the message.
      </p>
      {channels.map(c => (
        <div key={c.id} className="setting-card">
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
            <strong>{c.name}</strong><span style={dim}>{c.host}</span>
            <span style={{ flex: 1 }} />
            <button className="btn btn-sm" disabled={busy} onClick={() => run(() => adminApi.post(`/api/settings/teams-alerts/${c.id}/test`, {}), `Test message sent to ${c.name}.`)}>Send a test</button>
            <button className="btn btn-sm btn-dim" disabled={busy} onClick={() => { if (confirm(`Remove ${c.name}? AppCrane stops posting there.`)) void run(() => adminApi.del(`/api/settings/teams-alerts/${c.id}`), `Removed ${c.name}.`) }}>Remove</button>
          </div>
          <EventBoxes defs={defs} value={c.events} disabled={busy}
            onChange={v => { if (!v.length && c.kind !== 'teams-bot') return setMsg({ ok: false, text: 'Keep at least one event, or remove the channel.' }); void run(() => adminApi.put(`/api/settings/teams-alerts/${c.id}`, { events: v }), `Saved for ${c.name}.`) }} />
          <span style={c.last_error ? { ...dim, color: 'var(--red)' } : dim}>
            {c.kind === 'teams-bot' && !c.events.length ? 'Off: tick what this channel should get. ' : ''}{c.last_sent_at ? `${c.last_error || 'Last message delivered'}, ${serverDate(c.last_sent_at).toLocaleString()}. ${c.sent_count} sent in all.` : 'Nothing sent yet.'}
          </span>
        </div>
      ))}
      <div className="setting-card">
        <h3>Add a channel</h3>
        <p style={dim}>
          In Teams, open the channel's menu and choose Workflows, then the template that posts to a channel when a webhook
          request is received. Copy the address it gives you.
        </p>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', margin: '8px 0' }}>
          <input className="am-input" style={{ width: 160 }} aria-label="Channel name" placeholder="name, e.g. it-ops" value={name} onChange={e => setName(e.target.value)} />
          <div style={{ flex: '1 1 320px' }}>
            <PasswordInput label="Teams webhook address" className="am-input" style={{ width: '100%' }} autoComplete="off" placeholder="webhook address" value={url} onChange={e => setUrl(e.target.value)} />
          </div>
        </div>
        <EventBoxes defs={defs} value={events} onChange={setEvents} />
        <button className="btn btn-accent" disabled={busy || !name.trim() || !url.trim() || !events.length} onClick={add}>Add and send a test</button>
      </div>
      {msg && <p role="status" style={{ color: msg.ok ? 'var(--green-text)' : 'var(--red)', fontSize: '.85rem' }}>{msg.text}</p>}
    </div>
  )
}
