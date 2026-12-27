import { useEffect, useState } from 'react'
import { adminApi } from '../adminApi'
import { sessionFetch } from '../sessionExpiry'
import { serverDate } from '../utils/serverDate'
import { PasswordInput } from './secret/PasswordInput'

type Bot = { app_id: string; tenant_id: string; direct_release: boolean; updated_at: string; last_heard_at: string | null }
type State = { bot: Bot | null; endpoint: string }
const dim = { color: 'var(--dim)', fontSize: '.82rem' } as const
const field = { display: 'grid', gap: 4, fontSize: '.85rem', marginBottom: 10 } as const
const URL_ = '/api/settings/teams-bot'
const text = (e: unknown) => (e instanceof Error ? e.message : 'Request failed')

async function downloadPackage() {
  const r = await sessionFetch(`${URL_}/package`, { headers: adminApi.authHeaders() })
  if (!r.ok) throw new Error('The Teams app could not be downloaded')
  const url = URL.createObjectURL(await r.blob())
  const a = document.createElement('a')
  a.href = url
  a.download = 'appcrane-teams.zip'
  a.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

/** Settings > Mail & Teams: the bot whose messages carry Approve and Reject buttons (/api/settings/teams-bot). */
export function TeamsBotCard() {
  const [state, setState] = useState<State | null>(null)
  const [appId, setAppId] = useState('')
  const [tenantId, setTenantId] = useState('')
  const [secret, setSecret] = useState('')
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)

  const show = (s: State) => { setState(s); setAppId(s.bot?.app_id ?? ''); setTenantId(s.bot?.tenant_id ?? ''); setSecret('') }
  useEffect(() => { adminApi.get<State>(URL_).then(show).catch(e => setMsg({ ok: false, text: text(e) })) }, [])

  async function run(fn: () => Promise<State | void>, ok: string) {
    setBusy(true); setMsg(null)
    try {
      const s = await fn()
      if (s) { show(s); window.dispatchEvent(new Event('teams-channels-changed')) }
      setMsg({ ok: true, text: ok })
    } catch (e) { setMsg({ ok: false, text: text(e) }) }
    setBusy(false)
  }

  if (!state) return msg ? <p style={{ color: 'var(--red)' }}>Approve from Teams: {msg.text}</p> : null
  const bot = state.bot
  const moved = !!bot && (appId.trim().toLowerCase() !== bot.app_id || tenantId.trim().toLowerCase() !== bot.tenant_id)
  return (
    <div className="settings-section">
      <h2>Approve from Teams</h2>
      <p className="settings-hint">
        With a bot in your Teams, the message about a waiting release or access request has buttons to answer it. AppCrane
        checks who pressed the button, and that they may decide, every time.
      </p>
      <div className="setting-card">
        <h3>1. Create the bot in Azure</h3>
        <p style={dim}>
          In the Azure portal, create an Azure Bot of type Single Tenant and turn on its Microsoft Teams channel. Set its
          messaging endpoint to this address, which Microsoft must be able to reach from the internet:
        </p>
        <p style={{ margin: '6px 0 12px' }}><code style={{ overflowWrap: 'anywhere' }}>{state.endpoint}</code></p>
        <label style={field}>Application (client) id
          <input className="am-input" value={appId} onChange={e => setAppId(e.target.value)} placeholder="00000000-0000-0000-0000-000000000000" autoComplete="off" /></label>
        <label style={field}>Directory (tenant) id
          <input className="am-input" value={tenantId} onChange={e => setTenantId(e.target.value)} placeholder="00000000-0000-0000-0000-000000000000" autoComplete="off" /></label>
        <div style={field}><span>Client secret</span>
          <PasswordInput label="Client secret" className="am-input" style={{ width: '100%' }} autoComplete="off"
            placeholder={bot && !moved ? 'saved; leave empty to keep it' : "the secret's value"} value={secret} onChange={e => setSecret(e.target.value)} /></div>
        {moved && <p style={dim}>This is another bot. Channels added through the current one are removed.</p>}
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <button className="btn btn-accent" disabled={busy || !appId.trim() || !tenantId.trim() || ((!bot || moved) && !secret.trim())}
            onClick={() => run(() => adminApi.put<State>(URL_, { app_id: appId, tenant_id: tenantId, secret }), 'Saved. Microsoft accepted the bot.')}>Check and save</button>
          {bot && <button className="btn btn-dim" disabled={busy}
            onClick={() => { if (confirm('Remove the bot? AppCrane stops posting to its channels, and buttons in old messages stop working.')) void run(() => adminApi.del<State>(URL_), 'Removed.') }}>Remove the bot</button>}
        </div>
      </div>
      {bot && (
        <>
          <div className="setting-card">
            <h3>2. Add it to a team</h3>
            <p style={dim}>
              Upload this app in the Teams admin center, or in Teams under Apps, and add it to a team. To use another channel
              of that team, mention AppCrane there. Each channel then appears under Teams alerts above, switched off until you
              choose what it gets.
            </p>
            <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'center', marginTop: 8 }}>
              <button className="btn" disabled={busy} onClick={() => run(downloadPackage, 'Downloaded appcrane-teams.zip.')}>Download the Teams app</button>
              <span style={dim}>{bot.last_heard_at ? `Teams last reached this server ${serverDate(bot.last_heard_at).toLocaleString()}.` : 'Teams has not reached this server yet.'}</span>
            </div>
          </div>
          <div className="setting-card">
            <h3>Production releases</h3>
            <label style={{ display: 'flex', gap: 8, alignItems: 'flex-start', fontSize: '.85rem' }}>
              <input type="checkbox" checked={bot.direct_release} disabled={busy}
                onChange={e => run(() => adminApi.put<State>(`${URL_}/direct-release`, { direct_release: e.target.checked }), 'Saved.')} />
              <span>Let people approve a production release in Teams itself<br />
                <span style={dim}>Off: the Approve button opens AppCrane, which asks for a recent sign-in. On: being signed in to Teams is enough. Rejecting and access requests are always answered in Teams.</span></span>
            </label>
          </div>
        </>
      )}
      {msg && <p role="status" style={{ color: msg.ok ? 'var(--green-text)' : 'var(--red)', fontSize: '.85rem' }}>{msg.text}</p>}
    </div>
  )
}
