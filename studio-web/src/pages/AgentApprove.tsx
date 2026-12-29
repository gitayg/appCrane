import { useCallback, useEffect, useState, type CSSProperties } from 'react'
import { useSearchParams } from 'react-router-dom'
import { adminApi } from '../adminApi'
import { serverDate } from '../utils/serverDate'

// /mcp/agent?code=XXXX-XXXX: an AI agent asked for access to an app
// (services/agentAccess.js). The person picks one of their apps and answers.

interface Ask {
  code: string
  status: 'pending' | 'approved' | 'denied' | 'used'
  agent_name: string | null
  asked_app: string | null
  ip: string | null
  created_at: string
  key_hours: number
  apps: { slug: string; name: string; mine: boolean; shared_database: boolean }[]
  suggested: string | null
}

const card: CSSProperties = {
  maxWidth: 480, margin: '48px auto', padding: 24, background: 'var(--surface)',
  border: '1px solid var(--border)', borderRadius: 12, boxShadow: 'var(--shadow)',
}
const h1: CSSProperties = { fontSize: '1.15rem', margin: '0 0 10px' }
const p: CSSProperties = { fontSize: '.88rem', margin: '0 0 12px' }
const text = (e: unknown) => (e instanceof Error ? e.message : 'Request failed')

export function AgentApprove() {
  const [q] = useSearchParams()
  const code = q.get('code') ?? ''
  const [ask, setAsk] = useState<Ask | null>(null)
  const [app, setApp] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [done, setDone] = useState<{ yes: boolean; app?: { slug: string; name: string } | null } | null>(null)
  const url = `/api/agent-access/requests/${encodeURIComponent(code)}`

  const load = useCallback(() => adminApi.get<Ask>(url).then(a => {
    setAsk(a)
    setApp(a.suggested ?? (a.apps.length === 1 ? a.apps[0].slug : ''))
  }).catch(e => setError(text(e))), [url])
  useEffect(() => { if (code) void load(); else setError('This link is not complete.') }, [code, load])

  async function answer(yes: boolean) {
    setBusy(true)
    setError('')
    try {
      const r = await adminApi.post<{ app: { slug: string; name: string } | null }>(url, yes ? { decision: 'approve', app } : { decision: 'deny' })
      setDone({ yes, app: r.app })
    } catch (e) { setError(text(e)) } finally { setBusy(false) }
  }

  if (done) {
    return (
      <div style={card}>
        <h1 style={h1}>{done.yes ? 'Approved' : 'Refused'}</h1>
        <p style={p}>{done.yes
          ? <>The agent now has the sandbox of <strong>{done.app?.name}</strong>. Go back to it; it carries on by itself. You can end its access on the app's page.</>
          : 'The agent gets no access. You can close this page.'}</p>
        {done.yes && done.app && <a className="btn btn-sm" href={`/app?slug=${encodeURIComponent(done.app.slug)}`}>Open the app's page</a>}
      </div>
    )
  }
  if (!ask) return <div style={card}>{error ? <><h1 style={h1}>Agent access</h1><p role="alert" style={p}>{error}</p></> : 'Loading...'}</div>
  if (ask.status !== 'pending') return <div style={card}><h1 style={h1}>Agent access</h1><p style={p}>This request already has an answer. If the agent still waits, ask it to ask again.</p></div>

  const minutes = Math.max(0, Math.round((Date.now() - serverDate(ask.created_at).getTime()) / 60_000))
  return (
    <div style={card}>
      <h1 style={h1}>Let an AI agent work on your app?</h1>
      <p style={p}>
        It calls itself <strong style={{ overflowWrap: 'anywhere' }}>{ask.agent_name || 'an AI agent'}</strong> and asked {minutes < 1 ? 'just now' : `${minutes} min ago`}
        {ask.ip && <> from <span style={{ fontFamily: 'monospace' }}>{ask.ip}</span></>}.
      </p>
      <div style={{ textAlign: 'center', padding: '12px 0', margin: '0 0 12px', background: 'var(--surface2)', borderRadius: 8 }}>
        <div style={{ fontSize: '.78rem', color: 'var(--dim)' }}>Your agent shows this code</div>
        <div style={{ fontFamily: 'monospace', fontSize: '1.6rem', letterSpacing: '.08em' }}>{ask.code}</div>
      </div>
      <p role="note" style={{ ...p, fontSize: '.82rem', padding: '8px 10px', borderRadius: 6, border: '1px solid var(--yellow-text, #a16207)', color: 'var(--yellow-text, #a16207)' }}>
        Approve only if you are working with an agent right now and it shows the same code. If someone sent you this link, refuse.
      </p>
      {ask.apps.length === 0 ? <p style={p}>You own no app here, so you cannot give access. Ask the app's owner to open this link.</p> : (
        <label style={{ display: 'block', fontSize: '.85rem', margin: '0 0 12px' }}>
          App
          <select className="editable" value={app} onChange={e => setApp(e.target.value)} style={{ display: 'block', width: '100%', marginTop: 4, padding: 8 }}>
            <option value="">Choose an app</option>
            {ask.apps.map(a => <option key={a.slug} value={a.slug}>{a.name} ({a.slug}){a.mine ? '' : ', not yours'}</option>)}
          </select>
        </label>
      )}
      {ask.asked_app && !ask.suggested && ask.apps.length > 0 && <p style={{ ...p, fontSize: '.82rem', color: 'var(--dim)' }}>It asked for "{ask.asked_app}", which is not one of your apps.</p>}
      <p style={p}>For {ask.key_hours} hours it can read and change this app's code, deploy to its sandbox and read its logs. It cannot read secret values, reach other apps or change production.
        {ask.apps.find(a => a.slug === app)?.shared_database && ' The sandbox of this app uses the production database, so code it deploys there can change real data.'}</p>
      {error && <p role="alert" style={{ ...p, color: 'var(--red)' }}>{error}</p>}
      <div style={{ display: 'flex', gap: 10 }}>
        <button className="btn btn-accent" disabled={busy || !app} onClick={() => answer(true)}>{busy ? 'Saving…' : 'Approve'}</button>
        <button className="btn" disabled={busy} onClick={() => answer(false)}>Refuse</button>
      </div>
    </div>
  )
}
