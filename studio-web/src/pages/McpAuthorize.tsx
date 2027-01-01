import { useEffect, useState } from 'react'
import { adminApi, ApiError } from '../adminApi'
import { useMe } from '../hooks/useMe'
import { PasswordInput } from '../components/secret/PasswordInput'
import { ConsentChoices, choiceBody, startChoice, type Choice, type Choices, type Preset } from '../components/oauth/ConsentChoices'

interface AuthRequest {
  client_name: string
  client_verified: boolean
  client_id_document: { url: string; host: string; client_uri: string | null; logo_uri: string | null } | null
  requested_scopes: string[] | null
  blueprints: Preset[]
  app_endpoint: { slug: string; env: string } | null
  choices: Choices
  client_blueprint: string | null
  redirect_uri: string
  redirect_host: string | null
  loopback: boolean
  scope: string
  read_only_requested: boolean
  expires_at: string
  access: { role: string | null; lines_full: string[]; lines_read_only: string[]; lifetime_days: number }
  reauth: { required: boolean; reason: 'api_key' | 'view_as' | 'stale_session' | null; has_password: boolean; fresh_minutes: number }
}

/**
 * MCP OAuth consent screen (/mcp/authorize?request=...). /oauth/authorize
 * validated the client and its redirect URI and sends the signed-in user here;
 * the decision goes to POST /api/oauth/authorize-requests/:id and the browser
 * then follows the returned redirect back to the client.
 */
export function McpAuthorize() {
  const me = useMe()
  const id = new URLSearchParams(window.location.search).get('request') || ''
  const [req, setReq] = useState<AuthRequest | null>(null)
  const [error, setError] = useState('')
  const [readOnly, setReadOnly] = useState(false)
  const [busy, setBusy] = useState(false)
  const [password, setPassword] = useState('')
  const [choice, setChoice] = useState<Choice | null>(null)

  useEffect(() => {
    if (!id) { setError('This page needs a connection request. Start again from the app.'); return }
    adminApi.get<AuthRequest>(`/api/oauth/authorize-requests/${encodeURIComponent(id)}`)
      .then(r => { setReq(r); setReadOnly(r.read_only_requested); setChoice(startChoice(r.choices, r.read_only_requested)) })
      .catch(e => setError(e?.message || 'Could not load the connection request'))
  }, [id])

  const decide = async (decision: 'approve' | 'deny') => {
    setBusy(true)
    setError('')
    try {
      const r = await adminApi.post<{ redirect_to: string }>(
        `/api/oauth/authorize-requests/${encodeURIComponent(id)}`,
        decision === 'approve'
          ? { decision, ...(password ? { password } : {}), ...(choice && !req?.app_endpoint ? choiceBody(choice) : { read_only: readOnly }) }
          : { decision },
      )
      window.location.assign(r.redirect_to)
    } catch (e) {
      if (e instanceof ApiError && e.code === 'REAUTH_REQUIRED' && req) setReq({ ...req, reauth: { ...req.reauth, required: true } })
      setError(e instanceof Error ? e.message : String(e))
      setBusy(false)
    }
  }

  // Sign in again: end this session and come back to the same request.
  const signInAgain = async () => {
    try { await adminApi.post('/api/identity/logout', {}) } catch (_) { /* the session may already be gone */ }
    try { localStorage.removeItem('cc_identity_token') } catch (_) { /* storage blocked */ }
    window.location.assign(`/login?redirect=${encodeURIComponent(window.location.pathname + window.location.search)}`)
  }

  if (error && !req) {
    return <div className="consent-card"><h1>Connection request</h1><p role="alert">{error}</p></div>
  }
  if (!req) return <div className="consent-card">Loading...</div>

  const r = req.reauth
  const c = choice
  const appPicker = !req.app_endpoint && c
  const nothingPicked = !!appPicker && !c.all && c.apps.length === 0
  const everything = !!appPicker && c.all && c.level === 'full' && c.preset == null && !req.client_blueprint
  return (
    <div className="consent-card">
      <h1>Connect {req.client_name} to AppCrane?</h1>
      <ClientIdentity doc={req.client_id_document} />
      <div role="note" className={req.client_verified ? 'consent-note' : 'consent-note warn'}>
        {req.loopback
          ? <p>Approve only if you just started this yourself, in a program on this computer.</p>
          : <p>It sends you back to <strong>{req.redirect_host || req.redirect_uri}</strong>. Approve only if you know that address.</p>}
        {!req.client_verified && <p>"{req.client_name}" is the name it gave itself; nobody has checked it.</p>}
        <p><code>{req.redirect_uri}</code></p>
      </div>
      {appPicker ? (
        <>
          <ConsentChoices choices={req.choices} presets={req.blueprints.filter(b => !b.builtin)} pinned={req.client_blueprint} readOnly={req.read_only_requested} value={c} onChange={setChoice} />
          {req.requested_scopes && <p className="consent-hint" style={{ marginBottom: 12 }}>It asked only for <code>{req.requested_scopes.join(' ')}</code>, so it gets no more than that.</p>}
          {everything && (
            <div role="note" className="consent-note warn">
              <p><strong>This is as much as you can do yourself{req.access.role === 'platform_admin' ? ', as a platform admin' : ''}.</strong></p>
              <ul className="consent-full">{req.access.lines_full.slice(0, -1).map(l => <li key={l}>{l}</li>)}</ul>
            </div>
          )}
        </>
      ) : req.app_endpoint && (
        <>
          <p style={{ fontSize: '.88rem' }}>It will use the tools of <strong>{req.app_endpoint.slug}</strong> ({req.app_endpoint.env}) as {me?.user?.name || 'you'}, and nothing else.</p>
          {!req.read_only_requested && (
            <label className="consent-seg" style={{ margin: '12px 0' }}>
              <input type="checkbox" checked={readOnly} onChange={e => setReadOnly(e.target.checked)} />Let it look only, and change nothing
            </label>
          )}
        </>
      )}
      {r.required && (
        <div role="note" style={{ fontSize: '.82rem', margin: '12px 0', padding: '8px 10px', borderRadius: 6, background: 'var(--surface2)' }}>
          {r.reason === 'api_key' ? (
            <p style={{ margin: 0 }}>You are signed in with an API key, which cannot approve a connection. Sign in with your password or SSO to approve.</p>
          ) : r.reason === 'view_as' ? (
            <p style={{ margin: 0 }}>You are viewing AppCrane as another role. Stop viewing as before you approve.</p>
          ) : (
            <p style={{ margin: '0 0 6px' }}>Confirm it is you: approving needs a sign-in from the last {r.fresh_minutes} minutes.</p>
          )}
          {r.reason === 'stale_session' && r.has_password && (
            <label style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              Password
              <PasswordInput label="password" autoComplete="current-password" value={password} onChange={e => setPassword(e.target.value)} style={{ flex: 1 }} />
            </label>
          )}
          {r.reason !== 'view_as' && (
            <button type="button" className="btn btn-xs" style={{ marginTop: 6 }} onClick={signInAgain} disabled={busy}>Sign in again</button>
          )}
        </div>
      )}
      {error && <p role="alert" style={{ color: 'var(--red)', fontSize: '.82rem' }}>{error}</p>}
      <div className="consent-actions">
        <button type="button" className="btn" onClick={() => decide('deny')} disabled={busy}>Deny</button>
        <button type="button" className="btn btn-primary" onClick={() => decide('approve')}
          disabled={busy || nothingPicked || (r.required && !(r.reason === 'stale_session' && r.has_password && password))}>Approve</button>
      </div>
    </div>
  )
}

/** Where a metadata-document client's identity comes from: the host of its client_id URL. */
function ClientIdentity({ doc }: { doc: AuthRequest['client_id_document'] }) {
  if (!doc) return null
  return (
    <div role="note" style={{ display: 'flex', gap: 10, alignItems: 'center', fontSize: '.85rem', margin: '0 0 10px', padding: '8px 10px', borderRadius: 6, background: 'var(--surface2)' }}>
      {doc.logo_uri && <img src={doc.logo_uri} alt="" width={32} height={32} referrerPolicy="no-referrer" style={{ borderRadius: 6 }} />}
      <div>
        Published by <strong style={{ fontFamily: 'monospace', fontSize: '1rem' }}>{doc.host}</strong>
        <div style={{ fontSize: '.72rem', fontFamily: 'monospace', color: 'var(--dim)', wordBreak: 'break-all' }}>{doc.url}</div>
      </div>
    </div>
  )
}
