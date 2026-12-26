import { useEffect, useState } from 'react'
import { PasswordInput } from './secret/PasswordInput'

/** The token of a one-time sign-in link (/login#setup=…, printed by the installer), or ''. */
export function setupToken(): string {
  return /^#setup=([A-Za-z0-9_-]{43})$/.exec(window.location.hash)?.[1] || ''
}

async function post<T>(path: string, body: Record<string, string>): Promise<T> {
  const res = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data.error?.message || 'Something went wrong. Try again.')
  return data as T
}

/** First sign-in on a new server: choose a password, then the normal sign-in runs with it. */
export function SetupPassword({ token, onDone, onCancel }: { token: string; onDone: (email: string, password: string) => void; onCancel: () => void }) {
  const [who, setWho] = useState<{ name: string; email: string } | null>(null)
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    post<{ name: string; email: string }>('/api/setup/link/check', { token }).then(setWho).catch(e => setError(e.message))
  }, [token])

  async function save(e: React.FormEvent) {
    e.preventDefault()
    setBusy(true); setError('')
    try {
      const { email } = await post<{ email: string }>('/api/setup/link', { token, password })
      onDone(email, password)
    } catch (x) { setError(x instanceof Error ? x.message : 'Something went wrong. Try again.'); setBusy(false) }
  }

  return (
    <div style={{ marginTop: 12 }}>
      {who && <p style={{ color: 'var(--dim)', marginBottom: 14, fontSize: '.9rem' }}>Your server is ready. Choose a password for {who.email}, at least 12 characters.</p>}
      {error && <div className="login-error" role="alert">{error}</div>}
      {who && (
        <form onSubmit={save}>
          <input type="email" value={who.email} readOnly autoComplete="username" aria-label="E-mail" style={{ width: '100%', marginBottom: 8 }} />
          <div style={{ marginBottom: 12 }}><PasswordInput label="password" placeholder="New password" autoComplete="new-password" autoFocus minLength={12} required
            value={password} onChange={e => setPassword(e.target.value)} style={{ width: '100%' }} /></div>
          <button className="btn btn-accent" disabled={busy || password.length < 12} style={{ width: '100%', padding: 10 }}>{busy ? 'Saving…' : 'Save and sign in'}</button>
        </form>
      )}
      {error && !who && (
        <button type="button" className="btn" onClick={onCancel} style={{ width: '100%', padding: 10 }}>Go to the sign-in page</button>
      )}
    </div>
  )
}
