import { useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { useFlash, FocusTextarea } from '../formHelpers'

type Feature = 'audit_streams' | 'gvisor' | 'egress' | 'coder'
type Status = {
  package: { installed: boolean; version: string | null; error: string | null }
  licence: { present: boolean; valid: boolean; reason: string | null; licensee: string | null; expires_at: string | null; in_grace: boolean; features: string[] }
  enforced: boolean
  features: Record<Feature, { licensed: boolean; source: string; installed?: boolean; error?: string | null }>
  install_id: string
}

const CONTACT = 'https://appcrane.dev/contact.html'
const NAMES: Record<Feature, string> = {
  audit_streams: 'Audit streams (send audit events to a SIEM)',
  gvisor: 'gVisor sandboxed containers',
  egress: 'Outbound access control (egress allow-lists)',
  coder: 'Coder, Ask and AI agent runs',
}

const day = (iso: string | null) => (iso ? iso.slice(0, 10) : '')

/**
 * AppCrane Pro licence (/api/pro): what this server's licence covers, the
 * install ID a licence is issued for, and paste / remove. Nothing is switched
 * off without a licence yet.
 */
export function ProCard() {
  const [status, setStatus] = useState<Status | null>(null)
  const [text, setText] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [saved, flashSaved] = useFlash()

  useEffect(() => { adminApi.get<Status>('/api/pro').then(setStatus).catch(() => {}) }, [])

  async function run(action: () => Promise<Status>) {
    setBusy(true); setError(null)
    try {
      setStatus(await action())
      setText('')
      flashSaved()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Request failed')
    } finally {
      setBusy(false)
    }
  }

  const save = () => run(() => adminApi.put<Status>('/api/pro/licence', { licence: text.trim() }))
  const remove = () => {
    if (!window.confirm('Remove the AppCrane Pro licence from this server?')) return
    run(() => adminApi.del<Status>('/api/pro/licence'))
  }

  const lic = status?.licence
  return (
    <div className="setting-card">
      <h3>AppCrane Pro</h3>
      <p>
        A licence key unlocks the AppCrane Pro features on this server. The licence is not checked yet: a feature
        runs when it is built in or its Pro package files are installed. This card shows what your licence covers.
      </p>
      {status && (
        <div style={{ fontSize: '.85rem', marginBottom: 8 }}>
          {!lic?.present && <div>No licence.</div>}
          {lic?.present && lic.valid && (
            <div>
              Licensed to <b>{lic.licensee}</b>, valid until {day(lic.expires_at)}.
              {lic.in_grace && (
                <div style={{ color: 'var(--yellow, #f59e0b)' }}>
                  This licence expired on {day(lic.expires_at)}. It keeps working for a short grace period; request a renewal now.
                </div>
              )}
            </div>
          )}
          {lic?.present && !lic.valid && (
            <div style={{ color: 'var(--red)' }}>The saved licence is not valid: {lic.reason}.</div>
          )}
          <div style={{ color: 'var(--dim)', marginTop: 4 }}>
            Pro package: {status.package.installed ? `installed, version ${status.package.version}` : 'not installed'}
            {status.package.error && <span style={{ color: 'var(--red)' }}> ({status.package.error})</span>}
          </div>
          <ul style={{ margin: '6px 0', paddingLeft: 18 }}>
            {(Object.keys(NAMES) as Feature[]).map(f => (
              <li key={f}>
                {NAMES[f]}: {status.features[f]?.licensed ? 'Included in your licence' : <span style={{ color: 'var(--dim)' }}>Not licensed</span>}
                {status.features[f]?.source === 'overlay'
                  ? (status.features[f]?.installed ? ' (installed)' : <span style={{ color: 'var(--yellow, #f59e0b)' }}> (not installed: off on this server)</span>)
                  : <span style={{ color: 'var(--dim)' }}> (built in for now)</span>}
                {status.features[f]?.error && <span style={{ color: 'var(--red)' }}> ({status.features[f]?.error})</span>}
              </li>
            ))}
          </ul>
          <div style={{ color: 'var(--dim)' }}>
            This server's install ID (send it when you ask for a licence): <code>{status.install_id}</code>
          </div>
        </div>
      )}
      <FocusTextarea
        value={text}
        onChange={e => setText(e.target.value)}
        placeholder="Paste a licence key (appcrane-pro-1...)"
        style={{ minHeight: 70, fontFamily: 'monospace', fontSize: '.8rem', width: '100%' }}
      />
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginTop: 6 }}>
        <button className="btn btn-accent" onClick={save} disabled={busy || !text.trim()}>{busy ? 'Saving...' : 'Save'}</button>
        {lic?.present && <button className="btn" onClick={remove} disabled={busy}>Remove</button>}
        <a href={CONTACT} target="_blank" rel="noopener noreferrer">Request a licence key</a>
        {saved && <span className="saved-msg">Saved</span>}
      </div>
      {error && <div style={{ fontSize: '.82rem', color: 'var(--red)', marginTop: 6 }}>{error}</div>}
    </div>
  )
}
