import { useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { useFlash, FocusTextarea, FocusInput } from '../formHelpers'
import { UpgradeForm, type LicenceRequest } from './UpgradeForm'
import { LICENCE_CONTACT_URL, LICENCE_TERMS_URL, announceLicenceChanged, type AppsLimit } from './appsLimit'

export type Status = {
  request?: LicenceRequest | null
  licence: { present: boolean; valid: boolean; reason: string | null; licensee: string | null; expires_at: string | null; in_grace: boolean; trial?: boolean }
  apps?: AppsLimit
  install_id: string
}

const day = (iso: string | null) => (iso ? iso.slice(0, 10) : '')

/** Within 30 days of the end, or past it: the renewal form opens by itself. */
const endsSoon = (iso: string | null) => !!iso && Date.parse(iso) - Date.now() < 30 * 864e5

function AppsLine({ apps, licence }: { apps: AppsLimit; licence: Status['licence'] }) {
  if (!apps.unlimited && apps.limit != null) {
    return (
      <div>
        Apps: <b>{apps.count} of {apps.limit}</b>
        {apps.at_limit && <span style={{ color: 'var(--yellow, #f59e0b)' }}> (limit reached: existing apps keep running, new apps cannot be added)</span>}
      </div>
    )
  }
  if (apps.source === 'trial') return <div>Apps: <b>{apps.count}</b>, unlimited during the trial, until {day(licence.expires_at)}.</div>
  return <div>Apps: <b>{apps.count}</b>, unlimited. Licensed to <b>{licence.licensee}</b>.</div>
}

/**
 * AppCrane licence (/api/pro): how many apps this server has against its
 * limit, the install ID a licence is issued for, a self-service trial key,
 * and paste / remove.
 */
export function ProCard() {
  const [status, setStatus] = useState<Status | null>(null)
  const [text, setText] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [saved, flashSaved] = useFlash()
  const [email, setEmail] = useState('')
  const [trialBusy, setTrialBusy] = useState(false)
  const [trialSent, setTrialSent] = useState<string | null>(null)
  const [trialError, setTrialError] = useState<string | null>(null)

  useEffect(() => { adminApi.get<Status>('/api/pro').then(setStatus).catch(() => {}) }, [])

  async function run(action: () => Promise<Status>) {
    setBusy(true); setError(null)
    try {
      setStatus(await action())
      announceLicenceChanged()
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
    if (!window.confirm('Remove the licence from this server? Existing apps keep running, but no new app can be added above the free limit.')) return
    run(() => adminApi.del<Status>('/api/pro/licence'))
  }

  async function startTrial(e: React.FormEvent) {
    e.preventDefault()
    setTrialBusy(true); setTrialError(null); setTrialSent(null)
    try {
      const r = await adminApi.post<{ status: string; email: string }>('/api/pro/trial', { email: email.trim() })
      setTrialSent(r.email || email.trim())
    } catch (err) {
      setTrialError(err instanceof Error ? err.message : 'Request failed')
    } finally {
      setTrialBusy(false)
    }
  }

  const lic = status?.licence
  const fullLicence = !!(lic?.present && lic.valid && !lic.trial)
  const freeLimit = status?.apps?.source === 'free' && status.apps.limit != null ? status.apps.limit : 5
  return (
    <div className="setting-card">
      <h3>AppCrane licence</h3>
      <p>
        Every AppCrane feature is free except single sign-on through an outside identity provider
        (OIDC, Google, Microsoft, Okta, SAML, SCIM) and embedding (other websites showing apps in a frame, the
        Launcher API, sign-in inside another site's frame). Without a licence a server can have up to {freeLimit} apps,
        offers no single sign-on and lets no other website frame its apps; a licence raises the app limit (Pro: 25 apps) or removes it (Unlimited), turns both on and lets you use your own branding. Apps above the limit keep running and deploying; only
        adding a new app is refused. Backups, AppCrane's own sign-in (password and two-factor, API keys, the sign-in in front of apps) and its own app launcher are free.
      </p>
      {status && (
        <div style={{ fontSize: '.85rem', marginBottom: 8 }}>
          {status.apps && lic && <AppsLine apps={status.apps} licence={lic} />}
          {!lic?.present && <div>No licence.</div>}
          {lic?.present && lic.valid && (
            <div>
              {lic.trial ? 'Trial licence' : <>Licensed to <b>{lic.licensee}</b></>}, valid until {day(lic.expires_at)}.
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
            This server's install ID (send it when you ask for a licence): <code>{status.install_id}</code>
          </div>
        </div>
      )}

      {status && <UpgradeForm request={status.request ?? null} renew={fullLicence} soon={endsSoon(lic?.expires_at ?? null)} onStatus={s => { setStatus(s); announceLicenceChanged() }} />}

      {status && !fullLicence && (
        <form onSubmit={startTrial} style={{ margin: '10px 0', fontSize: '.85rem' }}>
          <div style={{ fontWeight: 600, marginBottom: 4 }}>Start a 30-day trial</div>
          <div style={{ color: 'var(--dim)', marginBottom: 6 }}>
            A trial key allows any number of apps for 30 days. We email a link to the address you enter; open it to get the key.
          </div>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
            <FocusInput
              type="email"
              required
              value={email}
              onChange={e => setEmail(e.target.value)}
              placeholder="you@example.com"
              aria-label="Email address for the trial key"
              style={{ flex: '1 1 220px', maxWidth: 320 }}
            />
            <button type="submit" className="btn" disabled={trialBusy || !email.trim()}>
              {trialBusy ? 'Sending...' : 'Email me a trial link'}
            </button>
          </div>
          {trialSent && <div style={{ color: 'var(--green, #22c55e)', marginTop: 6 }}>Link sent to {trialSent}. Open it, copy the key and paste it below.</div>}
          {trialError && <div style={{ color: 'var(--red)', marginTop: 6 }}>{trialError}</div>}
        </form>
      )}

      <FocusTextarea
        value={text}
        onChange={e => setText(e.target.value)}
        placeholder="Or paste a licence key (appcrane-pro-...)"
        style={{ minHeight: 70, fontFamily: 'monospace', fontSize: '.8rem', width: '100%' }}
      />
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginTop: 6 }}>
        <button className="btn btn-accent" onClick={save} disabled={busy || !text.trim()}>{busy ? 'Saving...' : 'Save'}</button>
        {lic?.present && <button className="btn" onClick={remove} disabled={busy}>Remove</button>}
        <a href={LICENCE_CONTACT_URL} target="_blank" rel="noopener noreferrer">No internet on this server? Ask with the contact form</a>
        {saved && <span className="saved-msg">Saved</span>}
      </div>
      {error && <div style={{ fontSize: '.82rem', color: 'var(--red)', marginTop: 6 }}>{error}</div>}
      <div style={{ fontSize: '.78rem', color: 'var(--dim)', marginTop: 8 }}>
        Adding a licence or trial key accepts the <a href={LICENCE_TERMS_URL} target="_blank" rel="noopener noreferrer">licence key terms</a>. AppCrane itself is licensed under the Elastic License 2.0.
      </div>
    </div>
  )
}
