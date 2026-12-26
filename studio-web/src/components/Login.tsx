import { useEffect, useRef, useState } from 'react'
import { useAuth } from '../hooks/useAuth'
import { useBranding } from '../lib/branding'
import { isSafeRedirect } from '../utils/safeRedirect'
import { redeemSsoCode } from '../utils/ssoHandoff'
import { PasswordInput } from './secret/PasswordInput'
import {
  POPUP_FEATURES, POPUP_NAME, SSO_CHANNEL, browserWaitDeps, isFramed, popupStartUrl,
  reloadTargetAfterSignIn, signInPlan, waitForPopupSignIn, type SsoProvider,
} from '../utils/popupSignIn'
import { EnrollPanel, type EnrollmentStart } from './mfa/EnrollPanel'
import { RecoveryCodes } from './mfa/RecoveryCodes'
import { takeSignedOutMessage } from './mfa/idle'
import { GoogleG } from './sso/GoogleG'
import { SetupPassword, setupToken } from './SetupPassword'
import { useGuestSignInLink } from './useGuestSignInLink'
import { ssoErrorText } from './sso/ssoErrorText'
import { SSO_POPUP_PARAM, capturingMfaStep, tellOpenerFrame, type SsoMfaStep } from './sso/ssoMfaHandoff'

/**
 * v2.7.8: the cc_token cookie is now httpOnly and set entirely by the
 * server — on the password-login response, the set-password response, and
 * the OIDC/SAML callback redirects. The SPA no longer writes it (it can't
 * read an httpOnly cookie anyway); AdminApp re-establishes it on load via
 * POST /api/identity/refresh-cookie. So there's no client-side setAuthCookie.
 */

/**
 * v2.5.14 — single canonical login.
 *
 * Replaces the dual /login (docs/login.html) + SPA-Login.tsx duplication.
 * Email/username + password is the first-class path; the API-key paste
 * box is a small disclosure for legacy / break-glass cases.
 *
 * SSO callback handling absorbed from docs/login.html so the OIDC and
 * SAML flows still work without the legacy HTML page in the loop:
 *   - ?sso_code=… (also used by SAML callbacks) → clean URL, exchange it for
 *     the session token (utils/ssoHandoff.ts) + go to ?redirect= or /applications
 *   - ?oidc_token=… → removed, never stored: a session from a URL is how a
 *     victim got signed in as an attacker
 *   - ?sso_error=… / ?saml_error=… → a code, rendered as fixed text
 *     (sso/ssoErrorText.ts); nothing else from the URL is shown
 *   - the handoff answers with an MFA step instead of a token for a user with
 *     AppCrane MFA enrolled → the same code prompt password sign-in uses
 *     (sso/ssoMfaHandoff.ts); ?sso_popup=1 means this is the popup of a framed
 *     sign-in, which tells the frame and closes once the code is accepted
 *   - ?redirect=… → preserved and used after successful password login
 *
 * Inside an iframe (an embedded app's sign-in step) the IdP refuses to be
 * framed, so SSO opens in a top-level popup instead — see utils/popupSignIn.ts.
 * Password sign-in stays in the frame.
 */
const ssoBtnLayout = { display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 10 } as const

// reason 'unlicensed' + help: a provider is saved but this server has no AppCrane
// Pro licence, so SSO is off (server/services/ssoLicence.js, v2.189.0).
interface SsoCfg { enabled?: boolean; provider_name?: string; google?: boolean; reason?: string; help?: string }

type PopupState = 'idle' | 'waiting' | 'blocked' | 'failed' | 'timeout'
// Second step of password or SSO sign-in (server/routes/mfa.js). The first step
// passed; no session exists until a code (or first-time enrollment) passes.
// `popup`: this window is the SSO popup of a framed sign-in.
type MfaStep =
  | { kind: 'verify'; token: string; rememberDays: number; popup?: boolean }
  | { kind: 'enroll'; token: string; start: EnrollmentStart | null }
  | { kind: 'codes'; codes: string[] }

export function Login() {
  const brand = useBranding()
  const { setKey } = useAuth()
  const [showKey, setShowKey] = useState(false)
  const [login, setLogin] = useState('')
  const [password, setPassword] = useState('')
  const [keyVal, setKeyVal] = useState('')
  const [error, setError] = useState('')
  // v2.5.15: SSO entry-point buttons. Fetched from the public
  // /api/auth/oidc/config and /api/auth/saml/config, shown only when the
  // provider is enabled. Clicking goes through /api/auth/{oidc,saml}/start
  // which redirects to the IdP; the IdP comes back to /login (now
  // forwarded to /applications) with ?sso_code=… that the useEffect
  // above absorbs.
  const [oidc, setOidc] = useState<SsoCfg>({})
  const [saml, setSaml] = useState<SsoCfg>({})
  // v2.7.0: SSO-only mode. When SSO sign-in is required, hide the password
  // form and the API-key paste entirely — the IdP button is the only browser
  // login path; the server refuses the others too. Break-glass is
  // `crane sso enforce off` on the host.
  // v2.7.3: tri-state (null = policy not yet fetched). We must NOT render the
  // password form before we know — otherwise an SSO-only instance briefly
  // flashes the username/password screen until the fetch resolves. While
  // null we render a tiny loading line instead.
  const guestHref = useGuestSignInLink()
  const [ssoOnly, setSsoOnly] = useState<boolean | null>(null)
  const [popupState, setPopupState] = useState<PopupState>('idle')
  const [popupHref, setPopupHref] = useState('')
  const waitRef = useRef<{ cancel: () => void } | null>(null)
  const [mfa, setMfa] = useState<MfaStep | null>(null)
  const [mfaCode, setMfaCode] = useState('')
  const [mfaBusy, setMfaBusy] = useState(false)
  const [rememberDevice, setRememberDevice] = useState(false)
  const [notice] = useState<string | null>(() => takeSignedOutMessage())
  const [popupDone, setPopupDone] = useState(false)
  const [setup, setSetup] = useState(setupToken)
  const leaveSetup = () => { setSetup(''); window.history.replaceState(null, '', window.location.pathname) }

  const plan = signInPlan({ framed: isFramed(window), ssoEnabled: !!(oidc.enabled || saml.enabled), ssoOnly: !!ssoOnly })

  // "Require SSO sign-in" is on unless an admin stored 'false', and in force
  // only while a provider is enabled (server/services/authPolicy.js). So the
  // policy is known only once all three answers are in.
  useEffect(() => {
    const json = (u: string) => fetch(u).then(r => r.json()).catch(() => null)
    Promise.all([json('/api/auth/oidc/config'), json('/api/auth/saml/config'), json('/api/settings/auth_sso_only')])
      .then(([o, s, setting]) => {
        const oc: SsoCfg = o || {}
        const sc: SsoCfg = s || {}
        setOidc(oc)
        setSaml(sc)
        setSsoOnly(setting?.value !== 'false' && !!(oc.enabled || sc.enabled))
      })
  }, [])

  useEffect(() => () => waitRef.current?.cancel(), [])

  function startOidc() {
    const redirect = new URLSearchParams(window.location.search).get('redirect')
      // Relative, not origin-prefixed: v2.38.0 validates this server-side and
      // an absolute URL — even our own origin — is refused, which silently
      // dropped the deep link and fell back to /launch anyway.
      || '/launch'
    window.location.href = '/api/auth/oidc/start?redirect=' + encodeURIComponent(redirect)
  }
  function startSaml() {
    const redirect = new URLSearchParams(window.location.search).get('redirect')
      // Relative, not origin-prefixed: v2.38.0 validates this server-side and
      // an absolute URL — even our own origin — is refused, which silently
      // dropped the deep link and fell back to /launch anyway.
      || '/launch'
    window.location.href = '/api/auth/saml/start?redirect=' + encodeURIComponent(redirect)
  }

  // Framed: listen for the popup finishing, then reload the frame into the
  // validated redirect target (the app), or in place when there is none.
  function listenForPopup() {
    waitRef.current?.cancel()
    setPopupState('waiting')
    const wait = waitForPopupSignIn(browserWaitDeps())
    waitRef.current = wait
    wait.done.then(result => {
      if (result === 'signed-in') {
        const target = reloadTargetAfterSignIn(window.location.search, isSafeRedirect)
        if (target) window.location.replace(target)
        else window.location.reload()
      } else if (result === 'failed') {
        setPopupState('failed')
      } else if (result === 'timeout') {
        setPopupState('timeout')
      }
    })
  }
  function startPopup(provider: SsoProvider) {
    const redirect = new URLSearchParams(window.location.search).get('redirect') || '/launch'
    const href = popupStartUrl(provider, redirect)
    setPopupHref(href)
    const win = window.open(href, POPUP_NAME, POPUP_FEATURES)
    if (!win) { setPopupState('blocked'); return }
    listenForPopup()
  }

  // Read SSO callback / redirect query params on mount. Both providers send
  // ?sso_code=…, which we exchange for the bearer and store as cc_identity_token
  // (same key the unified login uses), then forward to the redirect target.
  useEffect(() => {
    const params = new URLSearchParams(window.location.search)
    const ssoErr = params.get('sso_error') || params.get('saml_error')
    if (ssoErr) {
      setError(ssoErrorText(ssoErr))
      const url = new URL(window.location.href)
      url.searchParams.delete('sso_error')
      url.searchParams.delete('saml_error')
      window.history.replaceState({}, '', url.toString())
      return
    }
    const ssoCode = params.get('sso_code')
    if (ssoCode || params.has('oidc_token')) {
      // cc_token cookie was already set httpOnly by the SSO callback redirect.
      //
      // Scrub these from the address bar BEFORE navigating anywhere. The code is
      // useless to anyone else, and a stale token is never read, but neither
      // belongs in a Referer.
      // Referrer-Policy is strict-origin-when-cross-origin, so a SAME-ORIGIN
      // hop sends the FULL current URL as Referer — and tenant apps are served
      // same-origin at /<slug>. Following a deep link with a credential still
      // in the URL hands it to that app's container in its access logs, which an
      // attacker can harvest by deploying an app and sending victims
      // /login?redirect=/theirapp/.
      //
      // This was unreachable until v2.38.0: the SSO callbacks only ever
      // forwarded absolute `http…` values, which isSafeRedirect rejects, so the
      // scrubbing else-branch always ran. Restoring relative deep links made
      // the other branch live, so the scrub has to precede both.
      const url = new URL(window.location.href)
      url.searchParams.delete('oidc_token')
      url.searchParams.delete('sso_code')
      window.history.replaceState({}, '', url.pathname + url.search + url.hash)
      if (!ssoCode) return

      const popup = params.get(SSO_POPUP_PARAM) === '1'
      const got: { step: SsoMfaStep | null } = { step: null }
      const capture = capturingMfaStep((u, init) => fetch(u, init), step => { got.step = step })
      redeemSsoCode(ssoCode, { fetch: capture, store: localStorage }).then(ok => {
        if (!ok && got.step) {
          setMfa({ kind: 'verify', token: got.step.token, rememberDays: got.step.rememberDays, popup })
          return
        }
        if (!ok) {
          setError('SSO failed: this sign-in link is not valid in this browser. Sign in again.')
          if (popup) tellOpenerFrame(window, SSO_CHANNEL, 'sign-in-failed')
          return
        }
        const redirect = params.get('redirect')
        // v2.35.0: `//attacker.com` passes startsWith('/') — see safeRedirect.ts.
        if (isSafeRedirect(redirect)) {
          window.location.replace(redirect as string)
        } else {
          url.searchParams.delete('redirect')
          window.location.replace(url.pathname + url.search + url.hash)
        }
      })
    }
  }, [])

  function postLoginRedirect() {
    const redirect = new URLSearchParams(window.location.search).get('redirect')
    if (isSafeRedirect(redirect)) {
      window.location.replace(redirect as string)
    } else {
      window.location.reload()
    }
  }

  const doKeyLogin = () => {
    if (!keyVal.trim()) return
    setKey(keyVal.trim())
    postLoginRedirect()
  }

  // `who` and `pw` come from a first password just chosen (SetupPassword).
  const doPassLogin = async (who = login, pw = password) => {
    if (!who || !pw) return
    setError('')
    try {
      const res = await fetch('/api/identity/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ login: who, password: pw }),
      })
      const data = await res.json()
      if (data?.mfa_token && data.error?.code === 'MFA_REQUIRED') { setPassword(''); setRememberDevice(false); setMfa({ kind: 'verify', token: data.mfa_token, rememberDays: Number(data.remember_device_days) || 0 }); return }
      if (data?.mfa_token && data.error?.code === 'MFA_ENROLL_REQUIRED') { setPassword(''); beginEnroll(data.mfa_token); return }
      if (!res.ok) { setError(data.error?.message || 'Login failed'); return }
      localStorage.setItem('cc_identity_token', data.token)
      // cc_token cookie was already set httpOnly on the login response.
      postLoginRedirect()
    } catch { setError('Connection failed') }
  }

  async function mfaPost(path: string, body: Record<string, unknown>) {
    const res = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
    const data = await res.json().catch(() => ({}))
    if (!res.ok) {
      if (data.error?.code === 'MFA_TOKEN_INVALID') { setMfa(null); setMfaCode('') }
      throw new Error(data.error?.message || 'Sign-in failed')
    }
    return data
  }

  async function beginEnroll(token: string) {
    setError('')
    setMfa({ kind: 'enroll', token, start: null })
    try {
      const start = await mfaPost('/api/identity/mfa/enroll/start', { mfa_token: token })
      setMfa({ kind: 'enroll', token, start })
    } catch (e) { setError(e instanceof Error ? e.message : 'Sign-in failed') }
  }

  async function submitMfaCode() {
    if (mfa?.kind !== 'verify' || !mfaCode.trim() || mfaBusy) return
    setError('')
    setMfaBusy(true)
    try {
      const data = await mfaPost('/api/identity/mfa/verify', {
        mfa_token: mfa.token, code: mfaCode.trim(),
        ...(mfa.rememberDays > 0 && rememberDevice && { remember_device: true }),
      })
      localStorage.setItem('cc_identity_token', data.token)
      if (mfa.popup) {
        setMfa(null)
        setError('')
        setPopupDone(true)
        tellOpenerFrame(window, SSO_CHANNEL, 'signed-in')
        return
      }
      postLoginRedirect()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Sign-in failed')
      setMfaCode('')
    } finally { setMfaBusy(false) }
  }

  async function confirmEnroll(code: string) {
    if (mfa?.kind !== 'enroll' || mfaBusy) return
    setError('')
    setMfaBusy(true)
    try {
      const data = await mfaPost('/api/identity/mfa/enroll/confirm', { mfa_token: mfa.token, code })
      localStorage.setItem('cc_identity_token', data.token)
      setMfa({ kind: 'codes', codes: data.recovery_codes })
    } catch (e) { setError(e instanceof Error ? e.message : 'Sign-in failed') } finally { setMfaBusy(false) }
  }

  const singleProvider = !(oidc.enabled && saml.enabled)
  const popupLabel = (name: string) => (ssoOnly && singleProvider ? 'Sign in' : `Sign in with ${name}`)

  return (
    <div className="login-wrap">
      <div className="login-box">
        {(brand.name || brand.logo_url) && (
          <div className="login-brand">
            {brand.logo_url && <img src={brand.logo_url} alt={brand.name ? '' : 'Company logo'} />}
            {brand.name && <span>{brand.name}</span>}
          </div>
        )}
        <h2 style={{ marginBottom: 4, fontSize: '1.3rem' }}>{setup ? 'Welcome to AppCrane' : 'Sign In'}</h2>
        {notice && !mfa && <p style={{ color: 'var(--dim)', fontSize: '.85rem', margin: '4px 0 12px' }}>{notice}</p>}
        {popupDone ? (
          <p style={{ color: 'var(--dim)', marginTop: 16, fontSize: '.9rem' }}>Signed in. You can close this window.</p>
        ) : setup ? (
          <SetupPassword token={setup} onCancel={leaveSetup} onDone={(email, pw) => { leaveSetup(); setLogin(email); void doPassLogin(email, pw) }} />
        ) : mfa ? (
          <div style={{ marginTop: 12 }}>
            {error && <div className="login-error">{error}</div>}
            {mfa.kind === 'verify' && (
              <form onSubmit={e => { e.preventDefault(); submitMfaCode() }}>
                <p style={{ color: 'var(--dim)', marginBottom: 12, fontSize: '.9rem' }}>
                  Enter the 6-digit code from your authenticator app, or one of your recovery codes.
                </p>
                <input
                  type="text" autoComplete="one-time-code" placeholder="123456" value={mfaCode} autoFocus
                  onChange={e => setMfaCode(e.target.value)}
                  style={{ width: '100%', marginBottom: 12, letterSpacing: 3, textAlign: 'center', fontSize: '1.1rem' }}
                />
                {mfa.rememberDays > 0 && (
                  <label style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 12, fontSize: '.85rem', color: 'var(--dim)' }}>
                    <input type="checkbox" checked={rememberDevice} onChange={e => setRememberDevice(e.target.checked)} />
                    Remember this device for {mfa.rememberDays} day{mfa.rememberDays === 1 ? '' : 's'}
                  </label>
                )}
                <button className="btn btn-accent" type="submit" disabled={mfaBusy || !mfaCode.trim()} style={{ width: '100%', padding: 10 }}>
                  {mfaBusy ? 'Checking...' : 'Verify'}
                </button>
              </form>
            )}
            {mfa.kind === 'enroll' && (
              <>
                <p style={{ color: 'var(--dim)', marginBottom: 12, fontSize: '.9rem' }}>
                  This instance requires two-factor sign-in for your account. Set it up to finish signing in.
                </p>
                {mfa.start ? <EnrollPanel start={mfa.start} onConfirm={confirmEnroll} busy={mfaBusy} />
                  : <p style={{ color: 'var(--dim)', fontSize: '.85rem' }}>Loading...</p>}
              </>
            )}
            {mfa.kind === 'codes' && <RecoveryCodes codes={mfa.codes} onDone={postLoginRedirect} />}
            {mfa.kind !== 'codes' && (
              <p style={{ marginTop: 14, marginBottom: 0, fontSize: '.78rem', textAlign: 'center' }}>
                <button type="button" className="login-key-link" onClick={() => { setMfa(null); setMfaCode(''); setError('') }}
                  style={{ background: 'none', border: 'none', color: 'var(--dim)', cursor: 'pointer', textDecoration: 'underline', padding: 0, font: 'inherit' }}
                >Start over</button>
              </p>
            )}
          </div>
        ) : ssoOnly === null ? (
          // Policy unknown — render nothing actionable yet so we never flash
          // the password form on an SSO-only instance.
          <p style={{ color: 'var(--dim)', marginTop: 16, fontSize: '.9rem' }}>Loading…</p>
        ) : (
        <>
        <p style={{ color: 'var(--dim)', marginBottom: 20, fontSize: '.9rem' }}>
          {ssoOnly ? 'Single sign-on is required for this instance.' : 'Email or username and password.'}
        </p>
        {error && <div className="login-error">{error}</div>}
        {!ssoOnly && !(oidc.enabled || saml.enabled) && (oidc.reason === 'unlicensed' || saml.reason === 'unlicensed') && (
          <p role="note" style={{ color: 'var(--dim)', fontSize: '.82rem', margin: '0 0 14px', lineHeight: 1.45 }}>
            {oidc.help || saml.help}
          </p>
        )}

        {plan.showPassword && (
          <>
            <input
              type="text"
              placeholder="Email or username"
              value={login}
              onChange={e => setLogin(e.target.value)}
              onKeyDown={e => e.key === 'Enter' && document.getElementById('loginPass')?.focus()}
              autoFocus
              style={{ width: '100%', marginBottom: 8 }}
            />
            <PasswordInput
              id="loginPass"
              label="password"
              placeholder="Password"
              value={password}
              onChange={e => setPassword(e.target.value)}
              onKeyDown={e => e.key === 'Enter' && doPassLogin()}
              style={{ width: '100%', marginBottom: 12 }}
            />
            <button className="btn btn-accent" onClick={() => doPassLogin()} style={{ width: '100%', padding: 10 }}>Sign In</button>
          </>
        )}

        {plan.sso !== 'none' && (
          <div style={{ marginTop: ssoOnly ? 0 : 14, display: 'flex', flexDirection: 'column', gap: 8 }}>
            {!ssoOnly && (
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, color: 'var(--dim)', fontSize: '.74rem' }}>
                <span style={{ flex: 1, height: 1, background: 'var(--border, #333)' }} />
                <span>or</span>
                <span style={{ flex: 1, height: 1, background: 'var(--border, #333)' }} />
              </div>
            )}
            {plan.sso === 'popup' ? (
              <>
                {oidc.enabled && (
                  <button
                    type="button"
                    className="btn btn-accent"
                    onClick={() => startPopup('oidc')}
                    style={{ width: '100%', padding: 10, ...ssoBtnLayout }}
                  >{oidc.google && <GoogleG />}{popupLabel(oidc.provider_name || 'SSO')}</button>
                )}
                {saml.enabled && (
                  <button
                    type="button"
                    className="btn btn-accent"
                    onClick={() => startPopup('saml')}
                    style={{ width: '100%', padding: 10 }}
                  >{popupLabel(saml.provider_name || 'Okta')}</button>
                )}
                {/* The buttons stay enabled while waiting: a popup the user closed
                    cannot be detected (see utils/popupSignIn.ts), so starting
                    again must stay possible. */}
                <p style={{ margin: 0, color: 'var(--dim)', fontSize: '.78rem', textAlign: 'center' }}>
                  {popupState === 'waiting' ? 'Finish signing in in the new window.'
                    : popupState === 'failed' ? "Sign-in didn't complete. Try again."
                    : popupState === 'timeout' ? 'The sign-in window did not finish. Try again.'
                    : 'Sign-in opens in a new window'}
                </p>
                {popupHref && (popupState === 'blocked' || popupState === 'waiting') && (
                  <p style={{ margin: 0, fontSize: '.78rem', textAlign: 'center' }}>
                    {popupState === 'blocked' && <span style={{ color: 'var(--dim)' }}>The window was blocked. </span>}
                    <a href={popupHref} target="_blank" rel="noopener" onClick={() => { if (popupState === 'blocked') listenForPopup() }}>
                      Open sign-in in a new tab
                    </a>
                  </p>
                )}
              </>
            ) : (
              <>
                {oidc.enabled && (
                  <button
                    type="button"
                    className="btn"
                    onClick={startOidc}
                    style={{ width: '100%', padding: 10, ...ssoBtnLayout }}
                  >{oidc.google && <GoogleG />}Sign in with {oidc.provider_name || 'SSO'}</button>
                )}
                {saml.enabled && (
                  <button
                    type="button"
                    className="btn"
                    onClick={startSaml}
                    style={{ width: '100%', padding: 10 }}
                  >Sign in with {saml.provider_name || 'Okta'}</button>
                )}
              </>
            )}
          </div>
        )}

        {ssoOnly ? null : !showKey ? (
          <p style={{ marginTop: 18, marginBottom: 0, fontSize: '.78rem', color: 'var(--dim)', textAlign: 'center' }}>
            <button
              type="button"
              className="login-key-link"
              onClick={() => setShowKey(true)}
              style={{ background: 'none', border: 'none', color: 'var(--dim)', cursor: 'pointer', textDecoration: 'underline', padding: 0, font: 'inherit' }}
            >Have an API key? Sign in with it once and set a password.</button>
          </p>
        ) : (
          <div style={{ marginTop: 18, paddingTop: 14, borderTop: '1px solid var(--border, #333)' }}>
            <p style={{ color: 'var(--dim)', fontSize: '.78rem', marginBottom: 8 }}>
              Legacy / break-glass. After signing in, go to your profile to set a password — future logins will use email + password.
            </p>
            <PasswordInput
              label="API key"
              placeholder="dhk_admin_… or dhk_user_…"
              value={keyVal}
              onChange={e => setKeyVal(e.target.value)}
              onKeyDown={e => e.key === 'Enter' && doKeyLogin()}
              style={{ width: '100%', marginBottom: 10, fontFamily: 'monospace', fontSize: '.85rem' }}
            />
            <button className="btn" onClick={doKeyLogin} style={{ width: '100%', padding: 8 }}>Sign in with key</button>
          </div>
        )}
        {guestHref && (
          <p style={{ marginTop: 14, marginBottom: 0, fontSize: '.85rem', textAlign: 'center' }}>
            <a href={guestHref} style={{ color: 'var(--accent)' }}>Guest? Sign in with a code</a>
          </p>
        )}
        </>
        )}
      </div>
    </div>
  )
}
