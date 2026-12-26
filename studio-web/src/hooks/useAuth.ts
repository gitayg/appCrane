import { createContext, useContext, useState, useCallback, useEffect } from 'react'

const KEY_STORE = 'cc_api_key'
const TOKEN_STORE = 'cc_identity_token'

interface AuthCtx {
  key: string
  setKey: (k: string) => void
  isAuthed: boolean
  signOut: () => void
  /** Drop stored credentials WITHOUT navigating; endSession also ends the server session. */
  forget: (endSession: boolean) => void
}

export const AuthContext = createContext<AuthCtx>({
  key: '',
  setKey: () => {},
  isAuthed: false,
  signOut: () => {},
  forget: () => {},
})

export function useAuth() {
  return useContext(AuthContext)
}

function readAuth(): { key: string; identityToken: string } {
  const key = localStorage.getItem(KEY_STORE) || ''
  const identityToken = localStorage.getItem(TOKEN_STORE) || ''
  return { key, identityToken }
}

export function useAuthState(): AuthCtx {
  const [key, setKeyState] = useState(() => readAuth().key)
  const [identityToken, setIdentityToken] = useState(() => readAuth().identityToken)

  const setKey = useCallback((k: string) => {
    // Reject keys with non-ASCII characters before they hit localStorage.
    // Browsers refuse to put non-ISO-8859-1 chars into HTTP headers and
    // throw a TypeError out of fetch. Common culprit: a placeholder
    // ellipsis (U+2026) accidentally pasted instead of the real key, or
    // smart quotes / em-dashes from a rich-text source.
    if (k) {
      const trimmed = k.trim()
      const cleaned = trimmed.replace(/[^\x20-\x7E]/g, '')
      if (cleaned !== trimmed) {
        // eslint-disable-next-line no-alert
        alert('API key contained invalid (non-ASCII) characters and was rejected. Re-copy the key using the modal\'s "Copy key" button — do not select surrounding text.')
        return
      }
      setKeyState(cleaned)
      localStorage.setItem(KEY_STORE, cleaned)
    } else {
      setKeyState('')
      localStorage.removeItem(KEY_STORE)
    }
  }, [])

  // The sign-in landing page uses this instead of signOut: signOut navigates to
  // /dashboard, which an embedded frame is not allowed to show, and a landing
  // page that navigates on a refused credential is how the redirect loop began.
  const forget = useCallback((endSession: boolean) => {
    const bearer = localStorage.getItem(TOKEN_STORE)
    if (endSession && bearer) {
      try {
        navigator.sendBeacon?.('/api/identity/logout-beacon',
          new Blob([JSON.stringify({ token: bearer })], { type: 'application/json' }))
      } catch (_) {}
    }
    localStorage.removeItem(KEY_STORE)
    localStorage.removeItem(TOKEN_STORE)
    setKeyState('')
    setIdentityToken('')
  }, [])

  const signOut = useCallback(() => {
    // Server-side invalidate identity sessions (password / OIDC / SAML).
    // Without this, the bearer token survives 24h on the server even if
    // the user clears localStorage — anyone who recovers the token wins.
    // Fire-and-forget; redirect doesn't wait for response.
    // Sent without a token too: the session cookie alone names a session to end.
    const bearer = localStorage.getItem(TOKEN_STORE) || ''
    try {
      // navigator.sendBeacon survives the page navigation that follows;
      // a regular fetch can be aborted by the redirect.
      const ok = navigator.sendBeacon
        && navigator.sendBeacon('/api/identity/logout-beacon',
            new Blob([JSON.stringify({ token: bearer })], { type: 'application/json' }))
      if (!ok) {
        // Fallback for browsers without sendBeacon
        fetch('/api/identity/logout', {
          method: 'POST',
          ...(bearer && { headers: { 'Authorization': `Bearer ${bearer}` } }),
          keepalive: true,
        }).catch(() => {})
      }
    } catch (_) {}
    // NOTE: API keys (dhk_admin_*, dhk_user_*, dhk_app_*, dhk_mcp_*) are
    // long-lived and have no server-side "logout" — the only way to
    // invalidate them is via the regenerate-key flow. Clearing localStorage
    // removes them from THIS browser; other holders of the same key keep
    // working. Document this in the UI eventually.

    localStorage.removeItem(KEY_STORE)
    localStorage.removeItem(TOKEN_STORE)
    // v2.7.8: the cc_token cookie is httpOnly now, so we can't clear it from
    // JS — and we don't need to. The logout/​logout-beacon call above DELETES
    // the identity_sessions row server-side, so the lingering cookie is a
    // dead token that Caddy forward_auth (/verify) rejects.
    setKeyState('')
    setIdentityToken('')
    // Hard-reload so the browser drops any in-memory React state on this
    // tab and the Login screen re-mounts cleanly (also evicts BFCache).
    window.location.replace('/dashboard')
  }, [])

  // Cross-tab sync: if another tab clears credentials, this tab must
  // immediately reflect it. localStorage `storage` events fire in *other*
  // tabs only — exactly the boundary we need.
  useEffect(() => {
    function onStorage(e: StorageEvent) {
      if (e.key === KEY_STORE || e.key === TOKEN_STORE) {
        const { key: k, identityToken: t } = readAuth()
        setKeyState(k)
        setIdentityToken(t)
      }
    }
    window.addEventListener('storage', onStorage)
    return () => window.removeEventListener('storage', onStorage)
  }, [])

  // BFCache (browser back/forward): pageshow fires with `persisted=true`
  // when the page is restored from cache. Re-read auth from localStorage
  // so a logged-out user clicking BACK doesn't see a cached authed page.
  // visibilitychange catches the case where the user signed out in
  // another tab and switches focus to this one.
  useEffect(() => {
    function reread() {
      const { key: k, identityToken: t } = readAuth()
      if (k !== key) setKeyState(k)
      if (t !== identityToken) setIdentityToken(t)
    }
    function onShow(e: PageTransitionEvent) {
      if (e.persisted) reread()
    }
    function onVis() {
      if (document.visibilityState === 'visible') reread()
    }
    window.addEventListener('pageshow', onShow)
    document.addEventListener('visibilitychange', onVis)
    return () => {
      window.removeEventListener('pageshow', onShow)
      document.removeEventListener('visibilitychange', onVis)
    }
  }, [key, identityToken])

  const isAuthed = key.length > 5 || identityToken.length > 5

  return { key, setKey, isAuthed, signOut, forget }
}
