import { useState, useEffect, Suspense } from 'react'
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom'
import { AuthContext, useAuthState } from './hooks/useAuth'
import { useMe, isAdmin } from './hooks/useMe'
import { adminApi } from './adminApi'
import { Layout } from './components/Layout'
import { Login } from './components/Login'
import { IdleSessionGuard } from './components/mfa/IdleSessionGuard'
import { SessionWatch } from './components/SessionWatch'
import { StepUpModal } from './components/StepUpModal'
import { PlatformRequestBar } from './components/PlatformRequestBar'
import { AppTabsProvider } from './components/AppTabsContext'
import { PersistentAppTabs } from './components/PersistentAppTabs'
import { isSafeRedirect } from './utils/safeRedirect'
import {
  afterCheck, checkSession, clearRedirectAttempts, initialLanding, readLandingIntent,
  type AttemptStore, type Landing,
} from './utils/landingRedirect'
import { AccessDenied, CheckingSession, SignInStuck } from './components/LandingScreens'
import { lazyPage } from './utils/lazyPage'
// Registers <crane-app-topbar> and the panel elements at boot: an app tab can be
// the first page opened, before any lazy page that would register them.
import './topbar-element/entry'

// Route pages load on first visit; the shell (layout, login, app tabs) stays
// in the entry chunk.
const Dashboard = lazyPage(() => import('./pages/Dashboard'), 'Dashboard')
const Applications = lazyPage(() => import('./pages/Applications'), 'Applications')
const Catalog = lazyPage(() => import('./pages/Catalog'), 'Catalog')
const Audit = lazyPage(() => import('./pages/Audit'), 'Audit')
const AppStudio = lazyPage(() => import('./pages/AppStudio'), 'AppStudio')
const Settings = lazyPage(() => import('./pages/Settings'), 'Settings')
const Account = lazyPage(() => import('./pages/Account'), 'Account')
const Docs = lazyPage(() => import('./pages/Docs'), 'Docs')
const AppManageRoute = lazyPage(() => import('./components/appManage/AppManageRoute'), 'AppManageRoute')
const MyRequests = lazyPage(() => import('./pages/MyRequests'), 'MyRequests')
const RequestDetail = lazyPage(() => import('./pages/RequestDetail'), 'RequestDetail')
const Crew = lazyPage(() => import('./pages/Crew'), 'Crew')
const AgentApprove = lazyPage(() => import('./pages/AgentApprove'), 'AgentApprove')
const McpAuthorize = lazyPage(() => import('./pages/McpAuthorize'), 'McpAuthorize')
const Surveys = lazyPage(() => import('./pages/Surveys'), 'Surveys')
const Tasks = lazyPage(() => import('./pages/Tasks'), 'Tasks')
const Events = lazyPage(() => import('./pages/Events'), 'Events')
const Adopt = lazyPage(() => import('./pages/Adopt'), 'Adopt')
const IntakeQueue = lazyPage(() => import('./pages/IntakeQueue'), 'IntakeQueue')
const AccessReviews = lazyPage(() => import('./pages/AccessReviews'), 'AccessReviews')
const Decide = lazyPage(() => import('./pages/Decide'), 'Decide')
const OwnerTransfers = lazyPage(() => import('./pages/OwnerTransfers'), 'OwnerTransfers')
const CapabilityApprovals = lazyPage(() => import('./pages/CapabilityApprovals'), 'CapabilityApprovals')
const StepUp = lazyPage(() => import('./pages/StepUp'), 'StepUp')
const AccessReviewCampaigns = lazyPage(() => import('./pages/AccessReviewCampaigns'), 'AccessReviewCampaigns')
const AuditIntegrity = lazyPage(() => import('./pages/AuditIntegrity'), 'AuditIntegrity')
const Governance = lazyPage(() => import('./pages/Governance'), 'Governance')
const Costs = lazyPage(() => import('./pages/Costs'), 'Costs')
const OwnershipReport = lazyPage(() => import('./pages/OwnershipReport'), 'OwnershipReport')
const Reconcile = lazyPage(() => import('./pages/Reconcile'), 'Reconcile')
const NeedsAttention = lazyPage(() => import('./pages/NeedsAttention'), 'NeedsAttention')

function attemptStore(): AttemptStore | null {
  try { return window.sessionStorage } catch { return null }
}

function storedCredential(name: string): string {
  try { return localStorage.getItem(name) || '' } catch { return '' }
}

// AppStudio top-level nav was collapsed in v1.27.38: Requests + Builders
// became top-level nav items, Skills + Style Guide (renamed from Branding)
// + Audit Log moved into Settings.
// `#agents` was folded into Users in v2.2.12 — the sub-nav entry was
// orphaned (Settings.tsx's VALID_TABS doesn't list it, so clicks
// silently fell through to Security). Removed from the nav in v2.5.10
// so users don't click a dead link. Old bookmarks still hit Security.
const SETTINGS_SUB = [
  // v2.188.0: the personal Account tab moved to its own page, /account (the
  // account menu, for every role); /settings#account redirects there.
  // v2.13.0: MCP moved under Settings; visible to app-owners + platform-admins.
  { id: 'mcp',        label: 'MCP',         href: '#mcp',      ownerOrAdmin: true },
  { id: 'skills',     label: 'Skills',      href: '#skills',   adminOnly: true },
  { id: 'security',   label: 'Security',    href: '#security', platformAdminOnly: true },
  { id: 'users',      label: 'Users',       href: '#users',    platformAdminOnly: true },
  { id: 'roles',      label: 'Roles',       href: '#roles',    platformAdminOnly: true },
  { id: 'github',     label: 'GitHub',      href: '#github',   platformAdminOnly: true },
  { id: 'mail',       label: 'Mail & Teams', href: '#mail',     platformAdminOnly: true },
  { id: 'backup',     label: 'Backup',      href: '#backup',   platformAdminOnly: true },
  { id: 'jobs',       label: 'Job Health',  href: '#jobs',     platformAdminOnly: true },
  { id: 'compliance', label: 'Compliance',  href: '#compliance', platformAdminOnly: true },
  { id: 'branding',   label: 'Branding',    href: '#branding', platformAdminOnly: true },
  { id: 'audit',      label: 'Audit Log',   href: '#audit',    platformAdminOnly: true },
  { id: 'client-errors', label: 'Client Errors', href: '#client-errors', platformAdminOnly: true },
]

const DOCS_SUB = [
  { id: 'connect',  label: 'Connect',        href: '#connect' },
  { id: 'mcp',      label: 'MCP Tools',      href: '#mcp' },
  { id: 'email',    label: 'App Email',      href: '#email' },
  { id: 'rest',     label: 'REST API',       href: '#rest' },
  { id: 'manifest', label: 'deployhub.json', href: '#manifest' },
  { id: 'cli',      label: 'Operator CLI',   href: '#cli' },
]
// v2.6.9: `skills` moved to top-level /skills (visible to all admins,
// not just platform_admin). Old /settings#skills bookmarks fall
// through to Security via the valid-hash check below.

function useHash() {
  const [hash, setHash] = useState(() => window.location.hash.replace('#', ''))
  useEffect(() => {
    const fn = () => setHash(window.location.hash.replace('#', ''))
    window.addEventListener('hashchange', fn)
    return () => window.removeEventListener('hashchange', fn)
  }, [])
  return hash
}

function SettingsRoute() {
  const hash = useHash()
  // Old /settings#account links and bookmarks: the tab is now /account.
  if (hash === 'account') return <Navigate to="/account" replace />
  const valid = ['mcp', 'skills', 'security', 'users', 'roles', 'github', 'mail', 'backup', 'jobs', 'branding', 'audit', 'client-errors']
  const activeSub = valid.includes(hash) ? hash : 'security'
  return (
    <Layout subItems={SETTINGS_SUB} activeSub={activeSub}>
      <Settings />
    </Layout>
  )
}

function DocsRoute() {
  const hash = useHash()
  const valid = ['connect', 'mcp', 'email', 'rest', 'manifest', 'cli']
  const activeSub = valid.includes(hash) ? hash : 'connect'
  return (
    <Layout subItems={DOCS_SUB} activeSub={activeSub}>
      <Docs />
    </Layout>
  )
}

// v2.16.0: the Requests page is role-scoped. Platform/global admins and app
// owners get the triage view (all requests / their apps' requests, via
// /api/enhancements + /owned); everyone else gets their own requests
// (MyRequests → /api/enhancements/my) with delete. One nav item, one route.
function RequestsRoute() {
  const me = useMe()
  const adminLike = isAdmin(me)
  const [isOwner, setIsOwner] = useState<boolean | null>(null)
  useEffect(() => {
    if (me === null) return           // role not resolved yet
    if (adminLike) { setIsOwner(true); return }
    adminApi.get<{ apps: { app_role?: string }[] }>('/api/apps')
      .then(r => setIsOwner((r.apps || []).some(a => a.app_role === 'owner')))
      .catch(() => setIsOwner(false))
  }, [me, adminLike])
  const resolving = me === null || isOwner === null
  const triage = adminLike || isOwner === true
  return (
    <Layout>
      {resolving ? null : (
        <>
          <PlatformRequestBar />
          {triage ? <AppStudio tab="requests" /> : <MyRequests />}
        </>
      )}
    </Layout>
  )
}

export function AdminApp() {
  const auth = useAuthState()

  // v2.7.8: re-establish the httpOnly cc_token cookie that Caddy's
  // forward_auth reads. The cookie is now httpOnly, so the SPA can't write
  // it directly anymore — instead we POST the surviving localStorage session
  // token to /api/identity/refresh-cookie, which validates it and sets the
  // cookie server-side. Covers pre-httpOnly sessions and any cookie loss.
  // Runs once per mount; harmless no-op (re-sets the same cookie) otherwise.
  // Its 401 deliberately does not bounce: on the landing check (?redirect=) a
  // refused token must leave the sign-in screen in place without navigating
  // (checkSession below), and on the dashboard SessionWatch's probe of the same
  // token bounces it.
  useEffect(() => {
    try {
      const lsToken = localStorage.getItem('cc_identity_token')
      if (lsToken && lsToken.length > 10) {
        fetch('/api/identity/refresh-cookie', {
          method: 'POST',
          headers: { Authorization: `Bearer ${lsToken}` },
        }).catch(() => {})
      }
    } catch (_) { /* SSR / non-browser — fine */ }
  }, [])

  // Already signed in (a second tab finishing its SSO), so Login never mounts to
  // clean the address bar. Effects run child first, so Login has read these by now.
  useEffect(() => {
    if (!auth.isAuthed) return
    const url = new URL(window.location.href)
    if (!url.searchParams.has('sso_code') && !url.searchParams.has('oidc_token')) return
    url.searchParams.delete('sso_code')
    url.searchParams.delete('oidc_token')
    window.history.replaceState({}, '', url.pathname + url.search + url.hash)
  }, [auth.isAuthed])

  // v2.5.14: when an already-authed user lands at <landing>?redirect=/foo,
  // forward them to the original target instead of leaving them on the landing
  // page. The decision lives in utils/landingRedirect.ts: it used to forward on
  // a token merely being present, which looped forever whenever forward_auth
  // had refused (dead session, missing cookie, no role on the app).
  const { forget } = auth
  const [landing, setLanding] = useState<Landing>(() =>
    initialLanding(readLandingIntent(window.location.search, isSafeRedirect), auth.isAuthed))

  useEffect(() => {
    if (landing.kind !== 'checking') return
    let cancelled = false
    checkSession({
      token: storedCredential('cc_identity_token'),
      apiKey: storedCredential('cc_api_key'),
      fetch: (url, init) => fetch(url, init),
    }).then(check => {
      if (cancelled) return
      const next = afterCheck(landing.target, check, attemptStore(), Date.now())
      // The refused credential goes, and the sign-in screen renders in place. No
      // navigation: an ?sso_code= in this URL is then redeemed by Login.
      if (next.kind === 'stale') forget(false)
      if (next.kind === 'go') {
        // Same Referer concern as Login.tsx: a same-origin hop sends the full
        // URL, and the deep-link target may be a tenant app served at /<slug>.
        const clean = new URL(window.location.href)
        if (clean.searchParams.has('oidc_token') || clean.searchParams.has('sso_code')) {
          clean.searchParams.delete('oidc_token')
          clean.searchParams.delete('sso_code')
          window.history.replaceState({}, '', clean.pathname + clean.search + clean.hash)
        }
        window.location.replace(next.target)
      }
      setLanding(next)
    })
    return () => { cancelled = true }
  }, [landing, forget])

  // Back to the sign-in screen, keeping the deep link, without navigating: the
  // frame stays on this embeddable URL and nothing can bounce it.
  const restartSignIn = (target: string | null) => {
    forget(true)
    if (target) clearRedirectAttempts(attemptStore(), target)
    window.history.replaceState({}, '', '/launch' + (target ? '?redirect=' + encodeURIComponent(target) : ''))
    setLanding({ kind: 'none' })
  }

  if (landing.kind === 'denied') {
    return <AccessDenied appName={landing.appName} onSwitchUser={() => restartSignIn(landing.target)} />
  }
  if (landing.kind === 'loop') {
    return <SignInStuck onRetry={() => restartSignIn(landing.target)} />
  }
  if (landing.kind === 'checking' || landing.kind === 'go') {
    return <CheckingSession />
  }

  if (!auth.isAuthed) {
    return (
      <AuthContext.Provider value={auth}>
        <Login />
      </AuthContext.Provider>
    )
  }

  return (
    <AuthContext.Provider value={auth}>
      <AppTabsProvider>
      <IdleSessionGuard />
      <StepUpModal />
      <BrowserRouter>
        {/* v2.189.1: a token in localStorage is not a session. Ask the server on
            load, on every page change and on tab focus; a refusal goes to sign
            in instead of leaving the shell up with empty pages. */}
        <SessionWatch>
        <Suspense fallback={null}>
        <Routes>
          {/* v2.21.16: land on the app picker (/launch shows "Select an app")
              instead of the Dashboard, so the first screen is choosing an app. */}
          <Route path="/" element={<Navigate to="/launch" replace />} />
          <Route path="/dashboard" element={<Layout><Dashboard /></Layout>} />
          <Route path="/applications" element={<Layout><Applications /></Layout>} />
          {/* The app catalogue. requireAuth on the server, no admin gate here:
              every logged-in user browses it, and only the deploy button is
              conditioned on `platform.create_app` (reported by the payload). */}
          <Route path="/catalog"     element={<Layout><Catalog /></Layout>} />
          {/* Cross-app audit log. No client-side gate: /api/audit is
              permission-scoped server-side and returns an empty list — not a
              403 — to a caller with no auditable apps. */}
          <Route path="/audit"       element={<Layout><Audit /></Layout>} />
          {/* v2.105.0: Crew, the agent hub. Tabs are hash-addressed (#roster,
              #log, #agents, #rules) so the first-contact e-mail can link
              straight to the Crew log. */}
          <Route path="/crew"        element={<Layout><Crew /></Layout>} />
          {/* Routes moved to Settings sub-tabs in v1.27.x — keep redirects
              so old bookmarks still work. */}
          <Route path="/users-page"  element={<Navigate to="/settings#users" replace />} />
          <Route path="/audit-page"  element={<Navigate to="/settings#audit" replace />} />
          {/* AppStudio collapsed: Requests is top-level. Builders removed
              v1.27.89 — internal builders moved to local Claude Code via MCP. */}
          {/* v2.16.0: one role-scoped Requests page (admin=all, owner=their
              apps, user=own). Old /my-requests link folds back into it. */}
          <Route path="/requests"    element={<RequestsRoute />} />
          <Route path="/surveys"     element={<Layout><Surveys /></Layout>} />
          <Route path="/tasks"       element={<Layout><Tasks /></Layout>} />
          <Route path="/events"      element={<Layout><Events /></Layout>} />
          <Route path="/adopt" element={<Layout><Adopt /></Layout>} />
          <Route path="/intake" element={<Layout><IntakeQueue /></Layout>} />
          <Route path="/access-reviews" element={<Layout><AccessReviews /></Layout>} />
          <Route path="/decide" element={<Layout><Decide /></Layout>} />
          <Route path="/owner-transfers" element={<Layout><OwnerTransfers /></Layout>} />
          <Route path="/capability-approvals" element={<Layout><CapabilityApprovals /></Layout>} />
          <Route path="/access-reviews/campaigns" element={<Layout><AccessReviewCampaigns /></Layout>} />
          <Route path="/access-reviews/campaigns/:id" element={<Layout><AccessReviewCampaigns /></Layout>} />
          <Route path="/audit-integrity" element={<Layout><AuditIntegrity /></Layout>} />
          <Route path="/governance" element={<Layout><Governance /></Layout>} />
          <Route path="/costs" element={<Layout><Costs /></Layout>} />
          <Route path="/ownership" element={<Layout><OwnershipReport /></Layout>} />
          <Route path="/reconcile" element={<Layout><Reconcile /></Layout>} />
          <Route path="/needs-attention" element={<Layout><NeedsAttention /></Layout>} />
          <Route path="/requests/:id" element={<Layout><RequestDetail /></Layout>} />
          <Route path="/my-requests" element={<Navigate to="/requests" replace />} />
          <Route path="/builders"    element={<Navigate to="/requests" replace />} />
          <Route path="/appstudio"   element={<Navigate to="/requests" replace />} />
          {/* v2.13.0: MCP moved under Settings. Old links redirect. */}
          <Route path="/mcp/agent" element={<AgentApprove />} />
          <Route path="/mcp/authorize" element={<McpAuthorize />} />
          <Route path="/mcp"         element={<Navigate to="/settings#mcp" replace />} />
          {/* v2.13.0: launcher merged into the main nav. Apps open inline here. */}
          {/* v2.15.0: the launch view is the persistent tab host (below), which
              overlays the content area. These routes just render the chrome. */}
          <Route path="/launch"        element={<Layout>{null}</Layout>} />
          <Route path="/launch/:slug"  element={<Layout>{null}</Layout>} />
          {/* v2.6.9: Skills promoted out of /settings to a top-level
              admin-readable page. SkillsTab is self-contained — same
              component the old /settings#skills mounted. */}
          {/* v2.14.3: Skills moved under Settings. Old links redirect. */}
          <Route path="/skills"      element={<Navigate to="/settings#skills" replace />} />
          {/* Legacy /settings#skills bookmark → top-level /skills */}
          <Route path="/settings"    element={<SettingsRoute />} />
          <Route path="/account"     element={<Layout><Account /></Layout>} />
          <Route path="/docs"        element={<DocsRoute />} />
          <Route path="/app"         element={<Layout><AppManageRoute /></Layout>} />
          <Route path="/step-up"     element={<Layout><StepUp /></Layout>} />
          <Route path="*"            element={<Navigate to="/launch" replace />} />
        </Routes>
        </Suspense>
        <PersistentAppTabs />
        </SessionWatch>
      </BrowserRouter>
      </AppTabsProvider>
    </AuthContext.Provider>
  )
}
