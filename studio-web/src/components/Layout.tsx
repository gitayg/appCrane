import { useState, useEffect, useCallback, useRef, Suspense } from 'react'
import type { ReactElement } from 'react'
import { Link, NavLink, useLocation, useNavigate } from 'react-router-dom'
import { useAuth } from '../hooks/useAuth'
import { adminApi } from '../adminApi'
import { Icon } from './icons'
import { Wordmark } from './Wordmark'
import { WhatsNewModal, type WhatsNewChange } from './WhatsNewModal'
import { useAppTabs } from './AppTabsContext'
import { CredentialAlertBanner } from './CredentialAlertBanner'
import { ViewAsBanner } from './ViewAsBanner'
import { AccountMenu, type AccountUser } from './account/AccountMenu'
import { useViewAsOptions } from './ViewAsControl'
import { useTaskCount } from './tasks/useTaskCount'
import { UpdateBlockedDialog } from './UpdateBlockedDialog'
import { LastUpdateNotice } from './LastUpdateNotice'
import { buildsInFlightOf, isConnectionDrop, waitForNewVersion, type BuildsInFlight } from './selfUpdateFlow'
import { serverDate } from '../utils/serverDate'
import { setClientErrorVersion } from '../lib/clientErrors'
import { setVisibleInterval } from '../utils/visibleInterval'
import { useAppsLimit } from './pro/appsLimit'

// Below this width the sidebar is a drawer opened from the top bar (admin.css,
// responsive.css use the same 900px).
const NARROW_QUERY = '(max-width: 900px)'

interface NavItem { id: string; label: string; href: string; icon: ReactElement; external?: boolean; platformAdminOnly?: boolean; adminOnly?: boolean; ownerOrAdmin?: boolean }
interface NavApp {
  slug: string; name: string; category?: string; has_icon?: boolean
  description?: string
  owner?: { name: string; email?: string } | null
  owners?: { name: string; email?: string }[]
  app_role?: 'admin' | 'owner' | 'user' | 'viewer' | 'none'
  visibility?: string
  production?: { health?: { status: string }; deploy?: AppDeploy | null }
  sandbox?:    { health?: { status: string }; deploy?: AppDeploy | null }
}
interface AppDeploy { version?: string; finished_at?: string; status?: string }
// v2.21.0: most-recent deploy across prod/sandbox, for the sidebar tooltip.
function lastUpdateLine(a: NavApp): string | null {
  const cand = [a.production?.deploy, a.sandbox?.deploy]
    .filter((d): d is AppDeploy => !!d?.finished_at)
    .sort((x, y) => (y.finished_at! > x.finished_at! ? 1 : -1))
  const d = cand[0]
  if (!d) return null
  const when = serverDate(d.finished_at!)
  const date = isNaN(when.getTime())
    ? d.finished_at!
    : when.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' })
  return `Updated ${date}${d.version ? ' · v' + d.version : ''}`
}
// v2.21.0: list every owner (falls back to the single `owner` for older data).
function ownersOf(a: NavApp): { name: string; email?: string }[] {
  return (a.owners?.length ? a.owners : a.owner ? [a.owner] : []).filter(o => o?.name)
}
function ownerNamesOf(a: NavApp): string[] {
  return ownersOf(a).map(o => o.name)
}
function ownerLine(a: NavApp): string | null {
  const names = ownerNamesOf(a)
  if (!names.length) return null
  return `${names.length > 1 ? 'Owners' : 'Owner'}: ${names.join(', ')}`
}
function appDotClass(a: NavApp): string {
  const prodOk = a.production?.health?.status === 'healthy'
  const sandOk = a.sandbox?.health?.status === 'healthy'
  if (prodOk) return 'launcher-dot launcher-dot-green'
  if (sandOk) return 'launcher-dot launcher-dot-amber'
  return 'launcher-dot launcher-dot-red'
}
function appInitials(name: string): string {
  if (!name) return '?'
  const parts = name.trim().split(/\s+/).slice(0, 2)
  return parts.map(p => p[0]?.toUpperCase() || '').join('') || name[0].toUpperCase()
}
// v2.6.5: Settings is `platformAdminOnly`. Tier-2 admins still need
// access to user management / audit log etc. at the API level — they
// just shouldn't see the Settings entry in the sidebar.
// v2.6.9: Skills is `adminOnly` (admin OR platform_admin) and lives at
// the top level — was buried under /settings#skills, which non-platform
// admins couldn't reach after v2.6.5. Promoting because skill bundles
// are an admin-day-to-day workflow (assign skills to apps, refresh
// content) and don't belong behind a platform-level gate. DELETE-skill
// is still platform_admin-only (server-side gate), enforced both in
// the SkillsTab UI and on the API.
// Lucide "store" (MIT), inlined to match the shared 24x24 / 2px-stroke geometry
// of components/icons.tsx. The catalogue is a shelf of apps you can take one
// from, and none of the existing glyphs says that: Grid is the launcher and
// Layers is Manage, both of which sit beside it in the rail.
const StoreIcon = () => (
  <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24"
       fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"
       style={{ display: 'inline-block', verticalAlign: 'middle' }} aria-hidden="true">
    <path d="m2 7 1.5-3.5A1 1 0 0 1 4.4 3h15.2a1 1 0 0 1 .9.5L22 7" />
    <path d="M2 7h20v2a3 3 0 0 1-6 0 3 3 0 0 1-6 0 3 3 0 0 1-6 0z" />
    <path d="M4 12v8a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-8" />
    <path d="M10 21v-5h4v5" />
  </svg>
)

const NAV: NavItem[] = [
  // v2.34.0: Applications (called Launch until v2.218.3; the path stays /launch) leads the nav — it's the post-login landing page (v2.33.0)
  // and the app picker, so it should be reachable by name rather than only by
  // clicking an individual app or knowing that "/" happens to go there.
  // NavLink matches descendants, so it stays highlighted on /launch/<slug>.
  { id: 'launch',       label: 'Applications', href: '/launch',       icon: <Icon.Grid /> },
  { id: 'dashboard',    label: 'Dashboard',    href: '/dashboard',    icon: <Icon.Dashboard /> },
  { id: 'applications', label: 'Manage',       href: '/applications', icon: <Icon.Layers /> },
  { id: 'adopt',        label: 'Adopt an app', href: '/adopt',        icon: <Icon.Plus /> },
  { id: 'requests',     label: 'Requests',     href: '/requests',     icon: <Icon.Lightbulb /> },
  // v2.105.0: Crew — the platform-wide agent hub. Ungated: every person can
  // own agents, and the API scopes every row to the caller (the roster is
  // platform-wide by design, decisions and blocks are the caller's own).
  { id: 'crew',         label: 'Crew',         href: '/crew',         icon: <Icon.Users /> },
  { id: 'tasks',        label: 'My tasks',     href: '/tasks',        icon: <Icon.Check /> },
  { id: 'access-reviews', label: 'My reviews', href: '/access-reviews', icon: <Icon.ShieldCheck /> },
  // v2.59.x: the app catalogue. Deliberately ungated — every logged-in user
  // may browse it; only the per-row Deploy button is conditioned on
  // `platform.create_app`, which the page learns from GET /api/catalog.
  { id: 'catalog',      label: 'Catalogue',    href: '/catalog',      icon: <StoreIcon /> },
  // The cross-app audit log. Deliberately ungated, like Catalogue above:
  // GET /api/audit is permission-scoped server-side (platform admins see
  // everything, everyone else sees the apps where they hold
  // `app.audit.view`) and answers a caller with no such apps with an empty
  // list, not a 403. Since that permission is configurable in Settings, no
  // client-side role test can predict who it will answer usefully — the page
  // says "no audit entries you can see" instead.
  { id: 'audit',        label: 'Audit',        href: '/audit',        icon: <Icon.ShieldCheck /> },
  // Ungated like Audit: platform admins get every event, others fall back to their own activity.
  { id: 'events',       label: 'Events',       href: '/events',       icon: <Icon.Activity /> },
  // Ungated like Audit: the surveys API answers non-owners with 403 and the page explains.
  { id: 'surveys',      label: 'NPS & surveys', href: '/surveys',     icon: <Icon.Activity /> },
  { id: 'needs-attention', label: 'Needs attention', href: '/needs-attention', icon: <Icon.Activity />, platformAdminOnly: true },
  { id: 'governance', label: 'Governance', href: '/governance', icon: <Icon.ShieldCheck />, platformAdminOnly: true },
  { id: 'ownership', label: 'Ownership', href: '/ownership', icon: <Icon.ShieldCheck />, platformAdminOnly: true },
  { id: 'costs', label: 'Costs', href: '/costs', icon: <Icon.Activity />, platformAdminOnly: true },
  { id: 'intake',       label: 'Intake',       href: '/intake',       icon: <Icon.ShieldCheck />, platformAdminOnly: true },
  { id: 'capability-approvals', label: 'Capability approvals', href: '/capability-approvals', icon: <Icon.ShieldCheck />, platformAdminOnly: true },
  { id: 'access-review-campaigns', label: 'Access reviews', href: '/access-reviews/campaigns', icon: <Icon.ShieldCheck />, platformAdminOnly: true },
  { id: 'audit-integrity', label: 'Audit integrity', href: '/audit-integrity', icon: <Icon.ShieldCheck />, platformAdminOnly: true },
  { id: 'reconcile', label: 'Reconcile', href: '/reconcile', icon: <Icon.Activity />, platformAdminOnly: true },
  { id: 'docs',         label: 'Docs',         href: '/docs',         icon: <Icon.Book /> },
  { id: 'settings',     label: 'Settings',     href: '/settings',     icon: <Icon.Settings /> },
]

interface SubItem { id: string; label: string; href: string; platformAdminOnly?: boolean; ownerOrAdmin?: boolean; adminOnly?: boolean }

interface Props {
  children: React.ReactNode
  subItems?: SubItem[]
  activeSub?: string
}

interface VersionCheck { current: string; latest: string | null; update_available: boolean; reboot?: { required: boolean; packages: string[] } }

export function Layout({ children, subItems, activeSub }: Props) {
  const { isAuthed, signOut } = useAuth()
  const location = useLocation()
  const navigate = useNavigate()
  const { addTab } = useAppTabs()
  // v2.14.1: whether the user can create apps — gates the sidebar "+ Add
  // Application" button (mirrors canCreateApps: admins or a granted tier).
  const [canCreate, setCanCreate] = useState(false)
  const [pinned, setPinned] = useState(() => { try { return localStorage.getItem('cc_sb_pin') === '1' } catch { return false } })
  const [peek, setPeek] = useState(false)
  const sidebarRef = useRef<HTMLElement>(null)
  const openTimer = useRef<ReturnType<typeof setTimeout> | null>(null)
  const closeTimer = useRef<ReturnType<typeof setTimeout> | null>(null)
  const pointerInside = useRef(false)
  const accountOpen = useRef(false)
  const lastPointer = useRef<string>('mouse')
  const pointerDownAt = useRef(0)
  const [sidebarWidth, setSidebarWidth] = useState(() => {
    const v = parseInt(localStorage.getItem('cc_sb_w') || '', 10)
    return v >= 180 && v <= 460 ? v : 220
  })
  const [mobileOpen, setMobileOpen] = useState(false)
  // The phone drawer closes once a link in it is followed (a new path or a
  // settings #tab), and on Escape.
  useEffect(() => { setMobileOpen(false) }, [location.pathname, location.search, location.hash])
  useEffect(() => {
    if (!mobileOpen) return
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setMobileOpen(false) }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [mobileOpen])
  const collapsed = !pinned && !peek && !mobileOpen
  const appsLimit = useAppsLimit()
  const licensed = appsLimit?.source === 'licence' || appsLimit?.source === 'trial'
  const [theme, setTheme] = useState(() => localStorage.getItem('cc_theme') || 'dark')
  // The signed-in person, for the account button.
  const [account, setAccount] = useState<AccountUser | null>(null)
  const viewAs = useViewAsOptions()
  // v2.5.9: AppCrane version + update info is platform_admin-only. We
  // capture role here from /api/auth/me and gate every version-related
  // render on it; non-platform-admins never see the pill or the badge.
  const [userRole, setUserRole] = useState<string>('')
  const isPlatformAdmin = userRole === 'platform_admin'
  const [version, setVersion] = useState('')
  const [notifOpen, setNotifOpen] = useState(false)
  const [notifItems, setNotifItems] = useState<{ title: string; sub: string; color: string }[]>([])
  const [notifLoaded, setNotifLoaded] = useState(false)
  const [openRequests, setOpenRequests] = useState(0)
  // Crew phase 3: questions and first contacts waiting for YOU (GET /api/crew/waiting).
  // The in-app notification for Crew; ongoing Crew work never e-mails.
  const [crewWaiting, setCrewWaiting] = useState(0)
  // Things waiting for the caller on the other nav items, keyed by nav id (GET /api/nav/attention).
  const [attention, setAttention] = useState<Record<string, number>>({})
  const taskCounts = useTaskCount()
  const taskBadge = Math.max(taskCounts.open_assigned, taskCounts.unread)
  // v2.13.0: AppCrane's own What's New, shown to platform admins post-login
  // when the running version is newer than what they last saw.
  const [platformWN, setPlatformWN] = useState<{ currentVersion: string | null; changes: WhatsNewChange[]; seenUrl?: string; primaryLabel?: string; onPrimary?: () => void } | null>(null)
  // v2.13.0: app list merged into the main nav. Accessible apps grouped by
  // category; the whole section and each category collapse (persisted).
  const [navApps, setNavApps] = useState<NavApp[]>([])
  const [appsOpen, setAppsOpen] = useState(() => localStorage.getItem('cc_nav_apps_open') !== '0')
  const [closedCats, setClosedCats] = useState<Set<string>>(() => {
    try { return new Set(JSON.parse(localStorage.getItem('cc_nav_closed_cats') || '[]') as string[]) } catch { return new Set() }
  })
  const toggleAppsOpen = () => setAppsOpen(o => { const n = !o; try { localStorage.setItem('cc_nav_apps_open', n ? '1' : '0') } catch (_) {} ; return n })
  const toggleCat = (cat: string) => setClosedCats(prev => {
    const next = new Set(prev)
    if (next.has(cat)) next.delete(cat); else next.add(cat)
    try { localStorage.setItem('cc_nav_closed_cats', JSON.stringify([...next])) } catch (_) {}
    return next
  })
  // v2.5.6: AppCrane self-update auto-check. Today the version pill in the
  // sidebar only learns about updates on click — that's why people miss
  // them. We hit /api/version-check on mount + every 30 min so the pill
  // can render "↑ v2.5.7 available" without user action. Click still does
  // the self-update flow (uses updateInfo state, not DOM manipulation).
  const [updateInfo, setUpdateInfo] = useState<VersionCheck | null>(null)
  // Whether this update may reboot the server afterwards (asked when one is needed).
  const rebootAfterUpdate = useRef(false)
  const [updating, setUpdating] = useState(false)
  // What the pill says while an update is under way, and the deployments a
  // BUILDS_IN_FLIGHT refusal is waiting on (drives UpdateBlockedDialog).
  const [updatePhase, setUpdatePhase] = useState<'running' | 'reconnecting' | 'waiting'>('running')
  const [updateBlocked, setUpdateBlocked] = useState<BuildsInFlight | null>(null)
  const waitTimer = useRef<ReturnType<typeof setInterval> | null>(null)
  const notifRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme)
  }, [theme])

  useEffect(() => {
    if (!isAuthed) return
    adminApi.get<{ user: { name: string; email?: string; role: string; can_create_apps?: boolean; avatar_url?: string | null } }>('/api/auth/me')
      .then(d => {
        // v2.188.0: name, e-mail and role are shown in the account menu (top
        // right) instead of an "email (role)" line in the sidebar footer.
        const role = d.user.role || ''
        setAccount({ name: d.user.name, email: d.user.email, role, avatar_url: d.user.avatar_url || null })
        setUserRole(role)
        setCanCreate(role === 'platform_admin' || d.user.can_create_apps === true)
      })
      .catch(() => {})
    // Version display is platform-admin only (gated by isPlatformAdmin
    // on render below). The /api/info call still happens here for
    // backward compat — the response only renders when the role is
    // resolved. We deliberately skip /api/version-check fallback for
    // non-platform-admins because the endpoint now enforces the same.
    adminApi.get<{ version?: string }>('/api/info')
      .then(d => { if (d?.version) { setVersion('v' + d.version); setClientErrorVersion(d.version) } })
      .catch(() => {})
  }, [isAuthed])

  // v2.5.6: auto-check for AppCrane self-updates so the sidebar pill
  // can light up without the user clicking. Runs on mount and every 30
  // min; the server caches the GitHub call for 5 min so this is cheap.
  // v2.5.9: gated on isPlatformAdmin — regular admins don't see version
  // info or update offers; the endpoint enforces the same role server-side.
  useEffect(() => {
    if (!isAuthed || !isPlatformAdmin) return
    let cancelled = false
    const check = async () => {
      try {
        const data = await adminApi.get<VersionCheck>('/api/version-check')
        if (!cancelled) setUpdateInfo(data)
      } catch (_) { /* keep last good state */ }
    }
    check()
    const stop = setVisibleInterval(check, 30 * 60 * 1000)
    return () => { cancelled = true; stop() }
  }, [isAuthed, isPlatformAdmin])

  useEffect(() => () => { if (waitTimer.current) clearInterval(waitTimer.current) }, [])

  function stopWaiting() {
    if (waitTimer.current) clearInterval(waitTimer.current)
    waitTimer.current = null
  }

  // One POST to /api/self-update and what each outcome means. Returns
  // 'blocked' when deployments are still running so the caller decides
  // whether to show the dialog (first try) or keep waiting quietly (re-check).
  async function attemptSelfUpdate(force: boolean, quiet = false): Promise<'blocked' | 'done'> {
    const from = updateInfo?.current || ''
    setUpdating(true)
    setUpdatePhase('running')
    try {
      const q = [force ? 'force=1' : '', rebootAfterUpdate.current ? 'reboot=1' : ''].filter(Boolean).join('&')
      await adminApi.post(`/api/self-update${q ? `?${q}` : ''}`, {})
    } catch (err) {
      const blocked = buildsInFlightOf(err)
      if (blocked) {
        if (!quiet) setUpdateBlocked(blocked)
        return 'blocked'
      }
      // The request runs for minutes and the server exits at the end, so a
      // dropped connection most likely means the update is landing. Treat it
      // as "reconnecting" and let /api/info settle it, instead of an alert
      // claiming a failure that did not happen.
      if (!isConnectionDrop(err)) {
        alert('Self-update failed: ' + (err instanceof Error ? err.message : String(err)))
        setUpdating(false)
        return 'done'
      }
    }
    stopWaiting()
    setUpdatePhase('reconnecting')
    const next = await waitForNewVersion(from)
    if (next) {
      window.location.reload()
    } else {
      alert(`AppCrane is still reporting v${from}. The update may have failed — check the server log, or reload to see the current state.`)
      setUpdating(false)
    }
    return 'done'
  }

  async function runSelfUpdate(skipConfirm = false) {
    if (!updateInfo?.update_available || updating) return
    if (!skipConfirm && !confirm(`Update AppCrane from v${updateInfo.current} to v${updateInfo.latest}?\n\nThe server will rebuild the SPA and restart. Active deploys are checked first; you can wait for them or force the update.`)) return
    const rb = updateInfo.reboot
    rebootAfterUpdate.current = !!rb?.required && confirm(
      `This server also needs a reboot to finish installed system updates${rb.packages.length ? ` (${rb.packages.join(', ')})` : ''}.\n\n`
      + 'OK: reboot it once the update is confirmed healthy (after running deployments finish). Every app is down for a few minutes.\n'
      + 'Cancel: update without rebooting.')
    if (await attemptSelfUpdate(false) === 'blocked') setUpdating(false)
  }

  function forceSelfUpdate() {
    stopWaiting()
    setUpdateBlocked(null)
    void attemptSelfUpdate(true)
  }

  // "Wait": close the dialog and retry every 30 s; the first retry that is not
  // refused for in-flight builds starts the update.
  function waitThenUpdate() {
    setUpdateBlocked(null)
    setUpdating(true)
    setUpdatePhase('waiting')
    stopWaiting()
    let busy = false
    waitTimer.current = setInterval(async () => {
      if (busy) return
      busy = true
      const r = await attemptSelfUpdate(false, true)
      if (r === 'blocked') setUpdatePhase('waiting')
      busy = false
    }, 30_000)
  }

  function cancelUpdateBlocked() {
    stopWaiting()
    setUpdateBlocked(null)
    setUpdating(false)
  }

  // Open-requests counter for the Requests nav badge. v2.16.0: the Requests
  // page is now role-scoped (platform admin → all, app owner → their apps,
  // plain user → their own), so the badge queries the matching endpoint's
  // count, which applies the same visibility as the list:
  //   admin  → /api/enhancements/count  (fallback /owned/count)
  //   owner  → /api/enhancements/owned/count
  //   user   → /api/enhancements/my/count
  useEffect(() => {
    if (!isAuthed) return
    const adminLikeNow = userRole === 'platform_admin'
    const ownerNow = navApps.some(a => a.app_role === 'owner')
    const endpoint = adminLikeNow ? '/api/enhancements/count'
      : ownerNow ? '/api/enhancements/owned/count'
      : '/api/enhancements/my/count'
    const fetchCount = () =>
      adminApi.get<{ count: number }>(endpoint)
        .catch(() => adminLikeNow
          ? adminApi.get<{ count: number }>('/api/enhancements/owned/count').catch(() => ({ count: 0 }))
          : { count: 0 })
        .then(({ count }) => setOpenRequests(count || 0))
    fetchCount()
    return setVisibleInterval(fetchCount, 15000)
  }, [isAuthed, userRole, navApps])


  // Crew phase 3: same 15 s poll as the Requests badge. A failure (an agent
  // identity, which Crew refuses) just shows no badge.
  useEffect(() => {
    if (!isAuthed) return
    const fetchWaiting = () =>
      adminApi.get<{ waiting: number }>('/api/crew/waiting')
        .then(r => setCrewWaiting(r?.waiting || 0))
        .catch(() => setCrewWaiting(0))
    fetchWaiting()
    return setVisibleInterval(fetchWaiting, 15000)
  }, [isAuthed, location.pathname])

  useEffect(() => {
    if (!isAuthed) return
    const fetchAttention = () =>
      adminApi.get<{ counts: Record<string, number> }>('/api/nav/attention')
        .then(r => setAttention(r?.counts || {}))
        .catch(() => setAttention({}))
    fetchAttention()
    return setVisibleInterval(fetchAttention, 15000)
  }, [isAuthed, location.pathname])

  useEffect(() => {
    function handleClick(e: MouseEvent) {
      if (notifOpen && notifRef.current && !notifRef.current.contains(e.target as Node)) {
        setNotifOpen(false)
      }
    }
    document.addEventListener('click', handleClick)
    return () => document.removeEventListener('click', handleClick)
  }, [notifOpen])

  const togglePin = () => {
    const next = !pinned
    setPinned(next)
    if (!next) setPeek(pointerInside.current)
    try { localStorage.setItem('cc_sb_pin', next ? '1' : '') } catch (_) { /* private mode */ }
  }

  // Unpinned, the sidebar rests as an icon rail and opens over the page (no
  // reflow) on hover, focus or a tap. Hover-intent delays keep a pointer that
  // merely crosses the rail from flickering it open.
  const HOVER_OPEN_MS = 150
  const HOVER_CLOSE_MS = 300
  const clearPeekTimers = () => {
    if (openTimer.current) clearTimeout(openTimer.current)
    if (closeTimer.current) clearTimeout(closeTimer.current)
    openTimer.current = closeTimer.current = null
  }
  useEffect(() => clearPeekTimers, [])
  const isNarrow = () => window.matchMedia(NARROW_QUERY).matches
  const onSidebarPointerEnter = (e: React.PointerEvent) => {
    lastPointer.current = e.pointerType
    if (e.pointerType === 'touch') return
    pointerInside.current = true
    if (pinned || isNarrow()) return
    clearPeekTimers()
    openTimer.current = setTimeout(() => setPeek(true), HOVER_OPEN_MS)
  }
  // The account menu is portalled out of the sidebar. While it is open the
  // sidebar stays open under it; once it closes, the sidebar follows the
  // pointer and the focus again.
  const onAccountOpenChange = (open: boolean) => {
    accountOpen.current = open
    if (open) { clearPeekTimers(); return }
    const bar = sidebarRef.current
    pointerInside.current = lastPointer.current !== 'touch' && !!bar?.matches(':hover')
    if (pinned || pointerInside.current || bar?.contains(document.activeElement)) return
    clearPeekTimers()
    setPeek(false)
  }
  const onSidebarPointerLeave = (e: React.PointerEvent) => {
    if (e.pointerType === 'touch') return
    pointerInside.current = false
    if (pinned || accountOpen.current) return
    clearPeekTimers()
    closeTimer.current = setTimeout(() => setPeek(false), HOVER_CLOSE_MS)
  }
  const onSidebarPointerDown = (e: React.PointerEvent) => { lastPointer.current = e.pointerType; pointerDownAt.current = Date.now() }
  // Touch has no hover: the first tap on the resting rail opens it instead of
  // following whatever icon was under the finger.
  const onSidebarClickCapture = (e: React.MouseEvent) => {
    if (lastPointer.current !== 'touch' || pinned || peek || isNarrow()) return
    e.preventDefault()
    e.stopPropagation()
    setPeek(true)
  }
  const onSidebarFocus = () => {
    if (pinned || isNarrow()) return
    if (lastPointer.current === 'touch' && Date.now() - pointerDownAt.current < 800) return
    clearPeekTimers()
    setPeek(true)
  }
  const onSidebarBlur = (e: React.FocusEvent) => {
    if (pinned || pointerInside.current || accountOpen.current) return
    if (e.relatedTarget && sidebarRef.current?.contains(e.relatedTarget as Node)) return
    setPeek(false)
  }
  const onSidebarKeyDown = (e: React.KeyboardEvent) => {
    if (e.key !== 'Escape' || pinned || !peek) return
    clearPeekTimers()
    setPeek(false)
  }
  useEffect(() => {
    if (!peek || pinned) return
    const onDown = (ev: PointerEvent) => {
      if (accountOpen.current) return
      if (sidebarRef.current && !sidebarRef.current.contains(ev.target as Node)) { clearPeekTimers(); setPeek(false) }
    }
    document.addEventListener('pointerdown', onDown)
    return () => document.removeEventListener('pointerdown', onDown)
  }, [peek, pinned])
  useEffect(() => {
    if (lastPointer.current === 'touch' && !pointerInside.current) setPeek(false)
  }, [location.pathname])

  const toggleTheme = () => {
    const next = theme === 'dark' ? 'light' : 'dark'
    setTheme(next)
    localStorage.setItem('cc_theme', next)
  }

  // v2.21.0: owner-scoped notifications — surface, for apps you OWN only,
  // (1) failing health checks and (3) open requests awaiting you. The old
  // build read a.prod_down/sand_down, which /api/apps never returns, so it
  // was always empty; this reads the real nested health status.
  const loadNotifs = useCallback(async () => {
    try {
      const [appsRes, reqRes] = await Promise.all([
        adminApi.get<{ apps: any[] }>('/api/apps'),
        adminApi.get<{ requests: any[] }>('/api/enhancements/owned').catch(() => ({ requests: [] })),
      ])
      const owned = (appsRes.apps || []).filter(a => a.app_role === 'owner')
      const ownedSlugs = new Set(owned.map(a => a.slug))
      const items: typeof notifItems = []
      for (const a of owned) {
        if (a.production?.health?.status === 'down') items.push({ title: `${a.name} (prod)`, sub: 'Health check failing', color: 'var(--red)' })
        if (a.sandbox?.health?.status === 'down')    items.push({ title: `${a.name} (sandbox)`, sub: 'Health check failing', color: 'var(--orange, #f5a623)' })
      }
      const openByApp = new Map<string, number>()
      for (const r of (reqRes.requests || [])) {
        if (!ownedSlugs.has(r.app_slug)) continue
        if (String(r.status || '').toLowerCase() === 'done' || r.validated_at) continue
        openByApp.set(r.app_slug, (openByApp.get(r.app_slug) || 0) + 1)
      }
      for (const [slug, n] of openByApp) {
        const a = owned.find(x => x.slug === slug)
        items.push({ title: a?.name || slug, sub: `${n} request${n === 1 ? '' : 's'} awaiting you`, color: 'var(--accent)' })
      }
      setNotifItems(items)
      setNotifLoaded(true)
    } catch { /* transient — keep last known */ }
  }, [])

  // Load once the owned-app list is known, so the badge is accurate without
  // needing to open the panel first.
  useEffect(() => {
    if (navApps.some(a => a.app_role === 'owner')) loadNotifs()
  }, [navApps, loadNotifs])

  const openNotif = useCallback(() => {
    setNotifOpen(o => !o)
    if (!notifLoaded) loadNotifs()
  }, [notifLoaded, loadNotifs])

  // v2.13.0: load the accessible app list for the nav "Apps" section.
  //
  // v2.65.3: re-fetched on navigation, not once on mount. It used to run with an
  // empty dependency list and setNavApps was called from nowhere else, so the
  // sidebar was a snapshot of the moment the page loaded: install an app and it
  // did not appear, delete one and it stayed. That is worse than cosmetic —
  // an app missing from this list is one you cannot open or delete from the UI,
  // while it still holds its slug, so re-installing it answers 409 and the only
  // visible symptom is a name that is somehow taken by nothing.
  //
  // Keyed on pathname because every path that creates or deletes an app
  // navigates afterwards. GET /api/apps does one cached `docker ps` for the
  // whole list (v2.45.3), not one per app, so this is a cheap request rather
  // than a poll.
  useEffect(() => {
    adminApi.get<{ apps: NavApp[] }>('/api/apps')
      // v2.21.30: keep hidden apps in the list; appGroups filters them out for
      // non-platform-admins at render time (which re-runs once the role loads,
      // avoiding a fetch-vs-role race). Platform admins see hidden apps + a badge.
      .then(r => setNavApps((r?.apps || []).filter(a => a.app_role !== 'none')))
      .catch(() => setNavApps([]))
  }, [location.pathname])

  // v2.13.0: post-login AppCrane What's New for platform admins. Checked once
  // per browser session; the server records "seen" on dismiss so it won't
  // re-fire until the next AppCrane update.
  useEffect(() => {
    if (userRole !== 'platform_admin') return
    if (sessionStorage.getItem('cc_platform_wn') === '1') return
    sessionStorage.setItem('cc_platform_wn', '1')
    adminApi.get<{ current_version: string | null; changes: WhatsNewChange[] }>('/api/whats-new/platform')
      .then(r => { if (r?.changes?.length) setPlatformWN({ currentVersion: r.current_version, changes: r.changes, seenUrl: '/api/whats-new/platform/seen' }) })
      .catch(() => {})
  }, [userRole])

  // v2.15.0 / v2.21.0: drive the sidebar width (and the persistent app-tabs
  // overlay offset) from the user-set width. --sidebar-w feeds the sidebar +
  // content margin; --content-left tracks the *effective* left edge (56px
  // while collapsed) so the app-tabs overlay stays aligned.
  useEffect(() => {
    const root = document.documentElement.style
    root.setProperty('--sidebar-w', sidebarWidth + 'px')
    root.setProperty('--content-left', (pinned ? sidebarWidth : 56) + 'px')
  }, [pinned, sidebarWidth])

  // Drag-to-resize the sidebar. Persists the final width on mouse-up.
  const startResize = useCallback((e: React.MouseEvent) => {
    e.preventDefault()
    const startX = e.clientX
    const startW = sidebarWidth
    let latest = startW
    document.body.classList.add('resizing-sidebar')
    const onMove = (ev: MouseEvent) => {
      latest = Math.min(460, Math.max(180, startW + (ev.clientX - startX)))
      setSidebarWidth(latest)
    }
    const onUp = () => {
      document.removeEventListener('mousemove', onMove)
      document.removeEventListener('mouseup', onUp)
      document.body.classList.remove('resizing-sidebar')
      try { localStorage.setItem('cc_sb_w', String(latest)) } catch (_) { /* private mode */ }
    }
    document.addEventListener('mousemove', onMove)
    document.addEventListener('mouseup', onUp)
  }, [sidebarWidth])

  // v2.13.0: clicking the "update available" pill previews the new version's
  // What's New (current → latest) with an "Upgrade now" action — the same
  // dialog as the post-login one, just forward-looking.
  async function openUpgradeWhatsNew() {
    if (updating && updatePhase === 'waiting' && waitTimer.current) {
      if (confirm('Stop waiting for deployments and cancel the pending update?')) cancelUpdateBlocked()
      return
    }
    if (!updateInfo?.update_available || !updateInfo.latest || updating) return
    let changes: WhatsNewChange[] = []
    try {
      const r = await adminApi.get<{ changes: WhatsNewChange[] }>(
        `/api/whats-new/platform?from=${encodeURIComponent(updateInfo.current)}&to=${encodeURIComponent(updateInfo.latest)}`
      )
      changes = r?.changes || []
    } catch { /* still show the dialog so the user can upgrade */ }
    if (changes.length === 0) {
      changes = [{ version: updateInfo.latest, commit_hash: null, commit_message: 'A new version of AppCrane is available.', finished_at: null }]
    }
    setPlatformWN({
      currentVersion: updateInfo.latest,
      changes,
      primaryLabel: 'Upgrade now',
      onPrimary: () => runSelfUpdate(true),
    })
  }

  // Group nav apps by category; Uncategorized last.
  const appGroups: [string, NavApp[]][] = (() => {
    const m = new Map<string, NavApp[]>()
    for (const a of navApps) {
      // Hidden apps show in the sidebar only for platform admins (with a badge).
      if (a.visibility === 'hidden' && !isPlatformAdmin) continue
      const cat = (a.category || '').trim() || 'Uncategorized'
      if (!m.has(cat)) m.set(cat, [])
      m.get(cat)!.push(a)
    }
    return [...m.entries()].sort(([a], [b]) => a === 'Uncategorized' ? 1 : b === 'Uncategorized' ? -1 : a.localeCompare(b))
  })()

  const adminLike = userRole === 'platform_admin'
  const isOwner = navApps.some(a => a.app_role === 'owner')
  const currentPath = location.pathname
  // The catalogue can be switched off by a platform admin (Settings -> Security).
  // Default is ON: only an explicit '0' hides it, so an instance that has never
  // touched the setting keeps the page. `undefined` means "not answered yet" and
  // is treated as visible, so the entry does not flicker in on every page load.
  const [catalogEnabled, setCatalogEnabled] = useState(true)
  useEffect(() => {
    adminApi.get<{ value?: string | null }>('/api/settings/catalog_enabled')
      .then(r => setCatalogEnabled(r?.value !== '0'))
      .catch(() => setCatalogEnabled(true))
  }, [])

  const activeNav = NAV.find(n => n.href === currentPath)
  const activeNavId = activeNav?.id ?? ''

  // v2.14.3: split the nav — primary items (+ the Apps list) at the top, the
  // admin/config items pinned to the bottom of the rail.
  const BOTTOM_NAV = new Set(['applications', 'audit', 'docs', 'settings'])
  const gatedNav = NAV.filter(p => {
    if (p.platformAdminOnly && userRole !== 'platform_admin') return false
    if (p.adminOnly && !adminLike) return false
    if (p.ownerOrAdmin && !adminLike && !isOwner) return false
    if (p.id === 'settings' && !adminLike && !isOwner) return false
    if (p.id === 'catalog' && !catalogEnabled) return false
    // Manage is for app owners and platform admins, and lists only the apps the
    // person owns.
    if (p.id === 'applications' && !adminLike && !isOwner) return false
    // v2.16.0: Requests is everyone's home for their own requests, so it's
    // always shown (plain users see + delete their own submissions there).
    return true
  })
  const renderNavItem = (p: NavItem) => (
    <div key={p.id}>
      {p.external ? (
        <a href={p.href} className={'sidebar-link' + (location.pathname === p.href ? ' active' : '')} title={p.label} aria-label={collapsed ? p.label : undefined}>
          <span className="sidebar-link-icon">{p.icon}</span>
          <span className="sidebar-link-text">{p.label}</span>
        </a>
      ) : (
        <NavLink
          to={p.href}
          className={({ isActive }) => 'sidebar-link' + (isActive ? ' active' : '')}
          title={p.id === 'requests' && openRequests > 0 ? `${p.label} — ${openRequests} open`
            : p.id === 'crew' && crewWaiting > 0 ? `${p.label}: ${crewWaiting} waiting for you`
            : (attention[p.id] || 0) > 0 ? `${p.label}: ${attention[p.id]} need your action` : p.label}
          aria-label={!collapsed ? undefined
            : p.id === 'requests' && openRequests > 0 ? `${p.label}, ${openRequests} open`
            : p.id === 'crew' && crewWaiting > 0 ? `${p.label}, ${crewWaiting} waiting for you`
            : (attention[p.id] || 0) > 0 ? `${p.label}, ${attention[p.id]} need your action` : p.label}
        >
          <span className="sidebar-link-icon">{p.icon}</span>
          <span className="sidebar-link-text">{p.label}</span>
          {p.id === 'requests' && openRequests > 0 && <span className="sidebar-link-badge">{openRequests}</span>}
          {p.id === 'crew' && crewWaiting > 0 && <span className="sidebar-link-badge" aria-label={`${crewWaiting} waiting for you`}>{crewWaiting}</span>}
          {p.id === 'tasks' && taskBadge > 0 && <span className="sidebar-link-badge" aria-label={`${taskCounts.open_assigned} open, ${taskCounts.unread} unread`}>{taskBadge}</span>}
          {(attention[p.id] || 0) > 0 && <span className="sidebar-link-badge" aria-label={`${attention[p.id]} need your action`}>{attention[p.id]}</span>}
        </NavLink>
      )}
      {activeNavId === p.id && subItems && subItems.length > 0 && !collapsed && (
        <div className="sidebar-sub-nav">
          {subItems.filter(s => {
            if (s.platformAdminOnly && userRole !== 'platform_admin') return false
            if (s.ownerOrAdmin && !adminLike && !isOwner) return false
            if (s.adminOnly && !adminLike) return false
            return true
          }).map(s => (
            <a key={s.id} href={s.href} className={'sidebar-sub-link' + (activeSub === s.id ? ' active' : '')}>{s.label}</a>
          ))}
        </div>
      )}
    </div>
  )

  return (
    <div className="admin-layout">
      {/* Mobile topbar */}
      <div className="mobile-topbar">
        <a href="/dashboard" style={{ fontWeight: 700, fontSize: '1.05rem', textDecoration: 'none', color: 'var(--text)' }}>
          <Wordmark />
        </a>
        <div className="mobile-topbar-actions">
          <AccountMenu user={account} theme={theme} onToggleTheme={toggleTheme} onSignOut={signOut} viewAs={viewAs} />
          <button className="hamburger" onClick={() => setMobileOpen(o => !o)} aria-label="Menu" aria-expanded={mobileOpen} aria-controls="mainSidebar">&#9776;</button>
        </div>
      </div>

      {/* Overlay */}
      {mobileOpen && <div className="sidebar-overlay open" onClick={() => setMobileOpen(false)} />}

      {/* Sidebar */}
      <aside
        ref={sidebarRef}
        className={`admin-sidebar${collapsed ? ' collapsed' : ''}${peek && !pinned ? ' peek' : ''}${pinned ? ' pinned' : ''}${mobileOpen ? ' open' : ''}`}
        id="mainSidebar"
        aria-label="Main navigation"
        onPointerEnter={onSidebarPointerEnter}
        onPointerLeave={onSidebarPointerLeave}
        onPointerDown={onSidebarPointerDown}
        onClickCapture={onSidebarClickCapture}
        onFocus={onSidebarFocus}
        onBlur={onSidebarBlur}
        onKeyDown={onSidebarKeyDown}
      >
        {/* Logo + version */}
        <div className="sidebar-logo-section">
          <a href="/dashboard" className="sidebar-logo">
            <Wordmark compact={collapsed} />
            {licensed && !collapsed && (
              <span className={`sidebar-logo-pro${appsLimit?.source === 'trial' ? ' sidebar-logo-pro-trial' : ''}`}
                title={appsLimit?.source === 'trial' ? 'AppCrane Pro trial: unlimited apps for 30 days' : 'AppCrane Pro: licensed, unlimited apps'}>
                {appsLimit?.source === 'trial' ? 'Pro trial' : 'Pro'}
              </span>
            )}
          </a>
          {/* v2.14.1: the version + update pill lives in the sidebar (moved
              from the topbar). Platform-admin only; hidden in the icon rail. */}
          {isPlatformAdmin && (version || updateInfo?.current) && !collapsed && (
            <div className="sidebar-version">
              {updateInfo?.update_available ? (
                <span
                  className="topbar-version-pill topbar-version-pill-update"
                  title={`See what's new and update AppCrane v${updateInfo.current} → v${updateInfo.latest}`}
                  onClick={openUpgradeWhatsNew}
                >
                  {updating
                    ? (updatePhase === 'reconnecting' ? '⏳ updating — reconnecting…'
                      : updatePhase === 'waiting' ? '⏳ update waiting on deployments…'
                      : '⏳ updating…')
                    : <>↑ AppCrane v{updateInfo.latest}<span className="topbar-version-pill-current"> (now v{updateInfo.current})</span></>}
                </span>
              ) : (
                <span
                  className="topbar-version-pill"
                  title="Click to re-check for AppCrane updates"
                  onClick={async () => {
                    try {
                      const data = await adminApi.get<VersionCheck>('/api/version-check?force=1')
                      setUpdateInfo(data)
                      if (!data.update_available) {
                        alert(`AppCrane v${data.current} — already up to date${data.latest ? ` (latest is v${data.latest})` : ''}.`)
                      }
                    } catch { /* silent */ }
                  }}
                >
                  AppCrane {updateInfo?.current ? `v${updateInfo.current}` : version}
                </span>
              )}
              <LastUpdateNotice />
              {updateInfo?.reboot?.required && (
                <Link to="/settings#jobs" className="sidebar-update-notice sidebar-update-notice-bad" style={{ display: 'block' }}
                  title="Installed system updates take effect after a restart. Open Settings, Job Health to restart the server.">
                  Server restart needed{updateInfo.reboot.packages.length ? ` (${updateInfo.reboot.packages.join(', ')})` : ''}
                </Link>
              )}
            </div>
          )}
        </div>

        {/* Nav. Role-gating:
            - platformAdminOnly entries (Settings) hidden unless the
              caller is platform_admin (v2.6.5 tightened from v2.6.4
              which let admin see it too — tier-2 admins shouldn't
              normally need it)
            - Requests hidden when the user has zero open requests AND
              isn't admin/platform_admin (no use for the page either way) */}
        {canCreate && (
          <button
            type="button"
            className="sidebar-add-app btn btn-accent"
            onClick={() => navigate('/applications', { state: { addApp: true } })}
            title="Add Application"
            aria-label="Add Application"
          >{collapsed ? '+' : '+ Add Application'}</button>
        )}
        <nav className="sidebar-nav">
          {gatedNav.filter(p => !BOTTOM_NAV.has(p.id)).map(renderNavItem)}

          {/* v2.13.0: merged launcher — accessible apps live in the main nav,
              grouped by category. Section + each category collapse. Apps open
              inline at /launch/:slug. Hidden in the icon-rail (collapsed) mode. */}
          {!collapsed && navApps.length > 0 && (
            <div className="sidebar-apps">
              <button className="sidebar-apps-toggle" onClick={toggleAppsOpen} title="Apps">
                <span className="sidebar-apps-label">Apps</span>
                <span className="sidebar-apps-chev">{appsOpen ? '▾' : '▸'}</span>
              </button>
              {appsOpen && appGroups.map(([cat, list]) => {
                const closed = closedCats.has(cat)
                return (
                  <div key={cat} className="sidebar-apps-group">
                    <button className="sidebar-apps-cat" onClick={() => toggleCat(cat)}>
                      <span className="sidebar-apps-chev">{closed ? '▸' : '▾'}</span>
                      <span className="sidebar-apps-cat-name">{cat}</span>
                      <span className="sidebar-apps-count">{list.length}</span>
                    </button>
                    {!closed && list.map(a => (
                      <div
                        key={a.slug}
                        role="button"
                        tabIndex={0}
                        className={'sidebar-app-link' + (location.pathname === `/launch/${a.slug}` ? ' active' : '')}
                        onClick={() => { addTab({ slug: a.slug, name: a.name, hasIcon: a.has_icon }); navigate(`/launch/${a.slug}`) }}
                        onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); addTab({ slug: a.slug, name: a.name, hasIcon: a.has_icon }); navigate(`/launch/${a.slug}`) } }}
                        title={[a.name, a.description, ownerLine(a), lastUpdateLine(a)].filter(Boolean).join('\n')}
                      >
                        <span className="sidebar-app-ico">
                          {a.has_icon
                            ? <img src={`/api/apps/${a.slug}/icon`} alt="" />
                            : <span>{appInitials(a.name)}</span>}
                          <span className={appDotClass(a)} />
                        </span>
                        <span className="sidebar-app-text">
                          <span className="sidebar-app-name">
                            {a.name}
                            {a.visibility === 'hidden' && (
                              <span className="sidebar-app-hidden" aria-label="Hidden app" title="Hidden — visible to platform admins only">
                                <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                  <path d="M9.88 9.88a3 3 0 1 0 4.24 4.24" />
                                  <path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68" />
                                  <path d="M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61" />
                                  <line x1="2" x2="22" y1="2" y2="22" />
                                </svg>
                              </span>
                            )}
                          </span>
                          {ownersOf(a).length > 0 && (
                            <span className="sidebar-app-owner">
                              by {ownersOf(a).map((o, i) => (
                                <span key={i}>
                                  {i > 0 && ', '}
                                  {o.email
                                    ? <a
                                        href={`mailto:${o.email}`}
                                        onClick={e => e.stopPropagation()}
                                        title={`Email ${o.name}`}
                                      >{o.name}</a>
                                    : o.name}
                                </span>
                              ))}
                            </span>
                          )}
                        </span>
                      </div>
                    ))}
                  </div>
                )
              })}
            </div>
          )}

          {/* v2.21.15: collapsed icon-rail — apps stay reachable as icons when
              the sidebar is minimized (flattened across categories). */}
          {collapsed && navApps.length > 0 && (
            <div className="sidebar-apps-rail">
              {appGroups.flatMap(([, list]) => list).map(a => (
                <div
                  key={a.slug}
                  role="button"
                  tabIndex={0}
                  className={'sidebar-app-rail-link' + (location.pathname === `/launch/${a.slug}` ? ' active' : '')}
                  onClick={() => { addTab({ slug: a.slug, name: a.name, hasIcon: a.has_icon }); navigate(`/launch/${a.slug}`) }}
                  onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); addTab({ slug: a.slug, name: a.name, hasIcon: a.has_icon }); navigate(`/launch/${a.slug}`) } }}
                  title={a.name}
                  aria-label={a.name}
                >
                  <span className="sidebar-app-ico">
                    {a.has_icon
                      ? <img src={`/api/apps/${a.slug}/icon`} alt="" />
                      : <span>{appInitials(a.name)}</span>}
                    <span className={appDotClass(a)} />
                  </span>
                </div>
              ))}
            </div>
          )}
        </nav>

        {/* v2.14.3: admin/config items (Manage, Docs, Settings) pinned to the
            bottom of the rail, above the footer. */}
        <nav className="sidebar-nav sidebar-nav-bottom">
          {gatedNav.filter(p => BOTTOM_NAV.has(p.id)).map(renderNavItem)}
        </nav>

        {/* Footer: notifications and the pin. Who you are, View as..., the
            theme and Sign out are in the account menu below it. */}
        <div className="sidebar-footer">
          <div className="sidebar-footer-row">
            {/* v2.21.0: notifications live here now (moved from the topbar),
                owner-scoped — only shown to owners, only about their apps. */}
            {isOwner && (
              <div className="notif-wrap" ref={notifRef}>
                <button className="notif-bell-btn" onClick={openNotif} title="Notifications" aria-label="Notifications">🔔</button>
                {notifItems.length > 0 && (
                  <span className="notif-badge show">{notifItems.length}</span>
                )}
                <div className={`notif-dropdown${notifOpen ? ' open' : ''}`}>
                  <div className="notif-dd-hdr">Notifications</div>
                  {notifItems.length === 0
                    ? <div className="notif-empty">You're all caught up.</div>
                    : notifItems.map((n, i) => (
                      <div key={i} className="notif-row">
                        <div className="notif-row-dot" style={{ background: n.color }} />
                        <div>
                          <div className="notif-row-title">{n.title}</div>
                          <div className="notif-row-sub">{n.sub}</div>
                        </div>
                      </div>
                    ))
                  }
                </div>
              </div>
            )}
            <button
              className="sidebar-collapse-btn"
              onClick={togglePin}
              style={{ marginLeft: 'auto' }}
              aria-pressed={pinned}
              aria-label={pinned ? 'Stop keeping the sidebar expanded' : 'Keep the sidebar expanded'}
              title={pinned ? 'Collapse to icons, expand on hover' : 'Keep expanded'}
            >
              {pinned ? '◄' : '📌'}{!collapsed && <span>{pinned ? ' Unpin' : ' Keep expanded'}</span>}
            </button>
          </div>
        </div>

        {/* The account button. Below 900px the sidebar is a drawer, and the
            button sits in the mobile top bar instead (one of the two is shown). */}
        <div className="sidebar-account">
          <AccountMenu user={account} theme={theme} onToggleTheme={toggleTheme} onSignOut={signOut} viewAs={viewAs} inSidebar onOpenChange={onAccountOpenChange} />
        </div>
      </aside>

      {/* v2.21.0: drag handle to resize the sidebar (hidden in the icon rail). */}
      {pinned && (
        <div
          className="sidebar-resizer"
          onMouseDown={startResize}
          role="separator"
          aria-orientation="vertical"
          aria-label="Resize sidebar"
          title="Drag to resize"
        />
      )}

      {/* Page content */}
      <main className={`admin-content${pinned ? '' : ' collapsed'}`}>
        <ViewAsBanner />
        <CredentialAlertBanner />
        <Suspense fallback={null}>{children}</Suspense>
      </main>
      {platformWN && (
        <WhatsNewModal
          appName="AppCrane"
          currentVersion={platformWN.currentVersion}
          changes={platformWN.changes}
          seenUrl={platformWN.seenUrl}
          primaryLabel={platformWN.primaryLabel}
          onPrimary={platformWN.onPrimary}
          onClose={() => setPlatformWN(null)}
        />
      )}
      {updateBlocked && (
        <UpdateBlockedDialog
          blocked={updateBlocked}
          onWait={waitThenUpdate}
          onForce={forceSelfUpdate}
          onClose={cancelUpdateBlocked}
        />
      )}
    </div>
  )
}
