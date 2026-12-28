import { useCallback, useEffect, useRef, useState } from 'react'
import { SandboxViewAsBanner } from '../components/appManage/SandboxViewAsCard'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { adminApi } from '../adminApi'
import { usePeek, type PeekCtx } from '../hooks/usePeek'
import { RequestModal } from '../components/runtime-topbar/RequestModal'
import { SurveyCard } from '../components/runtime-topbar/SurveyCard'
import { CoderPanel } from '../components/coder/CoderPanel'
import { coderApi, type CoderAvailability } from '../components/coder/api'
import { CommentsLayer, COMMENTS_DOCK_WIDTH } from '../components/comments/CommentsLayer'
import { Icon } from '../components/icons'
import { EnvActionMenu, type EnvMenuState } from '../components/EnvActionMenu'
import { WhatsNewModal, type WhatsNewChange } from '../components/WhatsNewModal'
import { appOpenUrl } from '../lib/appLinks'
import { setVisibleInterval } from '../utils/visibleInterval'
import { useEnvHealth } from '../components/appViewer/useEnvHealth'
import { EnvStatusPanel, EnvUnstableBanner } from '../components/appViewer/EnvStatusPanel'
import { frameShowsUnavailable } from '../components/appViewer/envStatus'
import { AppMessageBar } from '../components/appViewer/AppMessageBar'
import { NoAccessNotice, NotDeployedNotice } from '../components/appViewer/AppNotice'
import { envDeploying, envLive } from '../components/appViewer/envLive'

/**
 * One app rendered inline, hosted by the <crane-app-topbar> element (env switch,
 * per-env version, refresh, fold) + point-and-click Request flow. Takes the slug
 * as a prop and stays mounted while hidden (display toggled by `active`) so the
 * app tabs keep their iframes — and their state — alive when you switch away.
 * Back closes the tab.
 */

interface AppRow {
  slug:         string
  name:         string
  has_icon?:    boolean
  github_url?:  string
  // Where this app's code lives. /api/apps serves both columns verbatim —
  // withoutSecretColumns strips only *_encrypted — so the coder's eligibility
  // is decided from the app list the frame already loads, with no second call.
  source_type?:  string | null
  repo_backend?: string | null
  /** This caller's role on this app: 'admin' | 'owner' | 'user' | 'viewer' | 'none'. */
  app_role?:     string
  owners?:       { name?: string }[]
  /** Only on app_role 'none': this person already asked for access. */
  access_requested?: boolean
  production?: { health?: { status: string }; deploy?: { version?: string; status?: string }; live?: boolean }
  sandbox?:    { health?: { status: string }; deploy?: { version?: string; status?: string }; live?: boolean }
  /** The app's "Show Sandbox to users" setting. */
  show_sandbox?: boolean
  /** Server-computed: whether THIS caller is offered Sandbox. Absent = yes. */
  sandbox_visible?: boolean
  /** Where the browser opens each environment (lib/appLinks.ts). */
  url?:         string
  sandbox_url?: string
}

interface Stage {
  slug: string; name: string; hasIcon: boolean
  /** managed + repo_backend 'local' — the only shape /api/coder will accept. */
  craneHosted: boolean
  /** admin/owner here, i.e. the bar coder.js's requireAppAdmin enforces on release. */
  canRelease: boolean
  /** The app-scoped half of who may promote. The server's rule is
   *  `isAdmin(user) || roleForUserOnApp(...) === 'owner'` (deploy.js:287), so a
   *  platform admin qualifies too — that half is `platformAdmin` below, fetched
   *  once from /api/me, because the app payload carries no global role. */
  isOwner: boolean
  env: 'production' | 'sandbox'
  url: string; prodUrl: string; sandUrl: string; prodVersion: string; sandVersion: string
  /** Sandbox is hidden from users but this viewer still gets it: show the hint. */
  sandHidden: boolean
  /** Nothing was ever deployed to Sandbox: its switch is shown greyed out. */
  sandUndeployed: boolean
  /** The same for Production. */
  prodUndeployed: boolean
  /** Whether anything runs behind each URL; without it the frame would be blank. */
  live: Record<'production' | 'sandbox', boolean>
  deploying: Record<'production' | 'sandbox', boolean>
  owners: string[]
}

interface NoAccess { slug: string; name: string; owners: string[]; requested: boolean }

const ownerNames = (app: AppRow) => (app.owners ?? []).map(o => o.name || '').filter(Boolean)

function buildStage(app: AppRow): Stage {
  const prodUrl = appOpenUrl(app, 'production')
  // A member of an app that hides Sandbox gets no sandbox URL at all, which is
  // what removes the topbar's env switch and stops a sandbox-only app from
  // opening there. The route itself still works; this is the launcher.
  const sandboxOffered = app.sandbox_visible !== false
  const sandUrl = sandboxOffered ? appOpenUrl(app, 'sandbox') : ''
  const prodOk = app.production?.health?.status === 'healthy'
  const sandOk = app.sandbox?.health?.status === 'healthy'
  // v2.32.1: deployment presence decides first, health only breaks ties.
  // Health is 'unknown' whenever an app has no health-check row — the common
  // case — so keying solely off `healthy` sent a sandbox-only app to
  // production (unknown !== healthy on both sides ⇒ production), opening a URL
  // with nothing behind it. Prefer production, but fall back to sandbox when
  // production has no live deployment at all, or when production is failing
  // while sandbox is passing.
  const prodLive = envLive(app.production)
  const sandLive = sandboxOffered && envLive(app.sandbox)
  const useSand = sandLive && (!prodLive || (!prodOk && sandOk))
  return {
    slug: app.slug, name: app.name, hasIcon: !!app.has_icon,
    // Same predicate as server/services/managedRepo.js usesLocalRepo(): a NULL
    // repo_backend on a managed app means its repo is on GitHub, not here.
    craneHosted: app.source_type === 'managed' && app.repo_backend === 'local',
    canRelease: app.app_role === 'admin' || app.app_role === 'owner',
    isOwner: app.app_role === 'owner',
    env: useSand ? 'sandbox' : 'production',
    url: useSand ? sandUrl : prodUrl,
    prodUrl, sandUrl,
    prodVersion: app.production?.deploy?.version || '',
    sandVersion: sandboxOffered ? (app.sandbox?.deploy?.version || '') : '',
    sandHidden: sandboxOffered && app.show_sandbox === false,
    sandUndeployed: !app.sandbox?.deploy,
    prodUndeployed: !app.production?.deploy,
    live: { production: prodLive, sandbox: sandLive },
    deploying: { production: envDeploying(app.production), sandbox: sandboxOffered && envDeploying(app.sandbox) },
    owners: ownerNames(app),
  }
}

interface Props {
  slug: string
  active: boolean
  onClose: () => void
  /** Told when the app's topbar is hidden or shown, so the tab strip goes with it. */
  onFoldChange?: (slug: string, folded: boolean) => void
}

export function AppFrame({ slug, active, onClose, onFoldChange }: Props) {
  const [stage, setStage] = useState<Stage | null>(null)
  const [status, setStatus] = useState<'loading' | 'ready' | 'notfound' | 'noaccess'>('loading')
  const [noAccess, setNoAccess] = useState<NoAccess | null>(null)
  const [folded, setFolded] = useState(false)
  const [envMenu, setEnvMenu] = useState<EnvMenuState | null>(null)
  // Mirrors deploy.js's isAdmin() half. Without it a platform admin — who the
  // server WILL let promote — is shown no menu at all.
  const [platformAdmin, setPlatformAdmin] = useState(false)
  const [viewerId, setViewerId] = useState<number | null>(null)
  const [envNotice, setEnvNotice] = useState<string | null>(null)
  // Whether the coder can run here, and if not, every reason why. Fetched per
  // app rather than inferred from the app row: the credential half depends on
  // the SIGNED-IN user's own Claude token, which the app row cannot know.
  const [coderAvail, setCoderAvail] = useState<CoderAvailability | null>(null)

  useEffect(() => {
    if (!stage?.slug) return
    let alive = true
    setCoderAvail(null)
    coderApi.availability(stage.slug)
      .then(a => { if (alive) setCoderAvail(a) })
      // An unanswerable availability check must not look like "available":
      // report it as a gap, so the panel still explains rather than starting a
      // session blind.
      .catch(e => {
        if (alive) setCoderAvail({
          available: false, can_release: false,
          gaps: [{
            code: 'AVAILABILITY_UNKNOWN',
            title: "Couldn't check whether the coder can run here",
            detail: e instanceof Error ? e.message : String(e),
            fix: 'Reload the page. If it keeps happening, this is worth reporting.',
          }],
        })
      })
    return () => { alive = false }
  }, [stage?.slug])

  useEffect(() => {
    let alive = true
    adminApi.get<{ user?: { id?: number; role?: string } }>('/api/me')
      .then(r => {
        if (!alive) return
        setPlatformAdmin(r?.user?.role === 'platform_admin')
        setViewerId(r?.user?.id ?? null)
      })
      .catch(() => { /* not fatal: the menu just stays hidden */ })
    return () => { alive = false }
  }, [])
  // What's New: each time this tab is shown, ask whether production has
  // shipped versions this user hasn't acknowledged. Same contract as
  // FrameOverlay in Applications.tsx; the server stays silent on a first visit.
  const [whatsNew, setWhatsNew] = useState<{ currentVersion: string | null; changes: WhatsNewChange[] } | null>(null)
  useEffect(() => {
    if (!active || !slug) return
    let cancelled = false
    adminApi
      .get<{ current_version: string | null; changes: WhatsNewChange[]; first_time: boolean }>(
        `/api/apps/${encodeURIComponent(slug)}/whats-new`,
      )
      .then(r => {
        if (cancelled || !r) return
        if (!r.first_time && r.changes && r.changes.length > 0) {
          setWhatsNew({ currentVersion: r.current_version, changes: r.changes })
        }
      })
      .catch(() => { /* a nice-to-have, never a blocker */ })
    return () => { cancelled = true }
  }, [slug, active])
  const [refreshNonce, setRefreshNonce] = useState(0)
  const topbarRef = useRef<HTMLElement>(null)
  const iframeRef = useRef<HTMLIFrameElement>(null)

  // One picker, two consumers. usePeek has a single `ctx`, so whoever started
  // the pick has to be recorded — otherwise a pick meant for the coder prompt
  // also pops the Request modal.
  const peek = usePeek(iframeRef)
  const [peekFor, setPeekFor] = useState<'request' | 'coder' | 'comment'>('request')
  const [requestCtx, setRequestCtx] = useState<PeekCtx | null>(null)
  const [coderCtx, setCoderCtx] = useState<PeekCtx | null>(null)
  const [coderOpen, setCoderOpen] = useState(false)
  const [commentCtx, setCommentCtx] = useState<PeekCtx | null>(null)
  const [commentsOpen, setCommentsOpen] = useState(false)
  const [commentCount, setCommentCount] = useState(0)
  const [commentId, setCommentId] = useState<number | null>(null)
  useEffect(() => {
    if (!peek.ctx) return
    if (peekFor === 'coder') setCoderCtx(peek.ctx)
    else if (peekFor === 'comment') setCommentCtx(peek.ctx)
    else setRequestCtx(peek.ctx)
    peek.clear()
  }, [peek.ctx]) // eslint-disable-line react-hooks/exhaustive-deps

  const startRequestPick = () => { setPeekFor('request'); peek.start() }
  const startCoderPick   = () => { setPeekFor('coder');   peek.start() }

  // The panel is docked, not overlaid: the iframe shrinks by exactly this many
  // pixels (--frame-dock-width) so the app stays visible and usable while the
  // conversation is about it.
  const CODER_DOCK_WIDTH = 460
  const dockWidth = coderOpen ? CODER_DOCK_WIDTH : commentsOpen ? COMMENTS_DOCK_WIDTH : 0
  const closeComments = () => { setCommentsOpen(false); setCommentCtx(null); if (peekFor === 'comment') peek.stop() }

  // ?coder=1 is how the Requests page hands over after sending requests to the
  // coder: land on Sandbox with the panel open on the session they went to.
  // &session=<id> names that session; without it the panel finds the app's
  // latest. The key remounts the panel, so one that was already open looks the
  // session up again instead of keeping the "no session yet" it found earlier.
  const [searchParams, setSearchParams] = useSearchParams()
  const navigate = useNavigate()
  const [coderKey, setCoderKey] = useState(0)
  const [coderSession, setCoderSession] = useState<string | null>(null)
  const openCoder = active && searchParams.get('coder') === '1' && stage?.slug === slug
  useEffect(() => {
    if (!openCoder) return
    setStage(s => (s && s.sandUrl ? { ...s, env: 'sandbox', url: s.sandUrl } : s))
    setCoderSession(searchParams.get('session'))
    setCoderKey(k => k + 1)
    setCommentsOpen(false)
    setCoderOpen(true)
    setSearchParams(p => { p.delete('coder'); p.delete('session'); return p }, { replace: true })
  }, [openCoder]) // eslint-disable-line react-hooks/exhaustive-deps

  // ?comment=<id>, from the comment e-mail: Sandbox with that thread open.
  const askedComment = active && stage?.slug === slug ? Number(searchParams.get('comment')) || null : null
  useEffect(() => {
    if (!askedComment) return
    setStage(s => (s && s.sandUrl ? { ...s, env: 'sandbox', url: s.sandUrl } : s))
    setCommentId(askedComment)
    setCoderOpen(false)
    setCommentsOpen(true)
    setSearchParams(p => { p.delete('comment'); return p }, { replace: true })
  }, [askedComment]) // eslint-disable-line react-hooks/exhaustive-deps

  /** Open one page of the app in the frame. `page` is a path inside the app. */
  const goToPage = useCallback((page: string) => setStage(s => {
    if (!s) return s
    const u = new URL(s.env === 'sandbox' ? s.sandUrl : s.prodUrl, location.href)
    u.pathname = u.pathname.replace(/\/+$/, '') + page
    u.searchParams.set('_ts', String(Date.now()))
    return { ...s, url: u.origin === location.origin ? u.pathname + u.search : u.href }
  }), [])

  useEffect(() => {
    let cancelled = false
    setStatus('loading')
    adminApi.get<{ apps: AppRow[] }>('/api/apps?previews=1')
      .then(r => {
        if (cancelled) return
        const app = (r?.apps || []).find(a => a.slug === slug)
        if (!app) { setStage(null); setStatus('notfound'); return }
        // Listed only so they can ask for access: it carries no URL state, and
        // its URL answers with a sign-in redirect the frame shows as blank.
        if (app.app_role === 'none') {
          setStage(null)
          setNoAccess({ slug: app.slug, name: app.name, owners: ownerNames(app), requested: !!app.access_requested })
          setStatus('noaccess')
          return
        }
        setStage(buildStage(app))
        setStatus('ready')
      })
      .catch(() => { if (!cancelled) { setStage(null); setStatus('notfound') } })
    return () => { cancelled = true }
  }, [slug])

  // While a notice stands in for the app, look again every 20 s: access may be
  // granted, or the deploy may finish. A failed look keeps what is on screen.
  const notDeployed = status === 'ready' && !!stage && !stage.live[stage.env]
  const [lookNonce, setLookNonce] = useState(0)
  const waiting = active && (status === 'noaccess' || notDeployed)
  useEffect(() => {
    if (!waiting) return
    let cancelled = false
    const look = () => adminApi.get<{ apps: AppRow[] }>('/api/apps?previews=1').then(r => {
      const app = (r?.apps || []).find(a => a.slug === slug)
      if (cancelled || !app || app.app_role === 'none') return
      const next = buildStage(app)
      setStage(s => {
        // The environment on screen stays: the notice offers the other one.
        if (!s || (s.env === 'sandbox' && !next.sandUrl)) return next
        return { ...next, env: s.env, url: s.env === 'sandbox' ? next.sandUrl : next.prodUrl }
      })
      setStatus('ready')
    }).catch(() => {})
    if (lookNonce) void look()
    const stop = setVisibleInterval(look, 20_000)
    return () => { cancelled = true; stop() }
  }, [waiting, slug, lookNonce])

  useEffect(() => {
    const el = topbarRef.current
    if (!el || !stage) return

    const onBack = () => onClose()
    const onRefresh = () => {
      setRefreshNonce(n => n + 1)
      setStage(s => {
        if (!s) return s
        const base = s.env === 'sandbox' ? s.sandUrl : s.prodUrl
        const sep = base.includes('?') ? '&' : '?'
        return { ...s, url: `${base}${sep}_ts=${Date.now()}` }
      })
    }
    const onEnv = (e: Event) => {
      const env = (e as CustomEvent<{ env: 'production' | 'sandbox' }>).detail.env
      setStage(s => (s ? { ...s, env, url: env === 'sandbox' ? s.sandUrl : s.prodUrl } : s))
      // The coder lives on the Sandbox tab. Leaving it closes the panel; a turn
      // in progress keeps running on the server and is there when you return.
      if (env !== 'sandbox') setCoderOpen(false)
      if (env !== 'sandbox') { setCommentsOpen(false); setCommentCtx(null) }
    }
    const onFold = (e: Event) => {
      const next = (e as CustomEvent<{ folded: boolean }>).detail.folded
      setFolded(next)
      onFoldChange?.(slug, next)
    }
    // preventDefault is the element's signal that we rendered a menu; without
    // it the bar leaves the browser's own context menu alone, which is what a
    // non-owner should still get.
    const onEnvMenu = (e: Event) => {
      const ev = e as CustomEvent<{ env: 'production' | 'sandbox'; x: number; y: number }>
      if (!stage?.isOwner && !platformAdmin) return
      ev.preventDefault()
      setEnvMenu({ env: ev.detail.env, x: ev.detail.x, y: ev.detail.y })
    }

    el.addEventListener('crane-back',        onBack)
    el.addEventListener('crane-refresh',     onRefresh)
    el.addEventListener('crane-env-change',  onEnv)
    el.addEventListener('crane-fold-toggle', onFold)
    el.addEventListener('crane-env-menu',    onEnvMenu)
    const onReleases = (e: Event) => {
      const url = (e as CustomEvent<{ url: string }>).detail.url
      if (!url.startsWith('/')) return
      e.preventDefault()
      navigate(url)
    }
    el.addEventListener('crane-open-releases', onReleases)
    return () => {
      el.removeEventListener('crane-open-releases', onReleases)
      el.removeEventListener('crane-back',        onBack)
      el.removeEventListener('crane-refresh',     onRefresh)
      el.removeEventListener('crane-env-change',  onEnv)
      el.removeEventListener('crane-fold-toggle', onFold)
      el.removeEventListener('crane-env-menu',    onEnvMenu)
    }
  }, [slug, stage?.slug, stage?.isOwner, platformAdmin, onClose, onFoldChange, navigate])

  // Re-check the app's LIVE versions on open, env switch, and every refresh.
  //
  // v2.31.2: probe BOTH envs, not just the active one. The topbar renders the
  // production and sandbox version chips side by side, but their initial values
  // come from the deploy RECORD (`app.*.deploy.version` — what AppCrane last
  // recorded shipping), which disagrees with what the container is actually
  // serving after a rollback, a restart onto an older image, or a partly-failed
  // deploy. Probing only the active env left the other chip showing the stale
  // record until you clicked its tab — at which point the number visibly
  // changed, which reads as the UI contradicting itself.
  useEffect(() => {
    if (!stage?.slug) return
    const s = stage.slug
    let cancelled = false

    const probe = (env: 'production' | 'sandbox') =>
      adminApi.get<{ version?: string }>(`/api/apps/${encodeURIComponent(s)}/live-version/${env}`)
        .then(r => {
          // No version means that env isn't deployed or isn't answering — keep
          // the recorded value rather than blanking a chip that was readable.
          if (cancelled || !r?.version) return
          setStage(prev => {
            if (!prev || prev.slug !== s) return prev
            return env === 'sandbox'
              ? { ...prev, sandVersion: r.version! }
              : { ...prev, prodVersion: r.version! }
          })
        })
        .catch(() => {})

    probe('production')
    // Not for a viewer the app hides Sandbox from: there is no chip to fill.
    if (stage.sandUrl) probe('sandbox')
    return () => { cancelled = true }
  }, [stage?.slug, stage?.env, stage?.sandUrl, refreshNonce])

  // Health before and while the app is shown: a down or restarting env gets a
  // status panel instead of an iframe that cannot connect, and the app is
  // mounted again once it answers.
  const [healthNonce, setHealthNonce] = useState(0)
  const [openAnyway, setOpenAnyway] = useState(false)
  const [frameFailed, setFrameFailed] = useState(false)
  // The health check is the app owner's and platform admins' to read; for others
  // the app just opens, and a failed frame still shows the panel.
  // Polled for hidden tabs too (every 30 s while up): a tab that waited for a
  // first answer on becoming active would drop the iframe it keeps alive.
  const health = useEnvHealth(stage?.slug, stage?.env, !!stage?.isOwner || platformAdmin, healthNonce)
  // A fresh URL, as Refresh makes: the iframe and everything keyed on its URL
  // (the coder panel, the picker) attach to the new element.
  const reloadFrame = () => setStage(s => {
    if (!s) return s
    const base = s.env === 'sandbox' ? s.sandUrl : s.prodUrl
    return { ...s, url: `${base}${base.includes('?') ? '&' : '?'}_ts=${Date.now()}` }
  })
  useEffect(() => { setOpenAnyway(false); setFrameFailed(false) }, [stage?.slug, stage?.env])
  useEffect(() => {
    if (!frameFailed || health.block) return
    const t = setTimeout(() => { setFrameFailed(false); reloadFrame() }, 15_000)
    return () => clearTimeout(t)
  }, [frameFailed, health.block])
  const showPanel = !openAnyway && (health.block || frameFailed)
  const wasPanel = useRef(false)
  useEffect(() => {
    if (wasPanel.current && !showPanel) reloadFrame()
    wasPanel.current = showPanel
  }, [showPanel])
  // Only the owner waits for the first reading: nobody else but a platform admin
  // may read it, and theirs starts once /api/me has answered.
  const waitingForHealth = !!stage?.isOwner && health.phase === 'checking'

  return (
    <div
      className="lstage-frame"
      style={{
        display: active ? 'flex' : 'none',
        ['--frame-dock-width' as string]: `${dockWidth}px`,
      } as React.CSSProperties}
    >
      {status === 'ready' && stage ? (
        <>
          <crane-app-topbar
            ref={topbarRef}
            app-name={stage.name}
            app-icon-url={stage.hasIcon ? `/api/apps/${stage.slug}/icon` : ''}
            app-slug={stage.slug}
            prod-version={stage.prodVersion}
            sand-version={stage.sandVersion}
            prod-url={stage.prodUrl}
            sand-url={stage.sandUrl}
            {...(stage.sandHidden ? { 'sand-hidden': '' } : {})}
            {...(stage.sandUndeployed ? { 'sand-undeployed': '' } : {})}
            {...(stage.prodUndeployed ? { 'prod-undeployed': '' } : {})}
            env={stage.env}
            current-url={stage.url}
            {...(stage.isOwner || platformAdmin ? { 'releases-url': `/app?slug=${encodeURIComponent(stage.slug)}&tab=releases` } : {})}
            {...(folded ? { folded: '' } : {})}
          >
            <span slot="actions" style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
              {/* On every app: requests are stored by AppCrane, and only mirrored
                  to GitHub as an issue when the app has a github_url. */}
              <button
                type="button"
                className={'crane-topbar-btn' + ((peek.active && peekFor === 'request') || requestCtx ? ' active' : '')}
                onClick={() => {
                  if (requestCtx) { setRequestCtx(null); return }
                  if (peek.active) { peek.stop(); return }
                  startRequestPick()
                }}
                title={peek.active
                  ? 'Click an element in the app, then describe the change. Esc to cancel.'
                  : 'Point at an element to request an enhancement'}
              ><Icon.Lightbulb size={14} /> {peek.active && peekFor === 'request' ? 'Pick…' : 'Request'}</button>
              {stage.env === 'sandbox' && (
              <button
                type="button"
                className={'crane-topbar-btn' + (commentsOpen ? ' active' : '')}
                onClick={() => { if (commentsOpen) closeComments(); else { setCoderOpen(false); setCommentsOpen(true) } }}
                title="Comment on this page, and see what others wrote"
              ><Icon.Message size={14} /> Comments{commentCount ? ` ${commentCount}` : ''}</button>
              )}
              {/* Shown on the Sandbox tab only: the coder's work is reviewed and
                  released there, never on production. On every app, not only
                  Crane-hosted ones, so users learn it exists and what it would
                  take; unavailable, it is muted and opens an explanation of
                  every gap instead of a chat. */}
              {stage.env === 'sandbox' && (
              <button
                type="button"
                className={'crane-topbar-btn'
                  + (coderOpen ? ' active' : '')
                  + (coderAvail && !coderAvail.available ? ' crane-topbar-btn--muted' : '')}
                onClick={() => { closeComments(); setCoderOpen(o => !o) }}
                title={coderAvail && !coderAvail.available
                  ? `Coder unavailable: ${coderAvail.gaps[0]?.title ?? 'see why'} — click for details`
                  : 'Open the coder — change this app by describing what you want'}
              ><Icon.Sparkles size={14} /> Coder</button>
              )}
            </span>
          </crane-app-topbar>
          <AppMessageBar slug={stage.slug} active={active} />
          {notDeployed && (
            <NotDeployedNotice
              name={stage.name}
              env={stage.env}
              deploying={stage.deploying[stage.env]}
              owners={stage.owners}
              manageUrl={stage.isOwner || platformAdmin ? `/app?slug=${encodeURIComponent(stage.slug)}&tab=releases` : undefined}
              onOpenSandbox={stage.env === 'production' && stage.live.sandbox
                ? () => setStage(s => (s ? { ...s, env: 'sandbox', url: s.sandUrl } : s)) : undefined}
              onCheck={() => setLookNonce(n => n + 1)}
            />
          )}
          {!notDeployed && stage.url && showPanel && (
            <EnvStatusPanel
              env={stage.env}
              status={health}
              frameFailed={frameFailed}
              manageUrl={stage.isOwner || platformAdmin ? `/app?slug=${encodeURIComponent(stage.slug)}` : undefined}
              onRetry={() => { setFrameFailed(false); setHealthNonce(n => n + 1) }}
              onOpenAnyway={() => { setFrameFailed(false); setOpenAnyway(true) }}
            />
          )}
          {!notDeployed && stage.url && !showPanel && health.phase === 'unstable' && <EnvUnstableBanner env={stage.env} status={health} />}
          {!notDeployed && stage.url && !showPanel && !waitingForHealth && (
            <iframe
              key={stage.url}
              ref={iframeRef}
              className="lstage-iframe"
              src={stage.url}
              title={stage.name}
              onLoad={() => { if (frameShowsUnavailable(iframeRef.current)) setFrameFailed(true) }}
            />
          )}
          {active && envMenu && (stage.isOwner || platformAdmin) && (
            <EnvActionMenu
              slug={stage.slug}
              state={envMenu}
              onClose={() => setEnvMenu(null)}
              onStarted={(msg) => {
                setEnvNotice(msg)
                // The deploy is asynchronous; re-probe both envs shortly so the
                // version pills catch up without the user reloading.
                setTimeout(() => setRefreshNonce(n => n + 1), 4000)
                setTimeout(() => setEnvNotice(null), 8000)
              }}
            />
          )}
          {active && stage.env === 'sandbox' && !notDeployed && (stage.isOwner || platformAdmin) && (
            <SandboxViewAsBanner slug={stage.slug} onStopped={() => goToPage('/')} />
          )}
          {active && envNotice && (
            <div className="env-notice" role="status">{envNotice}</div>
          )}
          {active && whatsNew && (
            <WhatsNewModal
              slug={stage.slug}
              appName={stage.name}
              currentVersion={whatsNew.currentVersion}
              changes={whatsNew.changes}
              onClose={() => setWhatsNew(null)}
            />
          )}
          {active && !whatsNew && stage.env === 'production' && <SurveyCard slug={stage.slug} appName={stage.name} />}
          {active && requestCtx && (
            <RequestModal slug={stage.slug} appName={stage.name} peekCtx={requestCtx} onClose={() => setRequestCtx(null)} iframeRef={iframeRef} />
          )}
          {stage.env === 'sandbox' && !notDeployed && (
            <CommentsLayer
              slug={stage.slug}
              open={commentsOpen}
              active={active}
              top={folded ? 22 : 44}
              iframeRef={iframeRef}
              frameKey={stage.url}
              appUrl={stage.sandUrl}
              picking={peek.active && peekFor === 'comment'}
              picked={commentCtx}
              onPick={() => { setCommentCtx(null); setPeekFor('comment'); peek.start() }}
              onPickStop={peek.stop}
              onPickedDone={() => setCommentCtx(null)}
              onClose={closeComments}
              onGoTo={goToPage}
              onCount={setCommentCount}
              focusId={commentId}
            />
          )}
          {(
            <CoderPanel
              key={coderKey}
              slug={stage.slug}
              appName={stage.name}
              open={coderOpen}
              onClose={() => setCoderOpen(false)}
              top={folded ? 22 : 44}
              width={CODER_DOCK_WIDTH}
              canRelease={stage.canRelease}
              availability={coderAvail}
              peekActive={peek.active && peekFor === 'coder'}
              peekCtx={coderCtx}
              onPickStart={startCoderPick}
              onPickStop={peek.stop}
              onPeekConsumed={() => setCoderCtx(null)}
              iframeRef={iframeRef}
              frameKey={stage.url}
              sessionId={coderSession}
              viewerId={viewerId}
            />
          )}
        </>
      ) : status === 'noaccess' && noAccess ? (
        <NoAccessNotice {...noAccess} />
      ) : (
        <div className="lstage-empty">
          <div className="lstage-empty-inner">
            <div className="lstage-empty-glyph">🚀</div>
            <h3>{status === 'notfound' ? 'App not found' : 'Opening…'}</h3>
            {status === 'notfound' && <p>It may not exist, or you may not have access to it.</p>}
          </div>
        </div>
      )}
    </div>
  )
}
