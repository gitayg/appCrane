import { useEffect, useId, useLayoutEffect, useRef, useState, type CSSProperties, type KeyboardEvent as ReactKeyboardEvent } from 'react'
import { createPortal } from 'react-dom'
import { useNavigate } from 'react-router-dom'
import { ViewAsPanel, viewAsOffered } from '../ViewAsControl'
import type { ViewAsOptions } from '../viewAsApi'

export interface AccountUser {
  name?: string
  email?: string
  role?: string
  avatar_url?: string | null
}

/** "platform_admin" -> "Platform admin". */
export function humanRole(role?: string): string {
  const r = (role || '').replace(/_/g, ' ').trim()
  return r ? r[0].toUpperCase() + r.slice(1) : ''
}

/** Up to two initials from the name, else from the e-mail's local part. */
export function initialsOf(user: AccountUser | null): string {
  const base = (user?.name || '').trim() || (user?.email || '').split('@')[0]
  const words = base.split(/[\s._-]+/).filter(Boolean)
  if (!words.length) return '?'
  const letters = words.length === 1 ? words[0].slice(0, 2) : words[0][0] + words[words.length - 1][0]
  return letters.toUpperCase()
}

/** The round picture: the user's icon when they have one, else initials. */
export function Avatar({ user, size = 32 }: { user: AccountUser | null; size?: number }) {
  const [broken, setBroken] = useState(false)
  useEffect(() => setBroken(false), [user?.avatar_url])
  const style = { width: size, height: size, fontSize: Math.round(size * 0.4) }
  if (user?.avatar_url && !broken) {
    return <img className="account-avatar" style={style} src={user.avatar_url} alt="" referrerPolicy="no-referrer" onError={() => setBroken(true)} />
  }
  return <span className="account-avatar" style={style} aria-hidden="true">{initialsOf(user)}</span>
}

interface Props {
  user: AccountUser | null
  theme: string
  onToggleTheme: () => void
  onSignOut: () => void
  /** useViewAsOptions(), fetched once by the Layout for both menus. */
  viewAs: ViewAsOptions | null
  /** The row at the bottom of the side nav: name and role beside the picture, menu opening upwards. */
  inSidebar?: boolean
  /** Told when the menu or the View as panel opens and closes. */
  onOpenChange?: (open: boolean) => void
}

/**
 * The account button (v2.188.0), on every page and every screen size, for every
 * signed-in role: who you are, "Your account" (/account), View as... when the
 * server offers it, the theme and Sign out. It is the bottom row of the side
 * nav on desktop, and sits in the top bar on phones, where the nav is a drawer.
 *
 * A menu button (aria-haspopup="menu"): Enter, Space or ArrowDown opens it on
 * the first item, ArrowUp on the last; arrows, Home and End move; Escape closes
 * it and puts focus back on the button; Tab or a click outside closes it.
 */
export function AccountMenu({ user, theme, onToggleTheme, onSignOut, viewAs, inSidebar, onOpenChange }: Props) {
  const navigate = useNavigate()
  const id = useId()
  const menuId = `account-menu-${id}`
  const btnRef = useRef<HTMLButtonElement>(null)
  const menuRef = useRef<HTMLDivElement>(null)
  const panelRef = useRef<HTMLDivElement>(null)
  const [pos, setPos] = useState<CSSProperties>({})
  const [open, setOpen] = useState(false)
  const [focusOn, setFocusOn] = useState<'first' | 'last'>('first')
  const [viewAsOpen, setViewAsOpen] = useState(false)
  const canViewAs = viewAsOffered(viewAs)

  const items = () => [...(menuRef.current?.querySelectorAll<HTMLElement>('[role="menuitem"]') || [])]

  useEffect(() => {
    if (!open) return
    const list = items()
    ;(focusOn === 'last' ? list[list.length - 1] : list[0])?.focus()
  }, [open, focusOn])

  const anyOpen = open || viewAsOpen
  const wasOpen = useRef(false)
  useEffect(() => {
    if (wasOpen.current === anyOpen) return
    wasOpen.current = anyOpen
    onOpenChange?.(anyOpen)
  }, [anyOpen, onOpenChange])

  // The menu is portalled to <body> and placed under the button (above it in
  // the side nav) with fixed coordinates: the phone bar and the side nav are
  // stacking contexts, and launcher tiles (z-index 30) would otherwise paint
  // over a menu inside one; the nav would also clip it.
  useLayoutEffect(() => {
    if (!open && !viewAsOpen) return
    const place = () => {
      const r = btnRef.current?.getBoundingClientRect()
      if (r && inSidebar) setPos({ bottom: Math.max(8, Math.round(window.innerHeight - r.top + 6)), left: Math.max(8, Math.round(r.left)) })
      else if (r) setPos({ top: Math.round(r.bottom + 6), right: Math.max(8, Math.round(window.innerWidth - r.right)) })
    }
    place()
    window.addEventListener('resize', place)
    window.addEventListener('scroll', place, true)
    return () => { window.removeEventListener('resize', place); window.removeEventListener('scroll', place, true) }
  }, [open, viewAsOpen, inSidebar])

  // A press anywhere outside the button, the menu and the View as panel closes them.
  useEffect(() => {
    if (!open && !viewAsOpen) return
    const onDown = (e: PointerEvent) => {
      const t = e.target as Node
      if ([btnRef, menuRef, panelRef].some(r => r.current?.contains(t))) return
      setOpen(false)
      setViewAsOpen(false)
    }
    document.addEventListener('pointerdown', onDown)
    return () => document.removeEventListener('pointerdown', onDown)
  }, [open, viewAsOpen])

  const close = (refocus = true) => {
    setOpen(false)
    if (refocus) btnRef.current?.focus()
  }

  const openMenu = (at: 'first' | 'last') => { setViewAsOpen(false); setFocusOn(at); setOpen(true) }

  const onButtonKey = (e: ReactKeyboardEvent) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); openMenu('first') }
    else if (e.key === 'ArrowUp') { e.preventDefault(); openMenu('last') }
  }

  const onMenuKey = (e: ReactKeyboardEvent) => {
    const list = items()
    const at = list.indexOf(document.activeElement as HTMLElement)
    const move = (i: number) => { e.preventDefault(); list[(i + list.length) % list.length]?.focus() }
    switch (e.key) {
      case 'ArrowDown': move(at + 1); break
      case 'ArrowUp': move(at - 1); break
      case 'Home': move(0); break
      case 'End': move(list.length - 1); break
      case 'Escape': e.preventDefault(); e.stopPropagation(); close(); break
      case 'Tab': close(false); break
    }
  }

  const pick = (fn: () => void) => () => { close(); fn() }
  const role = humanRole(user?.role)
  const label = user?.name || user?.email || 'Account'

  return (
    <div className={inSidebar ? 'account-menu in-sidebar' : 'account-menu'}>
      <button
        ref={btnRef}
        type="button"
        className="account-btn"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={menuId}
        aria-label={`Account: ${label}`}
        title={[label, user?.email && user.email !== label ? user.email : '', role].filter(Boolean).join('\n')}
        onClick={() => (open ? close(false) : openMenu('first'))}
        onKeyDown={onButtonKey}
      >
        <Avatar user={user} size={32} />
        {inSidebar && (
          <span className="account-btn-who">
            <span className="account-btn-name">{label}</span>
            {role && <span className="account-btn-role">{role}</span>}
          </span>
        )}
      </button>

      {open && createPortal(
        <div id={menuId} ref={menuRef} className="account-dropdown" role="menu" aria-label="Account" onKeyDown={onMenuKey} style={pos}>
          <div className="account-dropdown-head">
            <Avatar user={user} size={40} />
            <div className="account-dropdown-who">
              {user?.name && <div className="account-dropdown-name">{user.name}</div>}
              {user?.email && <div className="account-dropdown-email">{user.email}</div>}
              {role && <div className="account-dropdown-role">{role}</div>}
            </div>
          </div>
          <div className="account-dropdown-sep" role="separator" />
          <button type="button" role="menuitem" tabIndex={-1} className="account-dropdown-item" onClick={() => { close(false); navigate('/account') }}>
            Your account
          </button>
          {canViewAs && (
            <button type="button" role="menuitem" tabIndex={-1} className="account-dropdown-item"
              onClick={() => { setOpen(false); setViewAsOpen(true) }}>
              View as...
            </button>
          )}
          <button type="button" role="menuitem" tabIndex={-1} className="account-dropdown-item" onClick={pick(onToggleTheme)}>
            {theme === 'dark' ? 'Light theme' : 'Dark theme'}
            <span className="account-dropdown-hint" aria-hidden="true">{theme === 'dark' ? '☀' : '🌙'}</span>
          </button>
          <div className="account-dropdown-sep" role="separator" />
          <button type="button" role="menuitem" tabIndex={-1} className="account-dropdown-item" onClick={pick(onSignOut)}>
            Sign out
          </button>
        </div>,
        document.body,
      )}

      {viewAsOpen && viewAs && createPortal(
        <div ref={panelRef} className="account-viewas" style={pos}>
          <ViewAsPanel opts={viewAs} onClose={() => { setViewAsOpen(false); btnRef.current?.focus() }} />
        </div>,
        document.body,
      )}
    </div>
  )
}
