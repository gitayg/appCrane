import type { ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { appHref, type AppRef } from './types'

export type Level = 'ok' | 'warn' | 'bad' | 'none' | 'unmeasured'

const COLOR: Record<Level, string> = { ok: 'var(--green-text)', warn: 'var(--yellow-text)', bad: 'var(--red)', none: 'var(--dim)', unmeasured: 'var(--dim)' }

/** A status shown by shape as well as colour: circle ok, triangle warning, square problem, ring nothing, dashed square not measured. */
export function Marker({ level, children }: { level: Level; children?: ReactNode }) {
  const c = COLOR[level]
  const shape = level === 'ok' ? <circle cx="6" cy="6" r="5" fill={c} />
    : level === 'warn' ? <path d="M6 1 L11 11 L1 11 Z" fill={c} />
      : level === 'bad' ? <rect x="1.5" y="1.5" width="9" height="9" fill={c} />
        : level === 'unmeasured' ? <rect x="1.5" y="1.5" width="9" height="9" fill="none" stroke={c} strokeWidth="1.4" strokeDasharray="2 1.5" />
          : <circle cx="6" cy="6" r="4.2" fill="none" stroke={c} strokeWidth="1.6" />
  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: c, fontWeight: 600 }}>
      <svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true" style={{ flexShrink: 0 }}>{shape}</svg>
      {children}
    </span>
  )
}

/** In-app link: react-router for a path, an in-page jump for a #hash. */
export function To({ href, children, title }: { href: string; children: ReactNode; title?: string }) {
  if (href.startsWith('#')) return <a href={href} title={title}>{children}</a>
  return <Link to={href} title={title}>{children}</Link>
}

export function Tile({ label, value, sub, href, level = 'none' }: { label: string; value: ReactNode; sub?: ReactNode; href: string; level?: Level }) {
  const inner = (
    <>
      <div className="label">{label}</div>
      <div className="value" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
        {level !== 'none' && <Marker level={level} />}
        {value}
      </div>
      {sub && <div className="sub">{sub}</div>}
    </>
  )
  const style = { cursor: 'pointer', color: 'inherit', textDecoration: 'none' }
  return href.startsWith('#')
    ? <a className="stat" href={href} style={style}>{inner}</a>
    : <Link className="stat" to={href} style={style}>{inner}</Link>
}

export function Section({ id, title, children, actions }: { id: string; title: string; children: ReactNode; actions?: ReactNode }) {
  return (
    <section id={id} style={{ marginBottom: 28, scrollMarginTop: 16 }}>
      <div style={{ display: 'flex', alignItems: 'baseline', gap: 12, flexWrap: 'wrap' }}>
        <h2 style={{ margin: '0 0 10px' }}>{title}</h2>
        {actions}
      </div>
      {children}
    </section>
  )
}

export function AppLink({ app, tab }: { app: AppRef | null; tab?: string }) {
  if (!app) return <span style={{ color: 'var(--dim)' }}>platform</span>
  return <Link to={appHref(app.slug, tab)} title={app.name} style={{ whiteSpace: 'nowrap' }}>{app.slug}</Link>
}

/** A count that opens the list of apps behind it. */
export function CountApps({ count, apps, tab, of }: { count: number; apps: AppRef[]; tab?: string; of?: number }) {
  const label = of != null ? `${count} of ${of}` : String(count)
  if (count === 0) return <span style={{ color: 'var(--dim)' }}>{label}</span>
  return (
    <details>
      <summary style={{ cursor: 'pointer' }}>{label}</summary>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px 10px', marginTop: 4, fontSize: '.8rem' }}>
        {apps.map(a => <AppLink key={a.slug} app={a} tab={tab} />)}
        {apps.length < count && <span style={{ color: 'var(--dim)' }}>and {count - apps.length} more</span>}
      </div>
    </details>
  )
}

export const age = (days: number | null) => (days == null ? '' : days === 0 ? 'today' : days === 1 ? '1 day' : `${days} days`)
export const when = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : '')

export const tableWrap = { overflowX: 'auto' as const, marginBottom: 12 }
