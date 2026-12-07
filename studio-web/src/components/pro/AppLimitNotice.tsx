import { Link } from 'react-router-dom'
import { useMe } from '../../hooks/useMe'
import { LICENCE_CONTACT_URL, PRO_CARD_PATH, type AppsLimit } from './appsLimit'

const boxStyle: React.CSSProperties = {
  border: '1px solid rgba(249,115,22,.4)', background: 'rgba(249,115,22,.08)',
  borderRadius: 6, padding: 12, lineHeight: 1.5, fontSize: '.85rem',
}

function NextSteps({ contactUrl, licensed = false }: { contactUrl: string; licensed?: boolean }) {
  const me = useMe()
  const isPlatformAdmin = me?.user?.role === 'platform_admin'
  return (
    <div style={{ display: 'flex', gap: 12, marginTop: 8, flexWrap: 'wrap', alignItems: 'center' }}>
      <span>To add more:</span>
      {licensed
        ? <span style={{ color: 'var(--dim)' }}>ask for a licence with a higher limit:</span>
        : isPlatformAdmin
        ? <Link to={PRO_CARD_PATH}>Start a 30-day trial</Link>
        : <span style={{ color: 'var(--dim)' }}>ask a platform admin to start a 30-day trial, or</span>}
      <a href={contactUrl} target="_blank" rel="noopener noreferrer">Request a licence</a>
    </div>
  )
}

/**
 * The free app limit on a create screen: a blocking notice at the limit, a
 * one-line note when one free app is left, nothing otherwise.
 */
export function AppLimitNotice({ limit }: { limit: AppsLimit | null }) {
  if (!limit || limit.unlimited || limit.limit == null) return null
  const licensed = limit.source !== 'free'
  if (limit.at_limit) {
    return (
      <div role="alert" style={boxStyle}>
        <div style={{ fontWeight: 700, marginBottom: 4 }}>{licensed ? "This server has reached its licence's app limit" : 'This server has reached its free app limit'}</div>
        This server has {limit.count} apps. {licensed ? "This server's licence allows" : 'Without a licence AppCrane allows'} {limit.limit}; existing apps keep running.
        <NextSteps contactUrl={LICENCE_CONTACT_URL} licensed={licensed} />
      </div>
    )
  }
  if (limit.near_limit) {
    return (
      <div style={{ fontSize: '.78rem', color: 'var(--dim)' }}>
        {limit.count} of {limit.limit} {licensed ? 'licensed' : 'free'} apps used.
      </div>
    )
  }
  return null
}

/** A create the server refused with 402 APP_LIMIT: its own message and the way out. */
export function AppLimitError({ message, contactUrl }: { message: string; contactUrl?: string }) {
  return (
    <div role="alert" style={boxStyle}>
      {/* The server's message ends with the same two ways out as a URL; the links below replace it. */}
      {message.split(' To add more')[0]}
      <NextSteps contactUrl={contactUrl || LICENCE_CONTACT_URL} licensed={message.includes("server's licence allows")} />
    </div>
  )
}
