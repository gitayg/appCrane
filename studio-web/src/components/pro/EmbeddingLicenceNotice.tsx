import { Link } from 'react-router-dom'
import { useMe } from '../../hooks/useMe'
import { LICENCE_CONTACT_URL, PRO_CARD_PATH } from './appsLimit'

/**
 * The `embedding_licence` block of GET /api/apps and GET /api/apps/:slug
 * (server/services/embeddingLicence.js): whether an app's "Allowed embedders"
 * is applied. Embedding (other websites framing apps, the Launcher API, sign-in
 * inside another site's frame) needs an AppCrane Pro licence since v2.190.0.
 * Saved lists are kept and apply again once a licence is added.
 */
export type EmbeddingLicence = { licensed: boolean; notice: string | null; contact_url?: string; licence_page?: string }

const boxStyle: React.CSSProperties = {
  border: '1px solid rgba(249,115,22,.4)', background: 'rgba(249,115,22,.08)',
  borderRadius: 6, padding: 12, lineHeight: 1.5, fontSize: '.85rem', margin: '8px 0 14px',
}

/** Shown where "Allowed embedders" is set while the server has no valid licence. */
export function EmbeddingLicenceNotice({ licence }: { licence?: EmbeddingLicence | null }) {
  const me = useMe()
  if (!licence || licence.licensed) return null
  const isPlatformAdmin = me?.user?.role === 'platform_admin'
  const contact = licence.contact_url && /^https:\/\//.test(licence.contact_url) ? licence.contact_url : LICENCE_CONTACT_URL
  return (
    <div role="alert" style={boxStyle}>
      <div style={{ fontWeight: 700, marginBottom: 4 }}>Embedding needs an AppCrane Pro licence</div>
      {licence.notice}
      <div style={{ display: 'flex', gap: 12, marginTop: 8, flexWrap: 'wrap', alignItems: 'center' }}>
        {isPlatformAdmin
          ? <Link to={PRO_CARD_PATH}>Add a licence or start a 30-day trial</Link>
          : <span style={{ color: 'var(--dim)' }}>Ask a platform admin to add a licence, or</span>}
        <a href={contact} target="_blank" rel="noopener noreferrer">Request a licence</a>
      </div>
    </div>
  )
}

/** Whether a payload says embedding cannot be configured here. */
export const embeddingBlocked = (l?: EmbeddingLicence | null) => !!l && l.licensed === false

/** Hover text for a disabled "Allowed embedders" control. */
export const EMBEDDING_BLOCKED_TITLE = 'Embedding needs an AppCrane Pro licence: the saved list is kept but not applied. Add a licence under Settings > Security.'
