import { Link } from 'react-router-dom'
import { useMe } from '../../hooks/useMe'
import { LICENCE_CONTACT_URL, PRO_CARD_PATH } from './appsLimit'

/**
 * The `sso_licence` block of the OIDC, SAML and SCIM admin payloads
 * (server/services/ssoLicence.js): whether this server may sign people in
 * through an outside identity provider. That needs an AppCrane Pro licence
 * (v2.189.0); AppCrane's own sign-in (password and two-factor, API keys, the
 * sign-in in front of apps) stays free. Saved settings are kept.
 */
export type SsoLicence = { licensed: boolean; notice: string | null; contact_url?: string; licence_page?: string }

const boxStyle: React.CSSProperties = {
  border: '1px solid rgba(249,115,22,.4)', background: 'rgba(249,115,22,.08)',
  borderRadius: 6, padding: 12, lineHeight: 1.5, fontSize: '.85rem', margin: '8px 0 14px',
}

/** Shown on the OIDC / SSO, SAML and SCIM cards while the server has no valid licence. */
export function SsoLicenceNotice({ licence }: { licence?: SsoLicence | null }) {
  const me = useMe()
  if (!licence || licence.licensed) return null
  const isPlatformAdmin = me?.user?.role === 'platform_admin'
  const contact = licence.contact_url && /^https:\/\//.test(licence.contact_url) ? licence.contact_url : LICENCE_CONTACT_URL
  return (
    <div role="alert" style={boxStyle}>
      <div style={{ fontWeight: 700, marginBottom: 4 }}>Single sign-on needs an AppCrane Pro licence</div>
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

/** Whether a payload says outside sign-in cannot be configured here. */
export const ssoBlocked = (l?: SsoLicence | null) => !!l && l.licensed === false
