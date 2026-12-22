import { useEffect, useState } from 'react'
import { adminApi } from '../adminApi'
import { serverDate } from '../utils/serverDate'
import { Avatar, humanRole } from '../components/account/AccountMenu'
import { ChangePasswordCard } from '../components/ChangePasswordCard'
import { TwoFactorCard } from '../components/mfa/TwoFactorCard'
import { MySessionsCard } from '../components/sessions/MySessionsCard'
import { MyAlertsCard } from '../components/alerts/MyAlertsCard'
import { ClaudeTokenCard } from '../components/ClaudeTokenCard'
import { ApiKeyCard } from '../components/ApiKeyCard'

interface MeUser {
  id?: number
  name?: string
  email?: string
  role?: string
  created_at?: string
  department?: string | null
  region?: string | null
  location?: string | null
  avatar_url?: string | null
}

const SECTIONS = [
  { id: 'profile', label: 'Profile' },
  { id: 'sign-in', label: 'Sign-in and security' },
  { id: 'notifications', label: 'Notifications' },
  { id: 'keys', label: 'Keys and connections' },
]

/**
 * Your account (/account, v2.188.0): everything that configures the signed-in
 * person rather than the platform, for every role. It used to be the Account
 * tab of Settings, which plain users could not reach from the sidebar (the
 * Settings entry is for app owners and platform admins); /settings#account
 * now redirects here. Reached from the account button in the side nav (top bar on phones).
 *
 * Every card here calls a /api/me/... or /api/identity/... route that answers
 * any signed-in user about themselves. Name and e-mail are shown, not edited:
 * no route lets a person change their own (PUT /api/users/:id is platform-admin
 * only, and SSO/SCIM accounts take them from the identity provider).
 */
export function Account() {
  const [user, setUser] = useState<MeUser | null>(null)
  const [error, setError] = useState('')

  useEffect(() => {
    adminApi.get<{ user: MeUser }>('/api/auth/me')
      .then(d => setUser(d.user))
      .catch(e => setError(e instanceof Error ? e.message : 'Could not read your account'))
  }, [])

  const since = user?.created_at ? serverDate(user.created_at) : null
  const directory = [user?.department, user?.region, user?.location].filter(Boolean).join(' · ')

  return (
    <div className="container account-page">
      <h2 className="account-page-title">Your account</h2>
      <nav className="account-page-nav" aria-label="Sections of your account">
        {SECTIONS.map(s => <a key={s.id} href={`#${s.id}`}>{s.label}</a>)}
      </nav>

      <section id="profile" aria-labelledby="account-profile-h">
        <h3 className="account-section-title" id="account-profile-h">Profile</h3>
        <div className="setting-card">
          {error && <p role="alert" style={{ color: 'var(--red)' }}>{error}</p>}
          {!error && !user && <p>Loading…</p>}
          {user && (
            <div className="account-profile">
              <Avatar user={user} size={64} />
              <dl className="account-profile-facts">
                <dt>Name</dt><dd>{user.name || '—'}</dd>
                <dt>E-mail</dt><dd>{user.email || '—'}</dd>
                <dt>Role</dt><dd>{humanRole(user.role) || '—'}</dd>
                {directory && <><dt>Directory</dt><dd>{directory}</dd></>}
                {since && !Number.isNaN(since.getTime()) && <><dt>Member since</dt><dd>{since.toLocaleDateString()}</dd></>}
              </dl>
            </div>
          )}
          {user && (
            <p style={{ marginTop: 12, marginBottom: 0 }}>
              {user.role === 'platform_admin'
                ? <>Names and e-mail addresses are changed in <a href="/settings#users">Settings → Users</a>.</>
                : 'Your name and e-mail come from your sign-in provider or a platform admin. Ask a platform admin to change them.'}
            </p>
          )}
        </div>
      </section>

      <section id="sign-in" aria-labelledby="account-signin-h">
        <h3 className="account-section-title" id="account-signin-h">Sign-in and security</h3>
        <ChangePasswordCard />
        <TwoFactorCard />
        <MySessionsCard />
      </section>

      <section id="notifications" aria-labelledby="account-notif-h">
        <h3 className="account-section-title" id="account-notif-h">Notifications</h3>
        <MyAlertsCard />
      </section>

      <section id="keys" aria-labelledby="account-keys-h">
        <h3 className="account-section-title" id="account-keys-h">Keys and connections</h3>
        <ApiKeyCard />
        <ClaudeTokenCard />
        <div className="setting-card">
          <h3>MCP connections</h3>
          <p style={{ marginBottom: 0 }}>
            Your personal MCP keys and the AI clients connected to AppCrane as you are on
            {' '}<a href="/settings#mcp">Settings → MCP</a>, with the setup steps for each client.
          </p>
        </div>
      </section>
    </div>
  )
}
