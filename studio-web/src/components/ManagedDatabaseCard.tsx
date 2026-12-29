import { useCallback, useEffect, useState } from 'react'
import { adminApi } from '../adminApi'
import { ReadLogin, type ReadLoginView } from './ReadLogin'

// The app's managed databases (/api/apps/:slug/database), with the per-app
// "Separate sandbox database" setting (migration 107). Rendered inside
// AppManager, so it uses that page's .am-* classes.
//
// The server says who may do what (can_change_separate_sandbox_db,
// can_drop_database) so this card shows only the controls the request would
// accept, rather than re-deriving the rule from a role string.

interface Db {
  engine: string; database: string; username: string; env: 'production' | 'sandbox' | null; created_at: string
  // Transport security (managed-database TLS). 'required' = TLS + this app's own client
  // certificate + password (deployhub.json databases); 'offered' = TLS
  // available, plain allowed (catalogue apps); 'none' = the instance has no
  // TLS (a catalogue app's Redis); 'tls_required' = TLS + password, no
  // client certificate (a platform admin's Require TLS, migration 315).
  tls?: 'required' | 'tls_required' | 'offered' | 'none' | null
  client_cert_expires_at?: string | null
  connection_limit?: number | null
  read_login?: ReadLoginView | null
}
interface DbResp {
  databases: Db[]
  separate_sandbox_db: boolean
  can_change_separate_sandbox_db: boolean
  can_drop_database: boolean
  by_env: { production: string[]; sandbox: string[] }
  // Present when this app has a MongoDB database (server/services/fipsMongo.js).
  mongo_fips?: { mode: string | null; server_edition: 'community' | 'enterprise-fips' | null; ok: boolean; settings_path: string } | null
}

interface Props {
  slug: string
  reload: number
  onMsg: (m: { text: string; ok: boolean }) => void
}

const HINT = "Sandbox gets its own empty database on its next deploy. Production's database is unchanged. Turning this off later does not delete the sandbox database."

export function ManagedDatabaseCard({ slug, reload, onMsg }: Props) {
  const [data, setData] = useState<DbResp | null>(null)
  const [busy, setBusy] = useState(false)

  const load = useCallback(() => {
    adminApi.get<DbResp>(`/api/apps/${slug}/database`)
      .then(setData)
      .catch(() => setData(null))
  }, [slug])

  useEffect(() => { load() }, [load, reload])

  async function toggle(next: boolean) {
    setBusy(true)
    try {
      await adminApi.put(`/api/apps/${slug}`, { separate_sandbox_db: next })
      onMsg({
        text: next
          ? 'Separate sandbox database is on. It takes effect on the next sandbox deploy or restart.'
          : 'Separate sandbox database is off. Sandbox uses the shared database again from its next deploy or restart; the sandbox database was not deleted.',
        ok: true,
      })
      load()
    } catch (e) {
      onMsg({ text: (e as Error).message, ok: false })
    } finally {
      setBusy(false)
    }
  }

  async function dropSandbox(engine: string) {
    const typed = window.prompt(`This permanently deletes the sandbox ${engine} database and its data. Type the app slug (${slug}) to confirm.`)
    if (typed !== slug) return
    setBusy(true)
    try {
      const q = new URLSearchParams({ engine, env: 'sandbox', confirm: slug })
      const r = await adminApi.del<{ message?: string }>(`/api/apps/${slug}/database?${q.toString()}`)
      onMsg({ text: r.message || 'Sandbox database removed.', ok: true })
      load()
    } catch (e) {
      onMsg({ text: (e as Error).message, ok: false })
    } finally {
      setBusy(false)
    }
  }

  if (!data) return null
  if (!data.databases.length && !data.separate_sandbox_db) return null

  const usedBy = (d: Db) => {
    if (d.env === 'production') return data.separate_sandbox_db ? 'Production' : 'Production and Sandbox'
    if (d.env === 'sandbox') return data.separate_sandbox_db ? 'Sandbox' : 'Unused (was Sandbox)'
    return '-'
  }

  const tlsTitle = (d: Db) => d.tls === 'required'
    ? 'The engine refuses this login unless it uses TLS and presents this app\'s own client certificate (mounted read-only at /run/appcrane/db) as well as its password.'
    : d.tls === 'tls_required'
      ? 'The engine refuses this login unless it uses TLS; it signs in with its password and no client certificate (CA mounted read-only at /run/appcrane/db).'
      : d.tls === 'offered'
      ? 'The server speaks TLS; this login may also connect in plain text (catalogue images often cannot be configured for TLS).'
      : d.tls === 'none' ? 'This instance does not speak TLS.' : ''

  return (
    <div className="am-card">
      <h3 style={{ marginBottom: 10 }}>Managed databases</h3>
      {data.mongo_fips && data.mongo_fips.mode && data.mongo_fips.mode !== 'off' && data.mongo_fips.server_edition === 'community' && (
        <div role="status" style={{ border: '1px solid rgba(249,115,22,.4)', background: 'rgba(249,115,22,.08)', borderRadius: 6, padding: 10, marginBottom: 10, fontSize: '.85rem', lineHeight: 1.5 }}>
          This app's MongoDB database is on the Community server, which cannot run in FIPS mode (APPCRANE_FIPS={data.mongo_fips.mode}).
          It keeps working and its data is untouched. A platform admin can move the server to MongoDB Enterprise in FIPS mode under{' '}
          <a href={data.mongo_fips.settings_path}>Settings, Security, MongoDB under FIPS</a>.
        </div>
      )}
      {/* Seven columns do not fit a phone, or even the app page beside the
          sidebar on a laptop: the table widened the whole page (measured
          997px in a 788px window). It scrolls inside the card instead. */}
      {data.databases.length > 0 && (
        <div style={{ overflowX: 'auto', marginBottom: 10 }}>
        <table style={{ width: '100%', fontSize: '.8rem' }}>
          <thead>
            <tr><th style={{ textAlign: 'left' }}>Engine</th><th style={{ textAlign: 'left' }}>Database</th><th style={{ textAlign: 'left' }}>User</th><th style={{ textAlign: 'left' }}>Used by</th><th style={{ textAlign: 'left' }}>TLS</th><th style={{ textAlign: 'left' }}>Connections</th><th /></tr>
          </thead>
          <tbody>
            {data.databases.map(d => (
              <tr key={`${d.engine}:${d.database}`}>
                <td>{d.engine}</td>
                <td className="am-mono">{d.database}</td>
                <td className="am-mono">{d.username}</td>
                <td>{usedBy(d)}</td>
                <td title={tlsTitle(d)}>
                  {d.tls === 'required' ? 'Required + client cert' : d.tls === 'tls_required' ? 'Required (no client cert)' : d.tls === 'offered' ? 'Offered' : d.tls === 'none' ? 'No' : '-'}
                  {d.client_cert_expires_at && (
                    <div style={{ fontSize: '.7rem', color: 'var(--dim)' }}>cert until {d.client_cert_expires_at.slice(0, 10)}</div>
                  )}
                </td>
                <td>{d.connection_limit != null ? `max ${d.connection_limit}` : '-'}</td>
                <td style={{ textAlign: 'right' }}>
                  {d.env === 'sandbox' && data.can_drop_database && (
                    <button className="btn btn-sm btn-red" disabled={busy} onClick={() => dropSandbox(d.engine)}>Drop</button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        </div>
      )}
      {data.can_drop_database && data.databases.filter(d => d.env && d.read_login?.supported).map(d => (
        <ReadLogin key={`${d.engine}:${d.env}`} slug={slug} engine={d.engine} env={d.env!} view={d.read_login!} reload={load} onMsg={onMsg} />
      ))}
      <div style={{ fontSize: '.75rem', color: 'var(--dim)', marginBottom: 8 }}>
        {/* Engines of one app share the database name (postgres and redis
            both "app_<slug>"), which read as "app_x, app_x". */}
        Production uses <span className="am-mono">{[...new Set(data.by_env.production)].join(', ') || 'none'}</span>
        {' '}· Sandbox uses <span className="am-mono">{[...new Set(data.by_env.sandbox)].join(', ') || 'none yet (created on its next deploy)'}</span>
      </div>
      {data.can_change_separate_sandbox_db && (
        <>
          <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: busy ? 'wait' : 'pointer' }}>
            <input
              type="checkbox"
              checked={data.separate_sandbox_db}
              disabled={busy}
              onChange={e => toggle(e.target.checked)}
            />
            Separate sandbox database
          </label>
          <div style={{ fontSize: '.75rem', color: 'var(--dim)', marginTop: 6 }}>
            {HINT} Takes effect on the next sandbox deploy or restart.
          </div>
        </>
      )}
    </div>
  )
}
