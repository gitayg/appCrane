import { useEffect, useState } from 'react'
import { adminApi } from '../adminApi'

interface MigrationRow {
  app_id: number
  slug: string
  status: string
  attempts: number
  error_code: string | null
  error: string | null
  finished_at: string | null
  repo_backend: string | null
  source_type: string | null
  app_deleted: boolean
}

interface MigrationStatus {
  disabled: string | null
  pending: string[]
  apps: MigrationRow[]
}

const STATUS_LABEL: Record<string, string> = {
  migrated: 'Moved',
  failed: 'Failed',
  skipped: 'Skipped',
  deferred: 'Waiting',
  running: 'Interrupted',
}

const STATUS_COLOR: Record<string, string> = {
  migrated: 'var(--green, #22c55e)',
  failed: 'var(--red, #ef4444)',
  skipped: '#fbbf24',
  deferred: 'var(--dim)',
  running: '#fbbf24',
}

export function RepoMigrationCard() {
  const [data, setData] = useState<MigrationStatus | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    adminApi.get<MigrationStatus>('/api/github-service/repo-migration')
      .then(setData)
      .catch(e => setError(e instanceof Error ? e.message : String(e)))
  }, [])

  if (error) return <p style={{ color: 'var(--red)', fontSize: '.85rem' }}>Could not load the move status: {error}</p>
  if (!data) return <p style={{ color: 'var(--dim)', fontSize: '.85rem' }}>Loading move status…</p>

  const rows = data.apps.filter(r => !r.app_deleted && data.pending.includes(r.slug))
  const moved = data.apps.filter(r => !r.app_deleted && r.status === 'migrated').length
  const onGithub = data.pending.length

  return (
    <div style={{
      marginTop: 12, padding: '10px 12px',
      background: 'var(--surface2, #232323)', border: '1px solid var(--border)',
      borderRadius: 6, fontSize: '.82rem', lineHeight: 1.5,
    }}>
      <strong>Managed apps still on GitHub</strong>
      {onGithub === 0 ? (
        <p style={{ margin: '4px 0 0', color: 'var(--dim)' }}>
          None. {moved > 0 ? `${moved} app${moved === 1 ? ' has' : 's have'} moved to this server. ` : ''}
          Every managed app's code is on this server, so this token is only used to export an app to GitHub.
        </p>
      ) : (
        <p style={{ margin: '4px 0 0', color: 'var(--dim)' }}>
          {onGithub} app{onGithub === 1 ? ' is' : 's are'} still on GitHub: {data.pending.join(', ')}.
          {' '}AppCrane moves them to this server each time it starts, and needs a working token (or a GitHub App
          {' '}installation on the repo) to read them. Once an app has moved, it no longer uses the token.
        </p>
      )}
      {data.disabled && (
        <p style={{ margin: '4px 0 0', color: '#fbbf24' }}>Moving is turned off: {data.disabled}.</p>
      )}
      {rows.length > 0 && (
        <div style={{ overflowX: 'auto', marginTop: 8 }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '.8rem' }}>
            <thead>
              <tr style={{ textAlign: 'left', color: 'var(--dim)' }}>
                <th style={{ padding: '4px 8px 4px 0' }}>App</th>
                <th style={{ padding: '4px 8px' }}>Last attempt</th>
                <th style={{ padding: '4px 8px' }}>Tries</th>
                <th style={{ padding: '4px 0 4px 8px' }}>Reason</th>
              </tr>
            </thead>
            <tbody>
              {rows.map(r => (
                <tr key={r.app_id} style={{ borderTop: '1px solid var(--border)', verticalAlign: 'top' }}>
                  <td style={{ padding: '4px 8px 4px 0', fontFamily: 'monospace', whiteSpace: 'nowrap' }}>{r.slug}</td>
                  <td style={{ padding: '4px 8px', color: STATUS_COLOR[r.status] || 'var(--text)', whiteSpace: 'nowrap' }}>
                    {STATUS_LABEL[r.status] || r.status}
                  </td>
                  <td style={{ padding: '4px 8px', fontVariantNumeric: 'tabular-nums' }}>{r.attempts}</td>
                  <td style={{ padding: '4px 0 4px 8px', color: 'var(--dim)', wordBreak: 'break-word' }}>
                    {r.error_code ? <code>{r.error_code}</code> : null}{r.error ? ` ${r.error}` : ''}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
