import { useCallback, useEffect, useState } from 'react'
import { adminApi, ApiError } from '../adminApi'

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
  method?: string | null
  import_commit?: string | null
}

interface MigrationStatus {
  disabled: string | null
  pending: string[]
  apps: MigrationRow[]
}

interface MoveResult {
  import_commit: string
  envs: Record<string, { release: string; release_commit: string | null }>
}

const notTried = (slug: string): MigrationRow => ({
  app_id: 0, slug, status: '', attempts: 0, error_code: null, error: null,
  finished_at: null, repo_backend: null, source_type: 'managed', app_deleted: false,
})

export const MOVE_CONFIRM = (slug: string, warning: string) =>
  `Move ${slug} onto this server from the code it runs now?\n\n${warning}`

const STATUS_LABEL: Record<string, string> = {
  migrated: 'Moved',
  moved_from_release: 'Moved from live release',
  failed: 'Failed',
  skipped: 'Skipped',
  deferred: 'Waiting',
  running: 'Interrupted',
}

const STATUS_COLOR: Record<string, string> = {
  migrated: 'var(--green, #22c55e)',
  moved_from_release: 'var(--green, #22c55e)',
  failed: 'var(--red, #ef4444)',
  skipped: '#fbbf24',
  deferred: 'var(--dim)',
  running: '#fbbf24',
}

export function RepoMigrationCard() {
  const [data, setData] = useState<MigrationStatus | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [note, setNote] = useState<{ text: string; ok: boolean } | null>(null)

  const load = useCallback(() => {
    adminApi.get<MigrationStatus>('/api/github-service/repo-migration')
      .then(setData)
      .catch(e => setError(e instanceof Error ? e.message : String(e)))
  }, [])
  useEffect(() => { load() }, [load])

  async function moveFromRelease(slug: string) {
    if (busy) return
    const url = `/api/github-service/repo-migration/${encodeURIComponent(slug)}/move-from-release`
    setBusy(slug)
    setNote(null)
    try {
      let warning = ''
      try {
        await adminApi.post(url, {})
      } catch (e) {
        if (!(e instanceof ApiError) || e.code !== 'CONFIRM_REQUIRED') throw e
        warning = String(e.details.warning || e.message)
      }
      if (!confirm(MOVE_CONFIRM(slug, warning))) return
      const r = await adminApi.post<MoveResult>(url, { confirm: true })
      const envs = Object.entries(r.envs).map(([env, v]) => `${env} (${v.release})`).join(', ')
      setNote({ text: `${slug} moved onto this server from ${envs}; import commit ${r.import_commit.slice(0, 12)}. Nothing was deployed or restarted.`, ok: true })
      load()
    } catch (e) {
      setNote({ text: `${slug} was not moved: ${e instanceof Error ? e.message : String(e)}`, ok: false })
    } finally {
      setBusy(null)
    }
  }

  if (error) return <p style={{ color: 'var(--red)', fontSize: '.85rem' }}>Could not load the move status: {error}</p>
  if (!data) return <p style={{ color: 'var(--dim)', fontSize: '.85rem' }}>Loading move status…</p>

  const rows = data.pending.map(slug => data.apps.find(r => !r.app_deleted && r.slug === slug) || notTried(slug))
  const moved = data.apps.filter(r => !r.app_deleted && (r.status === 'migrated' || r.status === 'moved_from_release')).length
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
          {' '}An app it cannot read can be moved from the code it runs now with <em>Move to this server</em>: GitHub is not read,
          {' '}so newer code there and the commit history are not moved, and the app keeps running what it runs now.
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
                <th style={{ padding: '4px 8px' }}>Reason</th>
                <th style={{ padding: '4px 0 4px 8px' }} />
              </tr>
            </thead>
            <tbody>
              {rows.map(r => (
                <tr key={r.slug} style={{ borderTop: '1px solid var(--border)', verticalAlign: 'top' }}>
                  <td style={{ padding: '4px 8px 4px 0', fontFamily: 'monospace', whiteSpace: 'nowrap' }}>{r.slug}</td>
                  <td style={{ padding: '4px 8px', color: STATUS_COLOR[r.status] || 'var(--text)', whiteSpace: 'nowrap' }}>
                    {r.status ? (STATUS_LABEL[r.status] || r.status) : 'Not tried yet'}
                  </td>
                  <td style={{ padding: '4px 8px', fontVariantNumeric: 'tabular-nums' }}>{r.attempts}</td>
                  <td style={{ padding: '4px 8px', color: 'var(--dim)', wordBreak: 'break-word' }}>
                    {r.error_code ? <code>{r.error_code}</code> : null}{r.error ? ` ${r.error}` : ''}
                  </td>
                  <td style={{ padding: '4px 0 4px 8px', whiteSpace: 'nowrap' }}>
                    <button className="btn btn-xs" disabled={!!busy} onClick={() => moveFromRelease(r.slug)}
                      title="Build this app's repository on this server from the code its environments run now; no GitHub token needed">
                      {busy === r.slug ? 'Moving…' : 'Move to this server'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {note && <p style={{ margin: '6px 0 0', color: note.ok ? 'var(--green, #22c55e)' : 'var(--red, #ef4444)' }}>{note.text}</p>}
    </div>
  )
}
