import { runStatusLabel } from './runStatus'

export interface ImageRun {
  id: number
  slug?: string
  env: string
  status: string
  reason: string | null
  from_ref: string | null
  to_ref: string | null
  method: 'tag' | 'packages'
  advisory_kind: 'rce' | 'high-severity' | null
  advisories: string[]
  fixed: string[] | null
  remaining: string[] | null
  started_at: string
  finished_at: string | null
}

const dim = { fontSize: '.75rem', color: 'var(--dim)' }

const when = (r: ImageRun) => {
  const t = r.finished_at || r.started_at
  return t ? new Date(`${t.replace(' ', 'T')}Z`).toLocaleString() : ''
}

/** Image auto-patch runs: status, app, tag move or package layer, from → to, when, reason. */
export function ImagePatchRuns({ runs, showApp }: { runs: ImageRun[]; showApp?: boolean }) {
  if (!runs.length) return null
  return (
    <ul style={{ listStyle: 'none', padding: 0, margin: '6px 0 0', display: 'flex', flexDirection: 'column', gap: 4 }}>
      {runs.map(r => (
        <li key={r.id} style={{ fontSize: '.78rem' }}>
          <b>{runStatusLabel(r.status)}</b>
          {showApp && r.slug ? ` ${r.slug}:` : ''}
          {' '}{r.method === 'packages' ? 'OS-package layer' : 'tag move'}
          {' '}{r.from_ref || '?'}{r.to_ref ? ` → ${r.to_ref}` : ''}
          {' '}({r.advisory_kind === 'rce' ? 'remote code execution' : 'high or critical severity'}, {r.advisories.length} advisor{r.advisories.length === 1 ? 'y' : 'ies'}
          {r.fixed ? `, ${r.fixed.length} gone` : ''}{r.remaining && r.remaining.length ? `, ${r.remaining.length} still reported` : ''})
          <span style={dim}> {when(r)}</span>
          {r.reason && <div style={dim}>{r.reason}</div>}
        </li>
      ))}
    </ul>
  )
}
