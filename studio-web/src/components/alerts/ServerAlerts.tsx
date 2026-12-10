import type { FamilyDef, ServerFamily } from './types'

// Platform admins only: server-wide alert families, not tied to an app.
export function ServerAlerts({ families, server, busy, onToggle }: {
  families: FamilyDef[]
  server: Record<ServerFamily, boolean>
  busy: (family: ServerFamily) => boolean
  onToggle: (family: ServerFamily, on: boolean) => void
}) {
  const defs = families.filter(f => f.scope === 'server')
  if (defs.length === 0) return null
  return (
    <div style={{ marginTop: 16 }}>
      <h4 style={{ fontSize: '.86rem', fontWeight: 600, marginBottom: 4 }}>Server alerts</h4>
      <p style={{ color: 'var(--dim)', fontSize: '.8rem', margin: '0 0 6px' }}>
        About this AppCrane server as a whole. Only platform admins get these.
      </p>
      <div className="apps-table">
        {defs.map(f => {
          const key = f.key as ServerFamily
          return (
            <label key={key} style={{ display: 'flex', alignItems: 'flex-start', gap: 8, margin: '6px 0', fontSize: '.84rem' }}>
              <input type="checkbox" checked={!!server[key]} disabled={busy(key)}
                aria-label={`Server alerts: ${f.label}`}
                onChange={e => onToggle(key, e.target.checked)} />
              <span><b>{f.label}</b><span style={{ color: 'var(--dim)' }}> — {f.description}</span></span>
            </label>
          )
        })}
      </div>
    </div>
  )
}
