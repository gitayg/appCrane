import { useCallback, useEffect, useState } from 'react'
import { adminApi } from '../adminApi'
import { fmtBytes } from './appManage/format'

// Settings > Job Health: per-app disk limits across the platform
// (GET /api/platform/app-disks) and the platform defaults, which are protected
// settings written through /api/settings/protected/:key.

type LimitField = 'soft_mb' | 'hard_mb' | 'layer_soft_mb' | 'layer_hard_mb'
type Limits = Record<LimitField, number>

interface AppDiskRow {
  slug: string
  name: string
  env: string
  state: string
  limits: Limits
  overrides: Record<LimitField, number | null>
  image_mb: number | null
  used_bytes: number | null
  layer_bytes: number | null
  measured_at: string | null
  last_error: string | null
  old_copy: string | null
}

interface AppDisksView {
  helper_installed: boolean
  defaults: Limits & { auto_new: boolean }
  rows: AppDiskRow[]
  host: { free_bytes: number; total_bytes: number } | null
  hard_committed_bytes: number | null
}

// pair: the default this one is checked against before saving. The disk hard
// default has none: an unset disk soft default follows it down, and the view
// cannot tell a set soft default from a derived one, so the server's check
// (against a stored soft default only) decides.
export const DEFAULT_KEYS: { field: LimitField; key: string; label: string; pair: LimitField | null; soft: boolean }[] = [
  { field: 'soft_mb', key: 'app_disk_soft_mb', label: 'Disk soft limit (MB)', pair: 'hard_mb', soft: true },
  { field: 'hard_mb', key: 'app_disk_hard_mb', label: 'Disk hard limit (MB)', pair: null, soft: false },
  { field: 'layer_soft_mb', key: 'app_layer_soft_mb', label: 'Writable layer soft limit (MB)', pair: 'layer_hard_mb', soft: true },
  { field: 'layer_hard_mb', key: 'app_layer_hard_mb', label: 'Writable layer hard limit (MB)', pair: 'layer_soft_mb', soft: false },
]
const AUTO_NEW = 'app_disk_auto_new'
const PATH = '/api/platform/app-disks'

/** Why saving this default would be refused, checked against the other default of its pair; null when fine. */
export function defaultProblem(field: LimitField, value: number, defaults: Limits): string | null {
  const d = DEFAULT_KEYS.find(k => k.field === field)!
  if (!Number.isInteger(value) || value < 1) return 'Enter a whole number of MB'
  if (d.pair == null) return null
  const other = defaults[d.pair]
  if (d.soft && value >= other) return `The soft limit must be below the hard limit (${other} MB)`
  if (!d.soft && value <= other) return `The hard limit must be above the soft limit (${other} MB)`
  return null
}

export function AppDisksCard() {
  const [view, setView] = useState<AppDisksView | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [draft, setDraft] = useState<Record<string, string>>({})
  const [msg, setMsg] = useState<{ text: string; ok: boolean } | null>(null)
  const [busy, setBusy] = useState(false)

  const load = useCallback(() => {
    adminApi.get<AppDisksView>(PATH)
      .then(v => { setView(v); setError(null); setDraft({}) })
      .catch(e => setError((e as Error).message))
  }, [])
  useEffect(() => { load() }, [load])

  async function save(key: string, value: string | boolean) {
    setBusy(true)
    try {
      await adminApi.put(`/api/settings/protected/${key}`, { value })
      setMsg({ text: 'Saved', ok: true })
      load()
    } catch (e) {
      setMsg({ text: (e as Error).message, ok: false })
    } finally { setBusy(false) }
  }

  function saveDefault(field: LimitField, key: string, raw: string) {
    const problem = defaultProblem(field, Number(raw), view!.defaults)
    if (problem) return setMsg({ text: problem, ok: false })
    save(key, raw)
  }

  if (error && !view) return <div className="setting-card"><h3>App disk limits</h3><p style={{ color: 'var(--red)' }}>Could not load the app disk limits: {error}</p></div>
  if (!view) return null
  const rows = view.rows || []
  const free = view.host?.free_bytes ?? null
  const over = view.hard_committed_bytes != null && free != null && view.hard_committed_bytes > free

  return (
    <div className="setting-card">
      <h3>App disk limits</h3>
      <p>
        Each app environment can run on its own fixed-size disk image: a write past the hard limit fails with
        "disk full" for that app only. The soft limit sends a warning. The container's writable layer cannot be
        capped on this host, so AppCrane stops the container when it reaches the layer hard limit.
      </p>
      {error && <p style={{ color: 'var(--red)' }}>Could not refresh: {error}</p>}
      {!view.helper_installed && (
        <p style={{ color: 'var(--orange)' }}>
          The disk helper is not installed on this host, so hard limits are not enforced. Run
          <code>scripts/install-host-hardening.sh</code> on the host as root to install it.
        </p>
      )}
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12, margin: '8px 0' }}>
        {DEFAULT_KEYS.map(({ field, key, label }) => {
          const cur = view.defaults?.[field]
          const val = draft[key] ?? (cur == null ? '' : String(cur))
          return (
            <label key={key} style={{ display: 'flex', flexDirection: 'column', fontSize: '.82rem' }}>
              {label}
              <span style={{ display: 'flex', gap: 6 }}>
                <input type="number" min={1} step={1} value={val} aria-label={label} style={{ width: 110 }}
                  onChange={e => setDraft(d => ({ ...d, [key]: e.target.value }))} />
                {draft[key] !== undefined && draft[key] !== String(cur ?? '') && (
                  <button className="btn btn-xs" disabled={busy || !draft[key].trim()} onClick={() => saveDefault(field, key, draft[key].trim())}>Save</button>
                )}
              </span>
            </label>
          )
        })}
      </div>
      <label style={{ display: 'flex', gap: 6, alignItems: 'center', fontSize: '.85rem' }}>
        <input type="checkbox" checked={view.defaults?.auto_new === true} disabled={busy}
          onChange={e => save(AUTO_NEW, e.target.checked)} />
        Give every new app environment a disk image at its first deploy
      </label>
      {msg && <div style={{ fontSize: '.82rem', color: msg.ok ? 'var(--green)' : 'var(--red)', marginTop: 4 }}>{msg.text}</div>}
      <p style={{ marginTop: 10 }}>
        Disk images add up to {fmtBytes(view.hard_committed_bytes)}; {free == null ? 'free space on the data disk unknown' : `${fmtBytes(free)} free on the data disk`}.
        {over && <span style={{ color: 'var(--orange)' }}> The limits are overcommitted: apps can fill the host before they reach their own limit.</span>}
      </p>
      {rows.length > 0 && (
        <div style={{ overflowX: 'auto' }}>
          <table style={{ width: '100%', fontSize: '.8rem' }}>
            <thead><tr><th>App</th><th>Env</th><th>State</th><th>Used</th><th>Soft</th><th>Hard</th><th>Layer</th><th>Image</th></tr></thead>
            <tbody>
              {rows.map(r => (
                <tr key={`${r.slug}/${r.env}`}>
                  <td title={r.name}>{r.slug}</td>
                  <td>{r.env}</td>
                  <td title={r.last_error || undefined} style={r.last_error ? { color: 'var(--red)' } : undefined}>{r.state}</td>
                  <td title={r.measured_at ? `measured ${r.measured_at}` : 'not measured yet'}>{fmtBytes(r.used_bytes)}</td>
                  <td>{r.limits?.soft_mb} MB{r.overrides?.soft_mb == null ? ' (default)' : ''}</td>
                  <td>{r.limits?.hard_mb} MB{r.overrides?.hard_mb == null ? ' (default)' : ''}</td>
                  <td>{fmtBytes(r.layer_bytes)}</td>
                  <td>{r.image_mb == null ? <span style={{ color: 'var(--dim)' }}>none</span> : `${r.image_mb} MB`}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
