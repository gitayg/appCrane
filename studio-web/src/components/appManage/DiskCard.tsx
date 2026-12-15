import { useCallback, useEffect, useState } from 'react'
import { adminApi, ApiError } from '../../adminApi'
import { handleUnauthorized } from '../../sessionExpiry'
import { archiveFetch } from '../backup/configArchiveFetch'
import { setVisibleInterval } from '../../utils/visibleInterval'
import { Modal } from './Modal'
import { errText, fmtBytes } from './format'
import { ENVS, type EnvName, type Msg } from './types'

// Per-app disk limits (server/routes/appDisk.js). The disk is a fixed-size
// image mounted at the env's shared/ directory, so its hard limit is the
// kernel's ENOSPC; the writable layer cannot be capped on the host, so the
// sweep stops the container at its hard limit.

const LIMIT_FIELDS = ['soft_mb', 'hard_mb', 'layer_soft_mb', 'layer_hard_mb'] as const
type LimitField = typeof LIMIT_FIELDS[number]
export type DiskLimits = Record<LimitField, number>
export type DiskOverrides = Record<LimitField, number | null>

export interface DiskEnv {
  limits: DiskLimits
  overrides: DiskOverrides
  state: 'none' | 'converting' | 'active' | 'failed'
  enforced: boolean
  reason: string | null
  mounted: boolean | null
  image_mb: number | null
  fs_bytes: number | null
  used_bytes: number | null
  avail_bytes: number | null
  layer_bytes: number | null
  measured_at: string | null
  peak_used_bytes: number | null
  peak_used_at: string | null
  peak_layer_bytes: number | null
  peak_layer_at: string | null
  old_copy: string | null
  last_error: string | null
}

export interface DiskView {
  slug: string
  helper_installed: boolean
  defaults: DiskLimits & { auto_new: boolean }
  envs: Record<EnvName, DiskEnv>
}

const MB = 1048576
const POLL_MS = 3000
const LIMIT_LABELS: Record<LimitField, string> = {
  soft_mb: 'Disk soft (MB)', hard_mb: 'Disk hard (MB)', layer_soft_mb: 'Layer soft (MB)', layer_hard_mb: 'Layer hard (MB)',
}

function failText(code: string, message: string): string {
  switch (code) {
    case 'DISK_SHRINK_UNSUPPORTED': return 'A disk image cannot be made smaller. Set a hard limit at or above its current size.'
    case 'DISK_NOT_MOUNTED': return 'The disk image is not mounted, so the app is not started onto an empty directory. Check the mount unit on the host.'
    case 'DISK_BUSY': return 'Another disk operation is running on this environment. Try again when it finishes.'
    default: return message
  }
}

async function stepUpJson(path: string, method: 'POST' | 'DELETE', afterTimeout: string): Promise<void> {
  const r = await archiveFetch(path, { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ confirm: true }) })
  if (r.ok) return
  if (r.status === 401) {
    const message = await handleUnauthorized(r, path)
    throw new ApiError(message ? `Unauthorized: ${message}` : 'Unauthorized', 401, 'UNAUTHORIZED')
  }
  const body = await r.json().catch(() => ({})) as { error?: { code?: string; message?: string } }
  const code = body.error?.code || ''
  if (!code && (r.status === 502 || r.status === 504)) {
    throw new ApiError(`HTTP ${r.status}: the request timed out, but the server may still be working on it. ${afterTimeout}`, r.status, 'HTTP_ERROR')
  }
  throw new ApiError(failText(code, body.error?.message || `HTTP ${r.status}`), r.status, code || 'HTTP_ERROR')
}

/** The PUT body: only the fields that changed; an emptied field is null (back to the default). */
export function changedLimits(overrides: DiskOverrides, draft: Record<LimitField, string>): Partial<DiskOverrides> {
  const out: Partial<DiskOverrides> = {}
  for (const f of LIMIT_FIELDS) {
    const next = draft[f].trim() ? Number(draft[f]) : null
    if (next !== overrides[f]) out[f] = next
  }
  return out
}

/**
 * Why the change would be refused; null when it is fine. soft < hard is checked
 * on the effective values after the change, only for a pair the change touches.
 * imageMb is the size of an active env's disk image (null otherwise): its hard
 * limit cannot be cleared or made smaller.
 */
export function limitsProblem(change: Partial<DiskOverrides>, limits: DiskLimits, defaults: DiskLimits, imageMb: number | null = null): string | null {
  for (const f of LIMIT_FIELDS) {
    const v = change[f]
    if (v != null && (!Number.isInteger(v) || v < 1)) return `${LIMIT_LABELS[f]} must be a whole number of MB`
  }
  if (imageMb != null && 'hard_mb' in change) {
    if (change.hard_mb == null) return 'An env on a disk image keeps its own hard limit; enter a larger number to grow it'
    if (change.hard_mb < imageMb) return `A disk image cannot be made smaller: enter ${imageMb} MB or more`
  }
  const eff = (f: LimitField) => (f in change ? change[f] ?? defaults[f] : limits[f])
  const touched = (a: LimitField, b: LimitField) => a in change || b in change
  if (touched('soft_mb', 'hard_mb') && eff('soft_mb') >= eff('hard_mb')) return 'The disk soft limit must be below the hard limit'
  if (touched('layer_soft_mb', 'layer_hard_mb') && eff('layer_soft_mb') >= eff('layer_hard_mb')) return 'The layer soft limit must be below the hard limit'
  return null
}

/** Poll while this tab runs a convert or the server reports one (from another tab, or after a proxy timeout). */
export function isConverting(converting: EnvName | null, view: { envs?: Partial<Record<EnvName, { state: string }>> } | null): boolean {
  return converting !== null || Object.values(view?.envs ?? {}).some(d => d?.state === 'converting')
}

/** A 24 h peak worth showing beside the current value: more than 10% (and 1 MB) above it, or any peak when now is unknown. */
export function peakAboveNow(used: number | null, peak: number | null): boolean {
  if (peak == null) return false
  if (used == null) return true
  return peak - used > Math.max(used * 0.1, MB)
}

/** "3 min ago" from an ISO time; null when unknown. */
export function measuredAgo(at: string | null, now: number = Date.now()): string | null {
  if (!at) return null
  const min = Math.max(0, Math.floor((now - Date.parse(at)) / 60000))
  if (!Number.isFinite(min)) return null
  if (min < 1) return 'just now'
  if (min < 120) return `${min} min ago`
  return `${Math.floor(min / 60)} h ago`
}

const hhmm = (at: string) => new Date(at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false })

const usageColor = (v: number, soft: number | null, hard: number | null) =>
  hard && v >= hard * 0.95 ? 'var(--red)' : soft && v >= soft ? 'var(--orange)' : 'var(--green)'

export function UsageBar({ used, soft, hard, label, peak = null, peakAt = null, measuredAt = null }: {
  used: number | null; soft: number | null; hard: number | null; label: string
  peak?: number | null; peakAt?: string | null; measuredAt?: string | null
}) {
  const showPeak = peakAboveNow(used, peak) && peakAt != null
  const peakText = showPeak ? `peak ${fmtBytes(peak!)} at ${hhmm(peakAt!)} (24 h)` : null
  const ago = measuredAgo(measuredAt)
  if (used == null) {
    return <span className="am2-dim am2-small">{label}: not measured{peakText ? ` · ${peakText}` : ''}</span>
  }
  const top = Math.max(hard || 0, used, soft || 0, showPeak ? peak! : 0, 1)
  const color = usageColor(used, soft, hard)
  return (
    <div style={{ margin: '4px 0 8px' }} aria-label={`${label} usage`}>
      <div className="am2-small" style={{ display: 'flex', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
        <span>
          {label}: {peakText ? <>now {fmtBytes(used)} · <span style={{ color: usageColor(peak!, soft, hard) }}>{peakText}</span></> : fmtBytes(used)}
          {ago && <span className="am2-dim"> · measured {ago}</span>}
        </span>
        <span className="am2-dim">soft {soft ? fmtBytes(soft) : '—'} · hard {hard ? fmtBytes(hard) : '—'}</span>
      </div>
      <div style={{ position: 'relative', height: 8, borderRadius: 4, background: 'var(--surface2)', border: '1px solid var(--border)', overflow: 'hidden' }}>
        <div style={{ width: `${Math.min(100, used / top * 100)}%`, height: '100%', background: color }} />
        {soft ? <div title="Soft limit" style={{ position: 'absolute', top: 0, bottom: 0, left: `${Math.min(100, soft / top * 100)}%`, width: 2, background: 'var(--orange)' }} /> : null}
        {showPeak ? <div title={peakText!} style={{ position: 'absolute', top: 0, bottom: 0, left: `calc(${Math.min(100, peak! / top * 100)}% - 3px)`, width: 3, background: usageColor(peak!, soft, hard), boxShadow: '0 0 0 1px var(--surface)' }} /> : null}
      </div>
    </div>
  )
}

function LimitsEditor({ d, defaults, onSave, disabled }: { d: DiskEnv; defaults: DiskLimits; onSave: (change: Partial<DiskOverrides>) => Promise<void>; disabled: boolean }) {
  const o = d.overrides
  const init = () => Object.fromEntries(LIMIT_FIELDS.map(f => [f, o[f] == null ? '' : String(o[f])])) as Record<LimitField, string>
  const [v, setV] = useState(init)
  useEffect(() => setV(init()), [o.soft_mb, o.hard_mb, o.layer_soft_mb, o.layer_hard_mb]) // eslint-disable-line react-hooks/exhaustive-deps
  const change = changedLimits(o, v)
  const dirty = Object.keys(change).length > 0
  return (
    <div className="am2-row" style={{ flexWrap: 'wrap', gap: 6 }}>
      {LIMIT_FIELDS.map(f => (
        <label key={f} className="am2-small" style={{ display: 'flex', flexDirection: 'column' }}>
          {LIMIT_LABELS[f]}
          <input className="am2-input" type="number" min={1} step={1} value={v[f]} placeholder={`default ${defaults[f]} MB`} aria-label={LIMIT_LABELS[f]} style={{ width: 130 }}
            disabled={disabled} onChange={e => setV(p => ({ ...p, [f]: e.target.value }))} />
        </label>
      ))}
      {dirty && <button className="btn btn-xs" disabled={disabled} onClick={() => onSave(change)}>Save</button>}
    </div>
  )
}

export function DiskCard({ slug, isPlatformAdmin, reload, onMsg }: { slug: string; isPlatformAdmin: boolean; reload: number; onMsg: (m: Msg) => void }) {
  const [view, setView] = useState<DiskView | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [hidden, setHidden] = useState(false)
  const [busy, setBusy] = useState(false)
  const [converting, setConverting] = useState<EnvName | null>(null)
  const [confirm, setConfirm] = useState<{ env: EnvName; kind: 'convert' | 'old-copy' } | null>(null)
  const base = `/api/apps/${encodeURIComponent(slug)}/disk`

  const load = useCallback(() => {
    adminApi.get<DiskView>(base)
      .then(r => { setHidden(false); setLoadError(null); setView(r) })
      .catch(e => {
        if (e instanceof ApiError && (e.status === 403 || e.status === 404)) setHidden(true)
        else setLoadError(errText(e))
      })
  }, [base])
  useEffect(() => { load() }, [load, reload])
  const anyConverting = isConverting(converting, view)
  useEffect(() => (anyConverting ? setVisibleInterval(load, POLL_MS) : undefined), [anyConverting, load])

  if (hidden) return null
  if (!view) {
    if (!loadError) return null
    return (
      <div className="am-card">
        <h3 style={{ marginBottom: 10 }}>Disk limits</h3>
        <div className="am2-small" style={{ color: 'var(--red)' }}>Could not load the disk limits: {loadError}</div>
        <button className="btn btn-xs" style={{ marginTop: 6 }} onClick={load}>Retry</button>
      </div>
    )
  }

  async function saveLimits(env: EnvName, d: DiskEnv, change: Partial<DiskOverrides>) {
    const problem = limitsProblem(change, d.limits, view!.defaults, d.state === 'active' ? d.image_mb ?? d.limits.hard_mb : null)
    if (problem) return onMsg({ text: problem, ok: false })
    setBusy(true)
    try {
      await adminApi.put(`${base}/${env}`, change)
      onMsg({ text: `Disk limits saved for ${env}`, ok: true })
      load()
    } catch (e) {
      onMsg({ text: e instanceof ApiError ? failText(e.code, e.message) : errText(e), ok: false })
    } finally { setBusy(false) }
  }

  async function runConfirmed() {
    if (!confirm) return
    const { env, kind } = confirm
    setConfirm(null)
    setBusy(true)
    if (kind === 'convert') setConverting(env)
    try {
      if (kind === 'convert') {
        await stepUpJson(`${base}/${env}/convert`, 'POST', 'This card refreshes until it finishes.')
        onMsg({ text: `${env} now runs on its own disk image. The old copy of its data is kept until you delete it.`, ok: true })
      } else {
        await stepUpJson(`${base}/${env}/old-copy`, 'DELETE', 'Reload the page in a minute to see whether the old copy is gone.')
        onMsg({ text: `Old copy of ${env} data deleted`, ok: true })
      }
    } catch (e) {
      onMsg({ text: errText(e), ok: false })
    } finally { setBusy(false); setConverting(null); load() }
  }

  return (
    <div className="am-card">
      <h3 style={{ marginBottom: 10 }}>Disk limits</h3>
      {loadError && <div className="am2-small" style={{ color: 'var(--red)' }}>Could not refresh the disk limits: {loadError}</div>}
      {ENVS.map(env => {
        const d = view.envs?.[env]
        if (!d) return null
        const l = d.limits
        const working = d.state === 'converting' || converting === env
        const enforced = d.enforced && d.mounted !== false
        return (
          <div key={env} style={{ marginBottom: 14 }}>
            <div className="am2-row" style={{ gap: 8, flexWrap: 'wrap' }}>
              <strong style={{ textTransform: 'capitalize' }}>{env}</strong>
              <span className="am2-pill">{working ? 'converting' : d.state}</span>
              {enforced
                ? <span className="am2-small" style={{ color: 'var(--green)' }}>Enforced</span>
                : <span className="am2-small" style={{ color: 'var(--orange)' }}>Not enforced: {d.reason || (d.mounted === false ? 'the disk image is not mounted' : 'unknown reason')}</span>}
              {d.state === 'active' && d.mounted === false && <span className="am2-small" style={{ color: 'var(--red)' }}>Image not mounted: the app is not started until it is</span>}
            </div>
            {working && (
              <div className="am2-small" role="status" style={{ color: 'var(--orange)', margin: '4px 0' }}>
                Converting: the container is stopped while its data is copied into the disk image. This card refreshes every few seconds until it finishes.
              </div>
            )}
            <UsageBar label="Disk (/data and volumes)" used={d.used_bytes} soft={l.soft_mb * MB} hard={l.hard_mb * MB}
              peak={d.peak_used_bytes} peakAt={d.peak_used_at} measuredAt={d.state === 'active' && d.mounted ? null : d.measured_at} />
            <UsageBar label="Writable layer" used={d.layer_bytes} soft={l.layer_soft_mb * MB} hard={l.layer_hard_mb * MB}
              peak={d.peak_layer_bytes} peakAt={d.peak_layer_at} measuredAt={d.measured_at} />
            <div className="am2-small am2-dim">The container is stopped when its writable layer reaches the hard limit; a deploy or Restart starts it with a fresh layer.</div>
            {d.last_error && <div className="am2-small" style={{ color: 'var(--red)' }}>Last disk error: {d.last_error}</div>}
            {d.old_copy ? (
              <div className="am2-small am2-row" style={{ gap: 8, flexWrap: 'wrap' }}>
                <span style={{ overflowWrap: 'anywhere' }}>Old copy kept at <code className="am2-mono">{d.old_copy}</code></span>
                {isPlatformAdmin && <button className="btn btn-xs" disabled={busy || working} onClick={() => setConfirm({ env, kind: 'old-copy' })}>Delete old copy</button>}
              </div>
            ) : null}
            {isPlatformAdmin && (
              <div style={{ marginTop: 6 }}>
                <LimitsEditor d={d} defaults={view.defaults} disabled={busy || working} onSave={change => saveLimits(env, d, change)} />
                {!working && (d.state === 'none' || d.state === 'failed') && (
                  <button className="btn btn-xs" style={{ marginTop: 6 }} disabled={busy || !view.helper_installed}
                    title={view.helper_installed ? undefined : 'The disk helper is not installed on this host'}
                    onClick={() => setConfirm({ env, kind: 'convert' })}>Convert to a disk image</button>
                )}
              </div>
            )}
          </div>
        )
      })}
      {confirm && (
        <Modal title={confirm.kind === 'convert' ? `Convert ${confirm.env} to a disk image` : `Delete the old copy of ${confirm.env} data`} onClose={() => setConfirm(null)} width={480}>
          {confirm.kind === 'convert'
            ? <p>The {confirm.env} container is stopped while its data is copied into a disk image of the hard limit's size: briefly for a small app, several minutes for gigabytes. If it was running it is then started again. Writes past the hard limit then fail with "disk full" for this app only. The old copy is kept until you delete it.</p>
            : <p>This permanently deletes the copy of {confirm.env} data taken before it moved to its disk image. It cannot be undone.</p>}
          <div className="am2-row" style={{ gap: 8, justifyContent: 'flex-end' }}>
            <button className="btn btn-xs" onClick={() => setConfirm(null)}>Cancel</button>
            <button className="btn btn-xs btn-primary" onClick={runConfirmed}>{confirm.kind === 'convert' ? 'Stop and convert' : 'Delete'}</button>
          </div>
        </Modal>
      )}
    </div>
  )
}
