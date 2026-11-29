import { useState } from 'react'
import { adminApi, ApiError } from '../../adminApi'
import { errText } from './format'

type RotateRes = { rotated: boolean; github: 'updated' | 'manual'; hook_id?: number; reason?: string; secret?: string; message?: string }

export const ROTATE_CONFIRM = (slug: string) =>
  `Rotate the webhook secret of ${slug}?\n\n`
  + 'GitHub deliveries signed with the old secret fail from now until GitHub has the new one. '
  + 'When AppCrane registered the hook with this app\'s token it updates GitHub itself; otherwise the new secret is shown once, to set on the repository webhook on GitHub.'

/** POST /api/apps/:slug/webhook/rotate-secret, with a confirm, and the new secret shown once when it must be set on GitHub by hand. */
export function WebhookSecretRotate({ slug, label = 'Rotate secret', onDone }: { slug: string; label?: string; onDone?: () => void }) {
  const [busy, setBusy] = useState(false)
  const [res, setRes] = useState<RotateRes | null>(null)
  const [err, setErr] = useState('')
  const [copied, setCopied] = useState(false)

  async function send(manual: boolean) {
    return adminApi.post<RotateRes>(`/api/apps/${slug}/webhook/rotate-secret`, manual ? { manual: true } : {})
  }

  async function rotate() {
    if (busy || !confirm(ROTATE_CONFIRM(slug))) return
    setBusy(true); setErr(''); setRes(null)
    try {
      const r = await send(false)
      setRes(r)
      if (r.github === 'updated') onDone?.()
    } catch (e) {
      if (e instanceof ApiError && e.code === 'GITHUB_HOOK_UPDATE_FAILED'
        && confirm(`${e.message}\n\nRotate anyway and show the new secret to set on GitHub yourself?`)) {
        try { setRes(await send(true)) } catch (e2) { setErr(errText(e2)) }
      } else {
        setErr(errText(e))
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <span data-testid="webhook-rotate">
      <button className="btn btn-xs" disabled={busy} onClick={rotate} title="Replace this app's webhook secret with a new 32-byte one">{busy ? 'Rotating…' : label}</button>
      {err && <div className="am2-small" style={{ color: 'var(--red)', marginTop: 4 }}>{err}</div>}
      {res?.github === 'updated' && <div className="am2-small" style={{ marginTop: 4 }}>{res.message}</div>}
      {res?.github === 'manual' && res.secret && (
        <div className="am2-small" style={{ marginTop: 4 }}>
          <div>New secret, shown once ({res.reason}). {res.message}</div>
          <div className="am2-row" style={{ marginTop: 4 }}>
            <input className="am2-input" readOnly aria-label="New webhook secret" value={res.secret} style={{ flex: 1, minWidth: 260, fontFamily: 'monospace', fontSize: '.75rem' }} onFocus={e => e.currentTarget.select()} />
            <button className="btn btn-xs" onClick={() => navigator.clipboard.writeText(res.secret || '').then(() => { setCopied(true); setTimeout(() => setCopied(false), 1500) }).catch(() => {})}>{copied ? 'Copied ✓' : 'Copy'}</button>
            {onDone && <button className="btn btn-xs" onClick={() => { setRes(null); onDone() }}>Done</button>}
          </div>
        </div>
      )}
    </span>
  )
}
