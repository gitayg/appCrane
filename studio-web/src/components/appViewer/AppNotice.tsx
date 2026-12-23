import { useState } from 'react'
import { adminApi, ApiError } from '../../adminApi'
import type { NoticeEnv } from './envLive'

const ENV_LABEL = { production: 'Production', sandbox: 'Sandbox' } as const

const row = { display: 'flex', gap: 8, justifyContent: 'center', marginTop: 14, flexWrap: 'wrap' } as const

function ownersText(owners: string[]): string {
  if (owners.length < 2) return owners[0] || ''
  return `${owners.slice(0, -1).join(', ')} or ${owners[owners.length - 1]}`
}

/** A link to an app this person has no role on: say so and let them ask, instead of an empty frame. */
export function NoAccessNotice({ slug, name, owners, requested }: {
  slug: string; name: string; owners: string[]; requested: boolean
}) {
  const [state, setState] = useState<'idle' | 'sending' | 'sent' | 'failed'>('idle')
  const sent = requested || state === 'sent'
  const ask = async () => {
    setState('sending')
    try {
      await adminApi.post('/api/enhancements', { message: `Access request for app \u201c${name}\u201d`, app_slug: slug })
      setState('sent')
    } catch (e) {
      setState(e instanceof ApiError && e.status === 409 ? 'sent' : 'failed')
    }
  }
  const who = ownersText(owners)
  return (
    <div className="lstage-empty" role="status" aria-live="polite">
      <div className="lstage-empty-inner" style={{ maxWidth: 460, padding: '0 16px' }}>
        <div className="lstage-empty-glyph" aria-hidden="true">🔒</div>
        <h3>You do not have access to {name}</h3>
        <p>
          {sent
            ? `Your request was sent${who ? ` to ${who}` : ''}. The app opens here once it is approved.`
            : `Request access and ${who || 'the people who run it'} will be asked to approve it.`}
        </p>
        <div style={row}>
          <button type="button" className="btn btn-primary btn-sm" disabled={sent || state === 'sending'} onClick={ask}>
            {sent ? 'Access requested' : state === 'sending' ? 'Sending…' : 'Request access'}
          </button>
        </div>
        {state === 'failed' && <p role="alert" style={{ marginTop: 10, color: 'var(--red)' }}>The request could not be sent. Try again.</p>}
      </div>
    </div>
  )
}

/** The chosen environment has nothing running: there is no page to put in the frame. */
export function NotDeployedNotice({ name, env, deploying, owners, manageUrl, onOpenSandbox, onCheck }: {
  name: string; env: NoticeEnv; deploying: boolean; owners: string[]
  /** Only for the people the Manage page lets in. */
  manageUrl?: string
  onOpenSandbox?: () => void
  onCheck: () => void
}) {
  const label = ENV_LABEL[env]
  const who = ownersText(owners)
  return (
    <div className="lstage-empty" role="status" aria-live="polite">
      <div className="lstage-empty-inner" style={{ maxWidth: 460, padding: '0 16px' }}>
        <div className="lstage-empty-glyph" aria-hidden="true">📦</div>
        <h3>{deploying ? `${name} is being deployed to ${label}` : `${name} is not deployed to ${label} yet`}</h3>
        <p>
          {deploying ? 'It opens here when the deploy is done.'
            : manageUrl ? `There is nothing to open until a version is deployed to ${label}.`
            : `Your access is fine, there is just nothing to open yet. ${who ? `Ask ${who} when it will be ready.` : 'Ask the app\u2019s owner when it will be ready.'}`}
        </p>
        <div style={row}>
          {manageUrl && <a className="btn btn-primary btn-sm" href={manageUrl}>Open Releases</a>}
          {onOpenSandbox && <button type="button" className="btn btn-sm" onClick={onOpenSandbox}>Open Sandbox</button>}
          <button type="button" className="btn btn-sm" onClick={onCheck}>Check again</button>
        </div>
      </div>
    </div>
  )
}
