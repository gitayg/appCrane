import { useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { ImagePatchRuns, type ImageRun } from './ImagePatchRuns'

interface Exposure {
  app_id: number; slug: string; env: string; sandbox_only: boolean; image_ref: string
  advisories: string[]; kind: 'rce' | 'high-severity'; handling: 'auto' | 'person'; why: string
}
interface View { survey: { at: string | null; rows: Exposure[] }; recent: ImageRun[] }

const dim = { color: 'var(--dim)', fontSize: '.82rem' }

/** Settings → Security: image apps with a fixable RCE/high/critical advisory, and recent image auto-patch runs. */
export function ImagePatchCard() {
  const [v, setV] = useState<View | null>(null)
  const [msg, setMsg] = useState('')

  useEffect(() => {
    adminApi.get<View>('/api/image-patch').then(setV).catch(e => setMsg(String(e?.message || e)))
  }, [])

  if (!v) return msg ? <div className="card"><h3>Image auto-patch</h3><p style={dim}>{msg}</p></div> : null
  const rows = v.survey.rows
  return (
    <div className="card">
      <h3>Image auto-patch</h3>
      <p style={{ ...dim, margin: '4px 0 10px' }}>
        Apps deployed from a prebuilt image whose scan has a fixable remote-code-execution advisory, or one rated high or
        critical severity, are moved to a newer tag of the same image, or have their OS packages upgraded in a layer on the
        same image when no tag fixes them; sandbox first, then production, under the security auto-patch policy above.
        Owners get an e-mail for each run.
      </p>
      <h4 style={{ margin: '10px 0 4px' }}>Affected image apps{v.survey.at ? ` (checked ${new Date(v.survey.at).toLocaleString()})` : ''}</h4>
      {rows.length === 0
        ? <p style={dim}>{v.survey.at ? 'None.' : 'Not checked yet since AppCrane started.'}</p>
        : (
          <ul style={{ ...dim, margin: 0 }}>
            {rows.map(r => (
              <li key={`${r.slug}-${r.env}`}>
                {r.slug} ({r.env}): {r.image_ref}, {r.advisories.length} {r.kind === 'rce' ? 'remote-code-execution' : 'high or critical'} advisor{r.advisories.length === 1 ? 'y' : 'ies'};
                {' '}{r.handling === 'auto' ? (r.sandbox_only ? 'AppCrane, sandbox only' : 'AppCrane') : `a person: ${r.why}`}
              </li>
            ))}
          </ul>
        )}
      {v.recent.length > 0 && (
        <>
          <h4 style={{ margin: '10px 0 4px' }}>Recent runs</h4>
          <ImagePatchRuns runs={v.recent} showApp />
        </>
      )}
    </div>
  )
}
