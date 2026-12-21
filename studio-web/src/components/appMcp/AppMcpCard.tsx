import { useCallback, useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { TableScroll } from '../TableScroll'
import { sessionFetch } from '../../sessionExpiry'

// The app's own MCP server (GET /api/mcp/apps/:slug/tools): its URL, a
// copyable `claude mcp add` line, and the tools deployhub.json `mcp` declares,
// marked with whether the viewer's role may call each one. Renders nothing
// when the app declares no tools in this environment or the viewer has no
// access to the app.

type EnvName = 'production' | 'sandbox'

interface Tool { name: string; description: string; method: string; path: string; roles: string[]; readOnly: boolean; allowed: boolean; withheld?: { reason: string; review_id: number } | null }
interface Finding { rule: string; field: string; reason: string; excerpt: string }
interface Review {
  id: number; env: EnvName; tool: string; mode: 'tools' | 'proxy'; reason: 'findings' | 'changed' | 'changed_findings'; def_hash: string
  status: 'pending' | 'approved' | 'rejected' | 'superseded'; findings: Finding[]
  definition: unknown; previous: unknown | null; created_at: string; decided_at: string | null; decided_by: string | null; note: string | null
}
interface ReviewResp { can_decide: boolean; reviews: Review[] }
interface EnvInfo { url: string; mode: 'tools' | 'proxy'; mcp_path: string | null; claude_command: string; tool_list: Tool[] }
interface Resp { role: string; envs: Record<EnvName, EnvInfo | null> }

interface Props {
  slug: string
  env: EnvName
  reload: number
  onMsg: (m: { text: string; ok: boolean }) => void
}

// A line diff of two pretty-printed definitions (longest common subsequence;
// definitions are small).
function lineDiff(a: string[], b: string[]): { kind: ' ' | '-' | '+'; text: string }[] {
  const n = a.length, m = b.length
  const L = Array.from({ length: n + 1 }, () => new Array<number>(m + 1).fill(0))
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) L[i][j] = a[i] === b[j] ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1])
  const out: { kind: ' ' | '-' | '+'; text: string }[] = []
  let i = 0, j = 0
  while (i < n && j < m) {
    if (a[i] === b[j]) { out.push({ kind: ' ', text: a[i] }); i++; j++ }
    else if (L[i + 1][j] >= L[i][j + 1]) out.push({ kind: '-', text: a[i++] })
    else out.push({ kind: '+', text: b[j++] })
  }
  while (i < n) out.push({ kind: '-', text: a[i++] })
  while (j < m) out.push({ kind: '+', text: b[j++] })
  return out
}

const REASON_TEXT: Record<Review['reason'], string> = {
  findings: 'Flagged: the definition has text aimed at the model',
  changed: 'Changed since it was accepted',
  changed_findings: 'Changed since it was accepted, and flagged',
}

function ToolReview({ r, canDecide, busy, onDecide }: { r: Review; canDecide: boolean; busy: boolean; onDecide: (r: Review, d: 'approve' | 'reject') => void }) {
  const next = JSON.stringify(r.definition, null, 2).split('\n')
  const diff = r.previous ? lineDiff(JSON.stringify(r.previous, null, 2).split('\n'), next) : next.map(text => ({ kind: '+' as const, text }))
  return (
    <div style={{ borderTop: '1px solid var(--border)', paddingTop: 8, marginTop: 8 }}>
      <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
        <strong className="am-mono">{r.tool}</strong>
        <span style={{ color: r.status === 'pending' ? 'var(--red)' : 'var(--dim)' }}>
          {r.status === 'pending' ? 'withheld from agents' : r.status}{r.decided_by ? ` by ${r.decided_by}` : ''}
        </span>
        <span style={{ color: 'var(--dim)', fontSize: '.8rem' }}>{REASON_TEXT[r.reason]}</span>
        {canDecide && (r.status === 'pending' || r.status === 'rejected') && (
          <span style={{ marginLeft: 'auto', display: 'flex', gap: 6 }}>
            <button className="btn btn-sm" disabled={busy} onClick={() => onDecide(r, 'approve')}>Approve</button>
            {r.status === 'pending' && <button className="btn btn-sm btn-dim" disabled={busy} onClick={() => onDecide(r, 'reject')}>Reject</button>}
          </span>
        )}
      </div>
      {r.findings.length > 0 && (
        <ul style={{ margin: '6px 0', paddingLeft: 18, fontSize: '.8rem' }}>
          {r.findings.map((f, i) => (
            <li key={i}><span className="am-mono">{f.rule}</span> in <span className="am-mono">{f.field}</span>: {f.reason}. <span className="am-mono" style={{ color: 'var(--dim)' }}>{f.excerpt}</span></li>
          ))}
        </ul>
      )}
      <details>
        <summary style={{ cursor: 'pointer', fontSize: '.8rem' }}>{r.previous ? 'Definition: accepted vs new' : 'Definition'}</summary>
        <pre className="am-mono" style={{ fontSize: '.75rem', overflowX: 'auto', margin: '6px 0 0' }}>
          {diff.map((l, i) => (
            <div key={i} style={{ color: l.kind === '+' ? 'var(--green)' : l.kind === '-' ? 'var(--red)' : undefined }}>{r.previous ? `${l.kind} ` : ''}{l.text}</div>
          ))}
        </pre>
      </details>
    </div>
  )
}

export function AppMcpCard({ slug, env, reload, onMsg }: Props) {
  const [info, setInfo] = useState<EnvInfo | null>(null)
  const [reviews, setReviews] = useState<ReviewResp | null>(null)
  const [busy, setBusy] = useState(false)
  const [role, setRole] = useState('')
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    setError(null)
    try {
      const r = await sessionFetch(`/api/mcp/apps/${encodeURIComponent(slug)}/tools`, { headers: adminApi.authHeaders() })
      if (r.status === 403 || r.status === 404) { setInfo(null); return }
      const body = await r.json().catch(() => ({}))
      if (!r.ok) { setError((body as { error?: { message?: string } })?.error?.message || `HTTP ${r.status}`); return }
      setInfo((body as Resp).envs[env])
      setRole((body as Resp).role)
      if ((body as Resp).envs[env]) {
        setReviews(await adminApi.get<ReviewResp>(`/api/apps/${encodeURIComponent(slug)}/mcp-tool-reviews`).catch(() => null))
      }
    } catch (e) {
      setError((e as Error).message || 'Cannot load MCP tools')
    }
  }, [slug, env])

  useEffect(() => { void load() }, [load, reload])

  if (error) {
    return (
      <>
        <h2 className="am-h2">MCP tools</h2>
        <div className="am-card"><span style={{ color: 'var(--red)' }}>{error}</span></div>
      </>
    )
  }
  if (!info) return null

  async function decide(r: Review, d: 'approve' | 'reject') {
    if (d === 'approve' && !window.confirm(`Serve ${r.tool} to agents with this definition? Read the findings and the definition first.`)) return
    setBusy(true)
    try {
      const out = await adminApi.post<ReviewResp & { message: string }>(`/api/apps/${encodeURIComponent(slug)}/mcp-tool-reviews/${r.id}/${d}`, d === 'approve' ? { def_hash: r.def_hash } : {})
      setReviews(out)
      onMsg({ text: out.message, ok: true })
      void load()
    } catch (e) {
      onMsg({ text: (e as Error).message || 'Failed', ok: false })
    } finally {
      setBusy(false)
    }
  }

  const envReviews = (reviews?.reviews || []).filter(r => r.env === env && r.status !== 'superseded')
  const pending = envReviews.filter(r => r.status === 'pending')

  async function copy(text: string) {
    try {
      await navigator.clipboard.writeText(text)
      onMsg({ text: 'Copied', ok: true })
    } catch {
      onMsg({ text: 'Copy failed: select the text and copy it', ok: false })
    }
  }

  return (
    <>
      <h2 className="am-h2">MCP tools</h2>
      <div className="am-card">
        <div style={{ color: 'var(--dim)', fontSize: '.8rem', marginBottom: 8 }}>
          Agents can use this app in {env} as an MCP server. Every call acts as the person connected: AppCrane checks their
          role on the app and the access rules, and the app receives their signed identity. Your role here: {role}.
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', marginBottom: 6 }}>
          <code className="am-mono" style={{ wordBreak: 'break-all' }}>{info.url}</code>
          <button className="btn btn-sm btn-dim" onClick={() => void copy(info.url)}>Copy URL</button>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', marginBottom: 10 }}>
          <code className="am-mono" style={{ wordBreak: 'break-all' }}>{info.claude_command}</code>
          <button className="btn btn-sm btn-dim" onClick={() => void copy(info.claude_command)}>Copy</button>
        </div>
        {info.mode === 'proxy' ? (
          <span style={{ color: 'var(--dim)' }}>
            The app serves its own MCP tools at <span className="am-mono">{info.mcp_path}</span>; AppCrane forwards to it.
          </span>
        ) : (
          <TableScroll><table>
            <thead><tr><th>Tool</th><th>Request</th><th>Roles</th><th>You</th></tr></thead>
            <tbody>
              {info.tool_list.map(t => (
                <tr key={t.name} title={t.description}>
                  <td className="am-mono">{t.name}{t.readOnly ? ' (read-only)' : ''}</td>
                  <td className="am-mono">{t.method} {t.path}</td>
                  <td>{t.roles.join(', ')}</td>
                  <td>{t.withheld ? <span style={{ color: 'var(--red)' }} title={t.withheld.reason}>withheld, waits for review</span> : t.allowed ? 'can call' : 'cannot call'}</td>
                </tr>
              ))}
            </tbody>
          </table></TableScroll>
        )}
        {envReviews.length > 0 && (
          <div style={{ marginTop: 12 }}>
            <div style={{ fontWeight: 600 }}>Tool reviews{pending.length ? ` (${pending.length} withheld)` : ''}</div>
            <div style={{ color: 'var(--dim)', fontSize: '.8rem' }}>
              A tool description is text an agent reads and may act on. AppCrane withholds a tool whose definition looks written for the
              model (hidden characters, instructions to ignore other instructions or keep things from the user, credential files, sending
              data elsewhere) or, in production, changed since it was accepted. The other tools keep working.
              {reviews?.can_decide ? ' Approving serves this exact definition and needs a recent sign-in.' : ' An owner of the app approves or rejects them.'}
            </div>
            {envReviews.map(r => <ToolReview key={r.id} r={r} canDecide={!!reviews?.can_decide} busy={busy} onDecide={(rv, d) => void decide(rv, d)} />)}
          </div>
        )}
      </div>
    </>
  )
}
