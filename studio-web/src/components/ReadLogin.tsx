import { useState } from 'react'
import { adminApi } from '../adminApi'
import { Modal } from './appManage/Modal'
import { TableScroll } from './TableScroll'

export interface ReadLoginView { supported: boolean; on: boolean; username?: string; created_at?: string; created_by?: string | null; cert_expires_at?: string | null }
interface Made { env: string; engine: string; username: string; url: string; tunnel_url: string; port: number; files: Record<string, string>; cert_expires_at: string }
interface Rows { columns: string[]; rows: Record<string, unknown>[]; truncated: boolean; max_rows: number }

const show = (v: unknown) => (v === null || v === undefined ? '' : typeof v === 'object' ? JSON.stringify(v) : String(v))

/**
 * Read-only access to one managed database (server/services/managedDbRead.js), for
 * the app owner and platform admins: turn it on, try a SELECT, take the login once.
 */
export function ReadLogin({ slug, engine, env, view, reload, onMsg }: {
  slug: string; engine: string; env: 'production' | 'sandbox'; view: ReadLoginView; reload: () => void; onMsg: (m: { text: string; ok: boolean }) => void
}) {
  const [busy, setBusy] = useState(false)
  const [made, setMade] = useState<Made | null>(null)
  const [asking, setAsking] = useState(false)
  const [sql, setSql] = useState('')
  const [result, setResult] = useState<Rows | null>(null)
  const [error, setError] = useState('')
  const base = `/api/apps/${encodeURIComponent(slug)}/database`
  const label = engine === 'postgres' ? 'PostgreSQL' : 'MariaDB'

  async function run(fn: () => Promise<void>) {
    setBusy(true)
    try { await fn() } catch (e) { onMsg({ text: (e as Error).message, ok: false }) } finally { setBusy(false) }
  }
  const turnOn = () => run(async () => {
    if (view.on && !confirm('Make a new password? A tool that uses the login now stops working until it has the new one.')) return
    setMade(await adminApi.post<Made>(`${base}/read-login`, { env, engine })); reload()
  })
  const turnOff = () => run(async () => {
    if (!confirm('Turn read-only access off? Reports and agents that use it stop working. The app itself is not affected.')) return
    await adminApi.del(`${base}/read-login?${new URLSearchParams({ env, engine })}`)
    setAsking(false); setResult(null)
    onMsg({ text: 'Read-only access is off.', ok: true }); reload()
  })
  async function ask() {
    setBusy(true); setError(''); setResult(null)
    try { setResult(await adminApi.post<Rows>(`${base}/query`, { env, engine, sql })) } catch (e) { setError((e as Error).message) }
    setBusy(false)
  }
  function download(name: string, body: string) {
    const a = document.createElement('a')
    a.href = URL.createObjectURL(new Blob([body])); a.download = name; a.click()
    setTimeout(() => URL.revokeObjectURL(a.href), 1000)
  }

  return (
    <div data-read-login={env} style={{ border: '1px solid var(--border)', borderRadius: 6, padding: 10, marginBottom: 10 }}>
      <div className="am2-row">
        <span style={{ flex: 1, minWidth: 180 }}>
          <strong>Read-only access</strong> · {label}, {env}
          <span className="am2-small am2-dim" style={{ display: 'block' }}>
            {view.on
              ? `On${view.created_by ? `, by ${view.created_by}` : ''}${view.created_at ? ` since ${view.created_at.slice(0, 10)}` : ''}. You and your AI agent can run SELECTs; nothing can be changed.`
              : 'Off. Turn it on for reports or an AI agent that should look and never change anything.'}
          </span>
        </span>
        {view.on && <button className="btn btn-sm" aria-expanded={asking} onClick={() => setAsking(a => !a)}>{asking ? 'Close' : 'Run a query'}</button>}
        <button className={`btn btn-sm${view.on ? '' : ' btn-accent'}`} disabled={busy} onClick={turnOn}>{view.on ? 'New password' : 'Turn on'}</button>
        {view.on && <button className="btn btn-sm btn-red" disabled={busy} onClick={turnOff}>Turn off</button>}
      </div>
      {asking && view.on && (
        <form style={{ marginTop: 10 }} onSubmit={e => { e.preventDefault(); void ask() }}>
          <textarea className="am2-input am2-mono" aria-label="SELECT to run" rows={3} style={{ width: '100%' }} value={sql} onChange={e => setSql(e.target.value)} placeholder="SELECT status, count(*) FROM orders GROUP BY status" />
          <div className="am2-row" style={{ marginTop: 6 }}>
            <button className="btn btn-sm btn-accent" disabled={busy || !sql.trim()}>{busy ? 'Running…' : 'Run'}</button>
            <span className="am2-small am2-dim">One SELECT, 200 rows at most. Every query is in the audit log.</span>
          </div>
          {error && <p role="alert" style={{ color: 'var(--red)', margin: '8px 0 0' }}>{error}</p>}
          {result && (result.rows.length === 0 ? <p className="am2-dim" style={{ margin: '8px 0 0' }}>No rows.</p> : (
            <div style={{ marginTop: 8, maxHeight: 360, overflowY: 'auto' }}>
              <TableScroll><table style={{ width: '100%', fontSize: '.8rem' }}>
                <thead><tr>{result.columns.map(c => <th key={c} style={{ textAlign: 'left' }}>{c}</th>)}</tr></thead>
                <tbody>{result.rows.map((r, i) => <tr key={i}>{result.columns.map(c => <td key={c} className="am2-mono">{r[c] === null ? <span className="am2-dim">empty</span> : show(r[c])}</td>)}</tr>)}</tbody>
              </table></TableScroll>
              {result.truncated && <p className="am2-small am2-dim">Only the first {result.max_rows} rows are shown.</p>}
            </div>
          ))}
        </form>
      )}
      {made && (
        <Modal title="Read-only access is on" onClose={() => setMade(null)} width={680}>
          <p>You can run queries here now, and your AI agent can use <code>appcrane_query_database</code>. For those two you need nothing below.</p>
          <p><strong>For a reporting tool that connects by itself.</strong> Shown once: save it now. It needs the address and all three files.</p>
          <p className="am2-small am2-dim" style={{ marginBottom: 4 }}>From another app on this server:</p>
          <pre className="am2-mono am2-small" style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{made.url}</pre>
          <p className="am2-small am2-dim" style={{ marginBottom: 4 }}>From your computer, the database is not on the network: open <code>ssh -L {made.port}:127.0.0.1:{made.port} this-server</code> first, then use:</p>
          <pre className="am2-mono am2-small" style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{made.tunnel_url}</pre>
          <div className="am2-row">
            {Object.entries(made.files).map(([n, body]) => <button key={n} className="btn btn-sm" onClick={() => download(n, body)}>Download {n}</button>)}
          </div>
          <p className="am2-small am2-dim">The certificate works until {made.cert_expires_at.slice(0, 10)}; “New password” gives a new one near that date.</p>
        </Modal>
      )}
    </div>
  )
}
