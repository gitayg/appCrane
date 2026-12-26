import { useCallback, useEffect, useState } from 'react'
import { adminApi, authHeaders } from '../../adminApi'
import { sessionFetch } from '../../sessionExpiry'
import { setVisibleInterval } from '../../utils/visibleInterval'
import { TableScroll } from '../TableScroll'
import { errText, fmtBytes } from './format'
import { importPrompt } from './importPrompt'
import type { DataImport, ImportPeople, ManageCtx } from './importTypes'

// Bring an app's database, people and files from another platform
// (server/services/dataImport). App owner and platform admins only.

const SOURCES: Record<string, string> = { supabase: 'Lovable or Supabase', anything: 'Anything', postgres: 'a Postgres database' }
const n = (x: number | null) => (x == null ? '-' : x.toLocaleString())
const list = (a: string[]) => a.join(' and ')

export function ImportDataCard({ ctx }: { ctx: ManageCtx }) {
  const { slug } = ctx
  const [imp, setImp] = useState<DataImport | null | undefined>(undefined)
  const [open, setOpen] = useState(false)
  const base = `/api/apps/${slug}/data-imports`

  const load = useCallback(() => {
    adminApi.get<{ imports: DataImport[] }>(base).then(r => setImp(r.imports[0] || null)).catch(() => setImp(null))
  }, [base])
  useEffect(() => { load() }, [load, ctx.reload])
  const running = imp?.status === 'reading' || imp?.status === 'importing'
  useEffect(() => (running ? setVisibleInterval(load, 2000) : undefined), [running, load])

  if (imp === undefined || !(ctx.isOwner || ctx.isPlatformAdmin)) return null
  const act = async (f: () => Promise<unknown>) => { try { await f(); load() } catch (e) { ctx.onMsg({ text: errText(e), ok: false }) } }
  const again = !running && imp?.status !== 'ready'

  return (
    <div className="am-card" style={{ gridColumn: '1 / -1' }}>
      <h3 style={{ marginBottom: 6 }}>Import data</h3>
      <p style={{ margin: '0 0 10px', fontSize: '.85rem', color: 'var(--dim)' }}>
        Moving from Lovable, Anything, Supabase or your own Postgres? Upload the export and this app gets its tables, people and files.
      </p>
      {running && <div role="status" style={{ fontSize: '.85rem' }}>{imp.step || (imp.status === 'reading' ? 'Reading the export' : 'Importing')}...</div>}
      {imp?.status === 'failed' && <div role="alert" style={{ color: 'var(--red)', fontSize: '.85rem', marginBottom: 10 }}>{imp.error}</div>}
      {imp?.status === 'ready' && <Ready ctx={ctx} imp={imp} base={base} act={act} />}
      {(imp?.status === 'done' || imp?.status === 'undone' || imp?.can_undo) && <Done ctx={ctx} imp={imp} base={base} act={act} />}
      {again && (open || !imp || imp.status === 'failed'
        ? <Upload ctx={ctx} base={base} onStarted={() => { setOpen(false); load() }} startOpen={open || !!imp} />
        : <button className="btn btn-sm" onClick={() => setOpen(true)}>Import another export</button>)}
    </div>
  )
}

function Upload({ ctx, base, onStarted, startOpen }: { ctx: ManageCtx; base: string; onStarted: () => void; startOpen: boolean }) {
  const [show, setShow] = useState(startOpen)
  const [file, setFile] = useState<File | null>(null)
  const [env, setEnv] = useState('sandbox')
  const [database, setDatabase] = useState('production')
  const [busy, setBusy] = useState(false)
  if (!show) return <button className="btn btn-sm" onClick={() => setShow(true)}>Import data</button>

  async function send() {
    if (!file) return
    setBusy(true)
    try {
      const form = new FormData()
      form.append('file', file, file.name)
      const r = await sessionFetch('/api/files/staged', { method: 'POST', headers: authHeaders(), body: form })
      const body = await r.json().catch(() => ({})) as { token?: string; error?: { message?: string } }
      if (!r.ok || !body.token) throw new Error(body.error?.message || (r.status === 413 ? 'The file is too large for this server.' : `The upload failed (HTTP ${r.status}).`))
      await adminApi.post(base, { staged_token: body.token, env, database })
      onStarted()
    } catch (e) { ctx.onMsg({ text: errText(e), ok: false }) } finally { setBusy(false) }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10, fontSize: '.85rem' }}>
      <details>
        <summary style={{ cursor: 'pointer' }}>Where do I get the export?</summary>
        <ul style={{ margin: '8px 0 0', paddingLeft: 18, display: 'flex', flexDirection: 'column', gap: 6 }}>
          <li><strong>Lovable:</strong> open the project, then More, Database, Manage, Settings, Export project data. You get a .backup file. Files people uploaded are under More, Storage: open a bucket, select all, Download, and import that zip as well.</li>
          <li><strong>Anything:</strong> go to anything.com/migrate and choose Export, or open the database viewer and choose Export database. Import the zip as it is. Their hosting stops on 4 January 2027 and unexported projects are deleted on 4 March 2027.</li>
          <li><strong>Supabase or Postgres:</strong> <code>pg_dump "$DATABASE_URL" &gt; mydb.sql</code></li>
        </ul>
      </details>
      <label>Export file (.backup, .sql or .zip)<br />
        <input type="file" accept=".backup,.sql,.dump,.gz,.zip" onChange={e => setFile(e.target.files?.[0] || null)} />
      </label>
      <div className="am2-row" style={{ flexWrap: 'wrap', gap: 12 }}>
        <label>Import into{' '}
          <select className="am2-input" value={env} onChange={e => setEnv(e.target.value)}><option value="sandbox">Sandbox</option><option value="production">Production</option></select>
        </label>
        <label>If the export has two databases, take{' '}
          <select className="am2-input" value={database} onChange={e => setDatabase(e.target.value)}><option value="production">the live one</option><option value="development">the development one</option></select>
        </label>
      </div>
      <div><button className="btn btn-accent btn-sm" disabled={!file || busy} onClick={send}>{busy ? 'Uploading...' : 'Upload and check'}</button>
        <span style={{ marginLeft: 10, color: 'var(--dim)' }}>You see what is in it before anything changes.</span></div>
    </div>
  )
}

type Part = { ctx: ManageCtx; imp: DataImport; base: string; act: (f: () => Promise<unknown>) => Promise<void> }

function Ready({ ctx, imp, base, act }: Part) {
  const r = imp.report!
  const [typed, setTyped] = useState('')
  const [keep, setKeep] = useState(false)
  const [files, setFiles] = useState(true)
  const [busy, setBusy] = useState(false)
  const needsName = r.target.has_data
  const run = async () => { setBusy(true); await act(() => adminApi.post(`${base}/${imp.id}/run`, { confirm: typed || undefined, keep_passwords: keep, files })); setBusy(false) }
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10, fontSize: '.85rem' }}>
      <div><strong>{imp.filename}</strong> ({fmtBytes(imp.size_bytes)}) {r.source === 'files' ? 'holds files' : `is an export from ${SOURCES[r.source]}`}{r.database_file ? `. Database: ${r.database_file}` : ''}.</div>
      {r.tables.length > 0 && <Tables rows={r.tables.map(t => ({ name: t.name, rows: t.rows }))} />}
      <ul style={{ margin: 0, paddingLeft: 18, display: 'flex', flexDirection: 'column', gap: 4 }}>
        {r.users && <li>{r.users.count == null ? 'People' : `${n(r.users.count)} people`} in {r.users.table}. Nobody gets access or an e-mail until you decide.</li>}
        {r.files.count > 0 && <li>{n(r.files.count)} files ({fmtBytes(r.files.bytes)}) go to /data/imported.{r.files.csv > 0 ? ' CSV files are copied as files, not turned into tables.' : ''}</li>}
        {r.vector_tables && r.vector_tables.length > 0 && <li>Embeddings in {r.vector_tables.join(', ')} are kept as text.</li>}
        {r.env_files.length > 0 && <li>{r.env_files.join(', ')} left out: set those values on the Secrets tab.</li>}
        {r.storage && r.storage.length > 0 && <li>The file storage ({r.storage.map(b => `${b.name}: ${n(b.files)}`).join(', ')}) is not inside a database export. Download each bucket and import that zip too.</li>}
      </ul>
      {r.policies && r.policies.count > 0 && <Rules imp={imp} />}
      {r.users?.table === 'auth.users' && <label><input type="checkbox" checked={keep} onChange={e => setKeep(e.target.checked)} /> Keep the encrypted passwords. Only needed if the app keeps its own sign-in page.</label>}
      {r.files.count > 0 && r.tables.length > 0 && <label><input type="checkbox" checked={files} onChange={e => setFiles(e.target.checked)} /> Copy the files</label>}
      {needsName && (
        <label style={{ color: 'var(--red)' }}>This replaces everything in the database {list(r.target.envs)} {r.target.envs.length > 1 ? 'use' : 'uses'} now. A copy is kept for 7 days. Type {ctx.slug} to continue:{' '}
          <input className="am2-input" value={typed} onChange={e => setTyped(e.target.value)} aria-label="App name" />
        </label>
      )}
      {!needsName && r.target.envs.length > 1 && r.tables.length > 0 && <div>Production and sandbox share one database, so both see this data.</div>}
      <div className="am2-row" style={{ gap: 8 }}>
        <button className="btn btn-accent btn-sm" disabled={busy || (needsName && typed !== ctx.slug)} onClick={run}>Import into {list(r.target.envs)}</button>
        <button className="btn btn-sm" disabled={busy} onClick={() => act(() => adminApi.del(`${base}/${imp.id}`))}>Discard</button>
      </div>
    </div>
  )
}

function Tables({ rows }: { rows: { name: string; rows: number | null }[] }) {
  return (
    <TableScroll style={{ maxHeight: 260, overflowY: 'auto' }}>
      <table style={{ width: '100%', fontSize: '.8rem' }}>
        <thead><tr><th style={{ textAlign: 'left' }}>Table</th><th style={{ textAlign: 'right' }}>Rows</th></tr></thead>
        <tbody>{rows.map(t => <tr key={t.name}><td>{t.name}</td><td style={{ textAlign: 'right' }}>{n(t.rows)}</td></tr>)}</tbody>
      </table>
    </TableScroll>
  )
}

function Rules({ imp }: { imp: DataImport }) {
  const p = imp.report!.policies!
  return (
    <div role="note" style={{ border: '1px solid rgba(249,115,22,.4)', background: 'rgba(249,115,22,.08)', borderRadius: 6, padding: 10, lineHeight: 1.5 }}>
      <strong>The rules for who sees which rows are not imported.</strong> The old platform enforced {n(p.count)} of them on {p.tables.join(', ')}. Here the app's server code has to: until it does, anyone who can open the app may see every row it returns.
      <details style={{ marginTop: 6 }}><summary style={{ cursor: 'pointer' }}>Show the rules</summary><pre style={{ whiteSpace: 'pre-wrap', maxHeight: 240, overflow: 'auto', fontSize: '.75rem' }}>{p.text}</pre></details>
    </div>
  )
}

function Done({ ctx, imp, base, act }: Part) {
  const res = imp.result
  const [people, setPeople] = useState<ImportPeople | null>(null)
  const [copied, setCopied] = useState(false)
  useEffect(() => {
    if (imp.status === 'done' && res?.people?.length) adminApi.get<ImportPeople>(`${base}/${imp.id}/people`).then(setPeople).catch(() => setPeople(null))
  }, [base, imp.id, imp.status, res?.people?.length])
  if (imp.status === 'undone') return <p style={{ fontSize: '.85rem' }}>The import was undone and the earlier data is back.</p>

  async function undo() {
    const typed = window.prompt(`This removes the imported data and anything written since, and puts the earlier database back. Type ${ctx.slug} to continue.`)
    if (typed === ctx.slug) await act(() => adminApi.post(`${base}/${imp.id}/undo`, { confirm: typed }))
  }
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10, fontSize: '.85rem', marginBottom: 12 }}>
      {res && <div><strong>Imported</strong>{res.tables.length ? ` ${n(res.tables.length)} tables and ${n(res.tables.reduce((a, t) => a + t.rows, 0))} rows` : ''}{res.files ? `${res.tables.length ? ', and' : ''} ${n(res.files.count)} files into ${res.files.path}` : ''}.</div>}
      {res && res.tables.length > 0 && <Tables rows={res.tables} />}
      {res && res.skipped.length > 0 && (
        <details><summary style={{ cursor: 'pointer' }}>{n(res.skipped.length)} parts of the structure could not be created. The rows are all there.</summary>
          <ul style={{ paddingLeft: 18 }}>{res.skipped.map((s, i) => <li key={i}>{s.kind} {s.name}: {s.reason}</li>)}</ul></details>
      )}
      {imp.status === 'done' && imp.report?.policies && imp.report.policies.count > 0 && <Rules imp={imp} />}
      {imp.status === 'done' && imp.report?.old_links && imp.report.old_links.length > 0 && <div>Some rows still link to files on the old host ({imp.report.old_links.map(l => `${l.host}: ${n(l.count)}`).join(', ')}). Those links stop working when it is switched off.</div>}
      {people && (
        <div>
          <strong>{n(people.total)} people</strong> came with the data. {people.with_access > 0 ? `${n(people.with_access)} can open this app already. ` : ''}
          {people.can_grant.length > 0 && <>{n(people.can_grant.length)} have an account here.{' '}
            <button className="btn btn-xs" onClick={() => act(async () => {
              const r = await adminApi.post<{ granted: number; failed: unknown[] }>(`${base}/${imp.id}/people/grant`, {})
              ctx.onMsg({ text: `${r.granted} people can now open the app.${r.failed.length ? ` ${r.failed.length} could not be added.` : ''}`, ok: !r.failed.length })
              setPeople(await adminApi.get<ImportPeople>(`${base}/${imp.id}/people`))
            })}>Give them access</button>{' '}</>}
          {people.no_account.length > 0 && <details><summary style={{ cursor: 'pointer' }}>{n(people.no_account.length)} have no account here</summary>
            <p style={{ margin: '6px 0' }}>Colleagues get one by signing in. For people outside the company use Invite a guest on the Access tab.</p>
            <div style={{ maxHeight: 160, overflow: 'auto' }}>{people.no_account.join(', ')}</div></details>}
        </div>
      )}
      {imp.status === 'done' && res?.database && (
        <div>
          <strong>Last step:</strong> the app's code has to use this database.{' '}
          <button className="btn btn-xs" onClick={() => { navigator.clipboard.writeText(importPrompt(ctx.slug, imp)).then(() => setCopied(true)).catch(() => ctx.onMsg({ text: 'Could not copy. Your browser blocked the clipboard.', ok: false })) }}>{copied ? 'Copied' : 'Copy instructions for your coding tool'}</button>
        </div>
      )}
      {imp.can_undo && <div><button className="btn btn-sm" onClick={undo}>Undo and put the earlier data back</button></div>}
    </div>
  )
}
