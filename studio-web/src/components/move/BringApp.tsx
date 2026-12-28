import { useCallback, useEffect, useState } from 'react'
import { adminApi, authHeaders } from '../../adminApi'
import { sessionFetch } from '../../sessionExpiry'
import { serverDate } from '../../utils/serverDate'
import { setVisibleInterval } from '../../utils/visibleInterval'
import { errText, fmtBytes } from '../appManage/format'
import { count, databasesText, type AppBring } from './moveTypes'

const PIECE = 8 * 1024 * 1024
const card: React.CSSProperties = { padding: 16, display: 'flex', flexDirection: 'column', gap: 12 }
const label: React.CSSProperties = { display: 'flex', flexDirection: 'column', gap: 4, fontSize: '.8rem' }

/** An app exported on another AppCrane server, brought in here (server/services/moveApp/import.js). */
export function BringApp({ onBack }: { onBack: () => void }) {
  const [move, setMove] = useState<AppBring | null | undefined>(undefined)
  const [error, setError] = useState('')
  const load = useCallback((id?: string) => {
    const p = id ? adminApi.get<AppBring>(`/api/app-moves/${id}`) : adminApi.get<{ move: AppBring | null }>('/api/app-moves').then(r => r.move)
    return p.then(setMove).catch(e => { setMove(null); setError(errText(e)) })
  }, [])
  useEffect(() => { void load() }, [load])
  const running = move?.status === 'reading' || move?.status === 'importing'
  useEffect(() => (running ? setVisibleInterval(() => { void load(move.id) }, 1500) : undefined), [running, move?.id, load])

  const act = async (f: () => Promise<unknown>) => { setError(''); try { await f() } catch (e) { setError(errText(e)) } }
  const startOver = () => act(async () => { if (move) await adminApi.del(`/api/app-moves/${move.id}`); setMove(null) })
  if (move === undefined) return null

  return (
    <div className="card" style={card}>
      {error && <div role="alert" style={{ color: 'var(--red)', fontSize: '.85rem' }}>{error}</div>}
      {running ? <div role="status">{move.step || 'Working'}…</div>
        : move?.status === 'ready' ? <Ready move={move} act={act} onStarted={setMove} onCancel={startOver} />
          : move?.status === 'done' && move.result ? <Done move={move} onAnother={startOver} />
            : <Upload failed={move?.status === 'failed' ? move.error : null} act={act} onOpened={setMove} onBack={onBack} />}
    </div>
  )
}

type Act = (f: () => Promise<unknown>) => Promise<void>

function Upload({ failed, act, onOpened, onBack }: { failed: string | null; act: Act; onOpened: (m: AppBring) => void; onBack: () => void }) {
  const [file, setFile] = useState<File | null>(null)
  const [code, setCode] = useState('')
  const [sent, setSent] = useState<number | null>(null)
  // A wrong code does not cost a second upload.
  const [uploaded, setUploaded] = useState<{ id: string; file: File } | null>(null)

  async function send(f: File) {
    if (uploaded?.file === f) return uploaded.id
    const m = await adminApi.post<AppBring>('/api/app-moves', { filename: f.name, size_bytes: f.size })
    let at = 0; let failures = 0
    while (at < f.size) {
      setSent(at)
      let r: Response | null = null
      try {
        r = await sessionFetch(`/api/app-moves/${m.id}/data?offset=${at}`, { method: 'PUT', headers: { ...authHeaders(), 'content-type': 'application/octet-stream' }, body: f.slice(at, at + PIECE) })
      } catch (e) { if (++failures > 5) throw e }
      const body = await r?.json().catch(() => null) as { received_bytes?: number; error?: { message?: string } } | null
      if (r && (r.ok || r.status === 409) && body?.received_bytes !== undefined) { if (r.ok) failures = 0; else if (++failures > 5) throw new Error('The upload keeps stopping. Try again.'); at = body.received_bytes; continue }
      if (r && r.status < 500 && r.status !== 409) throw new Error(body?.error?.message || `The upload failed (HTTP ${r.status}).`)
      if (r && ++failures > 5) throw new Error(body?.error?.message || `The upload failed (HTTP ${r.status}).`)
      await new Promise(ok => setTimeout(ok, 1000 * failures))
    }
    setUploaded({ id: m.id, file: f })
    return m.id
  }
  const go = (e: React.FormEvent) => {
    e.preventDefault()
    if (!file) return
    setSent(0)
    void act(async () => { const id = await send(file); setSent(file.size); onOpened(await adminApi.post<AppBring>(`/api/app-moves/${id}/check`, { code })) }).then(() => setSent(null))
  }
  const busy = sent !== null
  return (
    <form onSubmit={go} style={{ display: 'contents' }}>
      <div style={{ fontSize: '.85rem' }}>On the other server, open the app&rsquo;s Manage page, choose <b>Move to another server</b> from the ⋯ menu, and download the file. It brings the code, files, databases, variables and settings.</div>
      {failed && <div role="alert" style={{ color: 'var(--red)', fontSize: '.85rem' }}>{failed}</div>}
      <label style={label}>App file (.appcrane)<input type="file" accept=".appcrane" disabled={busy} onChange={e => setFile(e.target.files?.[0] || null)} /></label>
      <label style={label}>Transfer code
        <input className="az-input" value={code} disabled={busy} onChange={e => setCode(e.target.value)} placeholder="XXXXX-XXXXX-XXXXX-XXXXX-XXXXX" autoComplete="off" spellCheck={false} style={{ maxWidth: 380, fontFamily: 'monospace' }} />
      </label>
      <div className="am2-row" style={{ gap: 8, flexWrap: 'wrap' }}>
        <button type="submit" className="btn btn-accent" disabled={!file || !code.trim() || busy}>{busy ? (sent < file!.size ? `Uploading… ${Math.floor(sent / file!.size * 100)}%` : 'Opening…') : 'Upload and check'}</button>{' '}
        <button type="button" className="btn" disabled={busy} onClick={onBack}>Back</button>
        <span style={{ marginLeft: 10, color: 'var(--dim)', fontSize: '.78rem' }}>You see what is in it before anything is created.</span>
      </div>
    </form>
  )
}

function Ready({ move, act, onStarted, onCancel }: { move: AppBring; act: Act; onStarted: (m: AppBring) => void; onCancel: () => void }) {
  const r = move.report!
  const [name, setName] = useState(r.name)
  const [slug, setSlug] = useState(r.slug_taken ? `${r.slug}-2` : r.slug)
  const [people, setPeople] = useState(false)
  const [busy, setBusy] = useState(false)
  const code = { repository: 'The code, with its history', image: `Runs the image ${r.source}`, github: `Runs the code in ${r.source}`, upload: 'No code: its releases are uploaded, so upload the release again afterwards' }[r.code]
  const run = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true)
    await act(async () => onStarted(await adminApi.post<AppBring>(`/api/app-moves/${move.id}/run`, { name: name.trim(), slug: slug.trim(), people })))
    setBusy(false)
  }
  return (
    <form onSubmit={run} style={{ display: 'contents' }}>
      <div><b>{r.name}</b>{r.server && <> from {r.server}</>}{r.exported_at && <>, exported {serverDate(r.exported_at).toLocaleString()}</>}</div>
      {move.error && <div role="alert" style={{ color: 'var(--red)', fontSize: '.85rem' }}>{move.error} Nothing was left behind; you can try again.</div>}
      <ul style={{ margin: 0, paddingLeft: 18, display: 'flex', flexDirection: 'column', gap: 4, fontSize: '.85rem', overflowWrap: 'anywhere' }}>
        <li>{code}</li>
        {r.files.environments.length > 0 && <li>{fmtBytes(r.files.bytes)} of files ({r.files.environments.join(', ')})</li>}
        {r.databases.length > 0 && <li>Databases: {databasesText(r.databases)}{!r.separate_sandbox_db && '. Sandbox and production share it'}</li>}
        <li>{count(r.variables, 'variable')} and secrets{r.env_files > 0 && `, ${count(r.env_files, '.env file')}`}</li>
        <li>{count(r.people.total, 'person', 'people')}, {r.people.known_here} besides you with an account on this server</li>
      </ul>
      <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
        <label style={{ ...label, flex: '1 1 220px' }}>Name<input className="az-input" value={name} maxLength={100} onChange={e => setName(e.target.value)} /></label>
        <label style={{ ...label, flex: '1 1 220px' }}>Address<input className="az-input" value={slug} maxLength={48} onChange={e => setSlug(e.target.value)} style={{ fontFamily: 'monospace' }} /></label>
      </div>
      {r.slug_taken && <div style={{ fontSize: '.8rem', color: 'var(--dim)' }}>The address {r.slug} is taken here, so pick another.</div>}
      {r.people.known_here > 0 && <label style={{ fontSize: '.85rem' }}><input type="checkbox" checked={people} onChange={e => setPeople(e.target.checked)} /> Give access to {r.people.known_here === 1 ? 'the 1 other person' : `the ${r.people.known_here} other people`} with an account here. Nobody is invited, and you are the only owner.</label>}
      <div>
        <button type="submit" className="btn btn-accent" disabled={busy || !name.trim() || !slug.trim()}>{busy ? 'Starting…' : 'Create the app'}</button>{' '}
        <button type="button" className="btn" disabled={busy} onClick={onCancel}>Cancel</button>
        <span style={{ marginLeft: 10, color: 'var(--dim)', fontSize: '.78rem' }}>Nothing starts running until you deploy it.</span>
      </div>
    </form>
  )
}

function Done({ move, onAnother }: { move: AppBring; onAnother: () => void }) {
  const r = move.result!
  return (
    <>
      <div><b>{r.name}</b> is here with its data. Deploy it to the sandbox, look at it, then promote it to production.</div>
      {r.people && r.people.added + r.people.missing.length > 0 && <div style={{ fontSize: '.85rem' }}>{count(r.people.added, 'person', 'people')} got access.{r.people.missing.length > 0 && ` No account here: ${r.people.missing.join(', ')}.`}</div>}
      {r.todo.length > 0 && (
        <div style={{ fontSize: '.85rem' }}>Still to do:
          <ul style={{ margin: '6px 0 0', paddingLeft: 18, display: 'flex', flexDirection: 'column', gap: 4, overflowWrap: 'anywhere' }}>{r.todo.map(t => <li key={t}>{t}</li>)}</ul>
        </div>
      )}
      <div><a className="btn btn-accent" href={`/app?slug=${encodeURIComponent(r.slug)}`}>Manage {r.name}</a>{' '}<button type="button" className="btn" onClick={onAnother}>Bring in another</button></div>
    </>
  )
}
