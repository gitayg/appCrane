import { useCallback, useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { setVisibleInterval } from '../../utils/visibleInterval'
import { errText, fmtBytes } from '../appManage/format'
import { Modal } from '../appManage/Modal'
import { archiveFetch } from '../backup/configArchiveFetch'
import { count, databasesText, type AppExport } from './moveTypes'

/** "Move to another server": this app as one encrypted file (server/services/moveApp/export.js). */
export function MoveAppModal({ slug, name, onClose }: { slug: string; name: string; onClose: () => void }) {
  const base = `/api/apps/${encodeURIComponent(slug)}/move-exports`
  const [state, setState] = useState<{ why_not: string | null; exports: AppExport[] } | null>(null)
  // The server shows the code once, so it lives here until this window closes.
  const [code, setCode] = useState<{ id: string; text: string } | null>(null)
  const [copied, setCopied] = useState(false)
  const [busy, setBusy] = useState('')
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(() => { adminApi.get<{ why_not: string | null; exports: AppExport[] }>(base).then(setState).catch(e => setError(errText(e))) }, [base])
  useEffect(() => { load() }, [load])
  const file = state?.exports[0]
  const running = file?.status === 'exporting'
  useEffect(() => (running ? setVisibleInterval(load, 2000) : undefined), [running, load])

  const act = async (what: string, f: () => Promise<unknown>) => {
    setBusy(what); setError(null)
    try { await f() } catch (e) { setError(errText(e)) }
    setBusy('')
  }
  const start = () => act('start', async () => {
    const r = await adminApi.post<AppExport & { code: string }>(base, {})
    setCode({ id: r.id, text: r.code }); setCopied(false); load()
  })
  const download = (f: AppExport) => act('download', async () => {
    const r = await archiveFetch(`${base}/${f.id}/download`)
    if (!r.ok) throw new Error((await r.json().catch(() => null))?.error?.message || `The download failed (HTTP ${r.status}).`)
    const url = URL.createObjectURL(await r.blob())
    const a = document.createElement('a'); a.href = url; a.download = f.filename; a.click()
    setTimeout(() => URL.revokeObjectURL(url), 60_000)
  })
  const close = () => {
    if (code && !copied && !window.confirm('Have you saved the transfer code? It is not shown again, and the file does not open without it.')) return
    onClose()
  }

  return (
    <Modal title={`Move ${name} to another server`} onClose={close} width={560}>
      {error && <p role="alert" style={{ color: 'var(--red)' }}>{error}</p>}
      {!state ? !error && <p>Loading…</p> : state.why_not ? <p>This app cannot be moved. {state.why_not}</p> : (
        <>
          {code && code.id === file?.id && (
            <div style={{ border: '1px solid var(--border)', borderRadius: 8, padding: 12, marginBottom: 12 }}>
              <div className="am2-small am2-dim">Transfer code. Save it now: it is not shown again.</div>
              <div className="am2-row" style={{ gap: 10, flexWrap: 'wrap', marginTop: 6 }}>
                <code style={{ fontSize: '1rem', overflowWrap: 'anywhere' }}>{code.text}</code>
                <button className="btn btn-sm" onClick={() => { void navigator.clipboard.writeText(code.text).then(() => setCopied(true)) }}>{copied ? 'Copied' : 'Copy'}</button>
              </div>
            </div>
          )}
          {running && <p role="status">{file.step || 'Starting'}…</p>}
          {file?.status === 'failed' && <p role="alert" style={{ color: 'var(--red)' }}>{file.error}</p>}
          {file?.status === 'done' && file.report ? (
            <>
              <p><b>{file.filename}</b> ({fmtBytes(file.size_bytes)}) holds {[
                file.report.code === 'repository' ? 'the code with its history' : file.report.code === 'upload' ? 'no code' : `which ${file.report.code === 'image' ? 'image' : 'GitHub repository'} it runs`,
                file.report.environments_with_files.length ? `its files (${file.report.environments_with_files.join(', ')})` : '',
                file.report.databases.length ? `its databases: ${databasesText(file.report.databases)}` : '',
                `${count(file.report.variables, 'variable')} and secrets`, count(file.report.people, 'person', 'people'),
              ].filter(Boolean).join('; ')}.</p>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <button className="btn btn-sm btn-accent" disabled={!!busy} onClick={() => void download(file)}>{busy === 'download' ? 'Downloading…' : 'Download the file'}</button>
                <button className="btn btn-sm" disabled={!!busy} onClick={() => void act('start', () => adminApi.del(`${base}/${file.id}`).then(() => { setCode(null); load() }))}>Delete it from this server</button>
                <button className="btn btn-sm" disabled={!!busy} onClick={() => void start()}>Make a new one</button>
              </div>
              <p className="am2-small am2-dim" style={{ marginTop: 12 }}>On the other server open Adopt an app, choose From another AppCrane, and give it this file and the code. The file stays here for a day. {!code && 'If you no longer have the code, make a new one: it replaces this file and comes with a new code.'}</p>
              <p className="am2-small am2-dim">{name} keeps running here. Anything people change after now is not in the file.</p>
            </>
          ) : !running && (
            <>
              <p>Puts the whole app in one encrypted file: code, files, databases, variables and secrets, settings and the list of people. You bring that file in on the other AppCrane server.</p>
              <p className="am2-small am2-dim">Not in the file: custom address, sign-in options, tokens, connections to other services, backups and history. The other server lists what to set again.</p>
              <p className="am2-small am2-dim">Turn on maintenance first if people are using the app, so nothing changes between the export and the move.</p>
              <div><button className="btn btn-sm btn-accent" disabled={!!busy} onClick={() => void start()}>{busy ? 'Starting…' : 'Make the file'}</button></div>
            </>
          )}
        </>
      )}
    </Modal>
  )
}
