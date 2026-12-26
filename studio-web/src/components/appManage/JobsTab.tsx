import { useCallback, useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { setVisibleInterval } from '../../utils/visibleInterval'
import { TableScroll } from '../TableScroll'
import { errText, relTime } from './format'
import { ENV_LABEL, type EnvName, type ManageCtx } from './types'

type Run = {
  id: number; trigger: 'schedule' | 'manual'; status: 'running' | 'ok' | 'failed' | 'skipped'; started_at: string; finished_at: string | null
  duration_ms: number | null; exit_code: number | null; http_status: number | null; reason: string | null; log: string | null; repeats: number; started_by_name: string | null
}
type Job = {
  id: number; env: EnvName; name: string; kind: 'exec' | 'http'; origin: string; schedule: string; schedule_text: string; command: string; http_path: string | null
  enabled: number; next_run_at: string | null; failing_since: string | null; runs: Run[]
}

const WORD: Record<Run['status'], string> = { running: 'Running', ok: 'Worked', failed: 'Failed', skipped: 'Skipped' }
const CLS: Record<Run['status'], string> = { running: 'info', ok: 'ok', failed: 'bad', skipped: '' }

function took(ms: number | null): string {
  if (ms == null) return ''
  if (ms < 1000) return `${ms} ms`
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`
  return `${Math.floor(ms / 60_000)} min ${Math.round((ms % 60_000) / 1000)} s`
}
const local = (s: string) => new Date(s).toLocaleString([], { weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })

const EXAMPLE = `"cron": [
  { "name": "nightly-report", "schedule": "0 2 * * *", "command": "node jobs/report.js" }
]`

function RunRow({ r }: { r: Run }) {
  const [open, setOpen] = useState(false)
  const what = [r.reason, r.repeats > 1 ? `${r.repeats} times in a row` : ''].filter(Boolean).join(', ')
  return (
    <>
      <tr>
        <td title={r.started_at}>{local(r.started_at)}</td>
        <td><span className={'am2-pill ' + CLS[r.status]}>{WORD[r.status]}</span></td>
        <td>{r.status === 'skipped' ? '' : took(r.duration_ms)}</td>
        <td>{r.trigger === 'manual' ? `by hand${r.started_by_name ? `, ${r.started_by_name}` : ''}` : 'on schedule'}</td>
        <td className="am2-small">{what}</td>
        <td>{r.log ? <button className="btn btn-xs" aria-expanded={open} onClick={() => setOpen(!open)}>{open ? 'Hide output' : 'Output'}</button> : null}</td>
      </tr>
      {open && <tr><td colSpan={6}><pre className="am2-mono am2-out">{r.log}</pre></td></tr>}
    </>
  )
}

function JobCard({ job, ctx, reload }: { job: Job; ctx: ManageCtx; reload: () => Promise<void> }) {
  const [busy, setBusy] = useState(false)
  const last = job.runs[0]
  const running = last?.status === 'running'
  // Oldest on the left, like a chart.
  const strip = job.runs.slice().reverse()

  async function run() {
    setBusy(true)
    try {
      await adminApi.post(`/api/apps/${ctx.slug}/jobs/${job.id}/run`, {})
      ctx.onMsg({ text: `${job.name} started`, ok: true })
    } catch (e) { ctx.onMsg({ text: errText(e), ok: false }) }
    await reload()
    setBusy(false)
  }

  return (
    <section className="am-card" aria-label={`${job.name}, ${job.env}`} style={{ marginBottom: 14 }}>
      <div className="am2-row" style={{ justifyContent: 'space-between' }}>
        <div className="am2-row">
          <h3 style={{ margin: 0 }}>{job.name}</h3>
          <span className="am2-pill">{ENV_LABEL[job.env]}</span>
          {!job.enabled && <span className="am2-pill warn">Turned off</span>}
          {job.failing_since ? <span className="am2-pill bad">Failing since {local(job.failing_since)}</span> : last && <span className={'am2-pill ' + CLS[last.status]}>{WORD[last.status]} {relTime(last.finished_at || last.started_at)}</span>}
        </div>
        <button className="btn btn-sm" disabled={busy || running} onClick={run}>{running ? 'Running…' : busy ? 'Starting…' : 'Run now'}</button>
      </div>
      <div className="am2-small" style={{ marginTop: 6 }}>
        {job.schedule_text}{job.schedule_text !== job.schedule && <span className="am2-dim am2-mono"> ({job.schedule})</span>}
        {job.next_run_at && <> · next {local(job.next_run_at)} your time</>}
      </div>
      <div className="am2-small am2-mono am2-dim" style={{ marginTop: 4, overflowWrap: 'anywhere' }}>{job.kind === 'http' ? `GET ${job.http_path}` : job.command}</div>
      {job.runs.length === 0 ? <p className="am2-dim am2-small" style={{ marginBottom: 0 }}>No runs yet.</p> : (
        <>
          <div className="am2-runs" aria-hidden="true">{strip.map(r => <span key={r.id} className={'r-' + r.status} title={`${local(r.started_at)}: ${WORD[r.status]}${r.reason ? `, ${r.reason}` : ''}`} />)}</div>
          <details>
            <summary className="am2-small" style={{ marginBottom: 8 }}>Last {job.runs.length} {job.runs.length === 1 ? 'run' : 'runs'}</summary>
            <TableScroll>
              <table className="am2-table am2-runtable" aria-label={`Runs of ${job.name}`}>
                <thead><tr><th>Started</th><th>Result</th><th>Took</th><th>Started by</th><th>What happened</th><th /></tr></thead>
                <tbody>{job.runs.map(r => <RunRow key={r.id} r={r} />)}</tbody>
              </table>
            </TableScroll>
          </details>
        </>
      )}
    </section>
  )
}

/** The app's scheduled jobs: when they run, how the last runs went, and a way to run one now. */
export function JobsTab({ ctx }: { ctx: ManageCtx }) {
  const { slug } = ctx
  const [jobs, setJobs] = useState<Job[] | null>(null)
  const [error, setError] = useState('')
  const load = useCallback(async () => {
    try { setJobs((await adminApi.get<{ jobs: Job[] }>(`/api/apps/${slug}/jobs`)).jobs); setError('') }
    catch (e) { setError(errText(e)) }
  }, [slug])
  const running = !!jobs?.some(j => j.runs[0]?.status === 'running')
  useEffect(() => { void load(); return setVisibleInterval(load, running ? 3000 : 30_000) }, [load, running])

  if (error && !jobs) return <div className="am2-empty">{error}</div>
  if (!jobs) return <div className="am2-empty">Loading…</div>
  if (!jobs.length) {
    return (
      <div className="am-card">
        <h3>No scheduled jobs yet</h3>
        <p>A scheduled job runs a command in your app at set times, for example a report every night. Add this to <code>deployhub.json</code> in the app's code and deploy. Times are UTC.</p>
        <pre className="am2-mono am2-out">{EXAMPLE}</pre>
        <p className="am2-dim am2-small" style={{ marginBottom: 0 }}>Jobs in a <code>vercel.json</code> file are picked up too. You get an e-mail when a job starts failing.</p>
      </div>
    )
  }
  return (
    <>
      <p className="am2-dim am2-small" style={{ margin: '0 0 12px' }}>Jobs come from the app's code and change when you deploy. The owner gets an e-mail when a job starts failing and another when it works again.</p>
      {jobs.map(j => <JobCard key={j.id} job={j} ctx={ctx} reload={load} />)}
    </>
  )
}
