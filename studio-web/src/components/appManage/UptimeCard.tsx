import { useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { serverDate } from '../../utils/serverDate'
import { ENVS, type EnvName, type ManageCtx } from './types'

interface Day { day: string; up_sec: number; down_sec: number; planned_sec: number; asleep_sec: number; percent: number | null }
interface Env { checked: boolean; since: string | null; uptime: Record<'d1' | 'd7' | 'd30' | 'd90', number | null>; days: Day[]; outages: { started_at: string; ended_at: string | null; seconds: number }[] }

const pct = (n: number | null) => (n === null ? '–' : `${n}%`)
const span = (s: number) => (s < 90 ? `${s} seconds` : s < 5400 ? `${Math.round(s / 60)} minutes` : s < 129_600 ? `${Math.round(s / 360) / 10} hours` : `${Math.round(s / 86_400)} days`)
const date = (d: string) => new Date(`${d}T12:00:00Z`).toLocaleDateString(undefined, { day: 'numeric', month: 'short', timeZone: 'UTC' })
const when = (s: string) => serverDate(s).toLocaleString(undefined, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })

function dayText(d: Day): string {
  if (d.percent === null) return `${date(d.day)}: ${d.planned_sec ? 'maintenance' : d.asleep_sec ? 'asleep, nobody used it' : 'not measured'}`
  return `${date(d.day)}: ${d.percent}% up${d.down_sec ? `, down ${span(d.down_sec)}` : ''}${d.planned_sec ? `, maintenance ${span(d.planned_sec)}` : ''}`
}
const color = (d: Day) => (d.percent === null ? 'var(--border)' : d.percent >= 99.9 ? 'var(--green)' : d.percent >= 97 ? 'var(--yellow)' : 'var(--red)')

/** Uptime history from the health check (/api/apps/:slug/uptime). Owner and platform admins only. */
export function UptimeCard({ ctx }: { ctx: ManageCtx }) {
  const [data, setData] = useState<Record<EnvName, Env> | null>(null)
  const [env, setEnv] = useState<EnvName>('production')
  useEffect(() => {
    let on = true
    adminApi.get<{ uptime: Record<EnvName, Env> }>(`/api/apps/${encodeURIComponent(ctx.slug)}/uptime`).then(r => {
      if (!on) return
      setData(r.uptime)
      if (!r.uptime.production.since && r.uptime.sandbox.since) setEnv('sandbox')
    }).catch(() => {})
    return () => { on = false }
  }, [ctx.slug, ctx.reload])
  if (!data) return null
  const e = data[env]
  return (
    <section className="am-card" aria-label="Uptime">
      <div className="am2-row" style={{ justifyContent: 'space-between', marginBottom: 8 }}>
        <h3 style={{ margin: 0 }}>Uptime</h3>
        <span className="am2-row">{ENVS.map(x => <button key={x} className={'btn btn-xs' + (x === env ? ' btn-accent' : '')} aria-pressed={x === env} onClick={() => setEnv(x)}>{x === 'production' ? 'Production' : 'Sandbox'}</button>)}</span>
      </div>
      {!e.since ? <p className="am2-small am2-dim">{e.checked ? 'Nothing measured yet. History starts with the next health check.' : 'The health check is off, so uptime is not measured.'}</p> : (
        <>
          <dl className="uptime-nums">{([['Today', 'd1'], ['7 days', 'd7'], ['30 days', 'd30'], ['90 days', 'd90']] as const).map(([t, k]) => <div key={k}><dt>{t}</dt><dd>{pct(e.uptime[k])}</dd></div>)}</dl>
          <div className="uptime-bars" role="img" aria-label={`Uptime per day over the last 90 days: ${pct(e.uptime.d90)}`}>{e.days.map(d => <span key={d.day} title={dayText(d)} style={{ background: color(d) }} />)}</div>
          <div className="am2-row am2-small am2-dim" style={{ justifyContent: 'space-between' }}><span>90 days ago</span><span>Today</span></div>
          <p className="am2-small am2-dim" style={{ margin: '8px 0' }}>Share of health checks that passed, measured since {date(e.since)}. Maintenance and time asleep do not count: a day with nothing else is grey, and so is one with no checks.</p>
          {e.outages.length > 0 ? (
            <details><summary className="am2-small">{e.outages.length === 1 ? '1 outage' : `${e.outages.length === 20 ? 'Last 20' : e.outages.length} outages`}</summary>
              <ul className="am2-small" style={{ paddingLeft: 18, margin: '6px 0 0' }}>{e.outages.map(o => <li key={o.started_at}>{when(o.started_at)}, {o.ended_at ? `down ${span(o.seconds)}` : `still down after ${span(o.seconds)}`}</li>)}</ul>
            </details>
          ) : <p className="am2-small" style={{ margin: 0 }}>No outages.</p>}
        </>
      )}
    </section>
  )
}
