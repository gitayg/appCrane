import { useEffect, useRef, useState } from 'react'

export interface AnalyticsDay { day: string; views: number; visitors: number }

const SERIES = [
  { key: 'views', name: 'Page views', color: 'var(--an-views)' },
  { key: 'visitors', name: 'Visitors', color: 'var(--an-visitors)' },
] as const

const H = 200, PAD = { l: 44, r: 14, t: 10, b: 22 }

/** A round axis maximum with a whole-number middle tick. */
function axisMax(v: number): number {
  if (v <= 2) return 2
  const p = Math.pow(10, Math.floor(Math.log10(v)))
  const m = [1, 2, 4, 6, 10].map(n => n * p).find(n => n >= v && n % 2 === 0)
  return m ?? 10 * p
}

const label = (day: string, opts: Intl.DateTimeFormatOptions = { month: 'short', day: 'numeric' }) =>
  new Date(day + 'T00:00:00Z').toLocaleDateString(undefined, { ...opts, timeZone: 'UTC' })

/** Views and visitors per UTC day on one axis; hover or arrow keys read a day. */
export function AnalyticsChart({ daily }: { daily: AnalyticsDay[] }) {
  const box = useRef<HTMLDivElement | null>(null)
  const [w, setW] = useState(800)
  const [at, setAt] = useState<number | null>(null)
  useEffect(() => {
    const el = box.current
    if (!el || typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(() => setW(Math.max(280, el.clientWidth)))
    ro.observe(el)
    return () => ro.disconnect()
  }, [])

  const n = daily.length
  const iw = w - PAD.l - PAD.r, ih = H - PAD.t - PAD.b
  const max = axisMax(Math.max(...daily.map(d => d.views), 0))
  const x = (i: number) => PAD.l + (n > 1 ? (iw * i) / (n - 1) : iw / 2)
  const y = (v: number) => PAD.t + ih * (1 - v / max)
  const ticks = Math.min(n, Math.max(2, Math.floor(iw / 110)))
  const tickAt = [...new Set(Array.from({ length: ticks }, (_, i) => Math.round((i * (n - 1)) / (ticks - 1))))]
  const cur = at === null ? null : daily[Math.min(at, n - 1)]
  const curI = at === null ? 0 : Math.min(at, n - 1)

  const toIndex = (clientX: number) => {
    const r = box.current!.getBoundingClientRect()
    return Math.max(0, Math.min(n - 1, Math.round(((clientX - r.left - PAD.l) / iw) * (n - 1))))
  }

  return (
    <div>
      <div className="am2-an-legend">
        {SERIES.map(s => <span key={s.key}><i style={{ background: s.color }} />{s.name}</span>)}
      </div>
      <div
        ref={box} className="am2-an-plot" tabIndex={0} role="group"
        aria-label="Page views and visitors per day. Use the left and right arrow keys to read a day."
        onPointerMove={e => setAt(toIndex(e.clientX))}
        onPointerLeave={() => setAt(null)}
        onFocus={() => setAt(a => a ?? n - 1)}
        onBlur={() => setAt(null)}
        onKeyDown={e => {
          if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return
          e.preventDefault()
          setAt(a => Math.max(0, Math.min(n - 1, (a ?? n - 1) + (e.key === 'ArrowLeft' ? -1 : 1))))
        }}
      >
        <svg width={w} height={H} viewBox={`0 0 ${w} ${H}`} aria-hidden="true">
          {[0, 0.5, 1].map(f => (
            <g key={f}>
              <line x1={PAD.l} x2={w - PAD.r} y1={y(max * f)} y2={y(max * f)} stroke="var(--border)" />
              <text x={PAD.l - 8} y={y(max * f) + 4} textAnchor="end" className="am2-an-tick">{(max * f).toLocaleString()}</text>
            </g>
          ))}
          {tickAt.map((i, k) => (
            <text key={i} x={x(i)} y={H - 5} className="am2-an-tick"
              textAnchor={n === 1 ? 'middle' : k === 0 ? 'start' : i === n - 1 ? 'end' : 'middle'}>{label(daily[i].day)}</text>
          ))}
          {cur && <line x1={x(curI)} x2={x(curI)} y1={PAD.t} y2={PAD.t + ih} stroke="var(--dim)" />}
          {SERIES.map(s => (
            <polyline key={s.key} fill="none" stroke={s.color} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round"
              points={daily.map((d, i) => `${x(i).toFixed(1)},${y(d[s.key]).toFixed(1)}`).join(' ')} />
          ))}
          {cur && SERIES.map(s => (
            <circle key={s.key} cx={x(curI)} cy={y(cur[s.key])} r="4" fill={s.color} stroke="var(--surface)" strokeWidth="2" />
          ))}
        </svg>
        {cur && (
          <div className="am2-an-tip" role="status" style={x(curI) > w / 2 ? { right: w - x(curI) + 10 } : { left: x(curI) + 10 }}>
            <div className="am2-dim">{label(cur.day, { weekday: 'short', month: 'short', day: 'numeric' })}</div>
            {SERIES.map(s => <div key={s.key}><i style={{ background: s.color }} /><b>{cur[s.key].toLocaleString()}</b> {s.name.toLowerCase()}</div>)}
          </div>
        )}
      </div>
    </div>
  )
}
