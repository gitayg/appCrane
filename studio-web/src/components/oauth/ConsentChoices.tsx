import { useState } from 'react'
import './consent.css'

export interface Choices {
  apps: { id: number; slug: string; name: string; own: boolean }[]
  max_days: number
  every_app: boolean
  levels: { id: string; label: string; description: string }[]
  start: { apps: number[]; level: string; days: number }
}
export interface Preset { id: number; name: string; description: string; builtin: boolean }
/** What the person picked. `preset` is an admin's own blueprint, used in place of a level. */
export interface Choice { all: boolean; apps: number[]; level: string; preset: number | null; days: number }

export const startChoice = (c: Choices, readOnly: boolean): Choice => ({
  all: c.apps.length === 0, apps: c.start.apps, level: readOnly ? 'read' : c.start.level, preset: null, days: c.start.days,
})

export const choiceBody = (v: Choice) => ({
  access: { apps: v.all ? 'all' : v.apps, level: v.preset != null ? 'full' : v.level, days: v.days },
  ...(v.preset != null ? { blueprint_id: v.preset } : {}),
})

const SEARCH_FROM = 8
const DAYS = [1, 7, 30, 90, 180, 365]
const daysLabel = (d: number) => (d === 1 ? '1 day' : `${d} days`)

/** The three questions of the MCP consent screen: which apps, how much, for how long. */
export function ConsentChoices({ choices, presets, pinned, readOnly, value, onChange }: {
  choices: Choices; presets: Preset[]; pinned: string | null; readOnly: boolean; value: Choice; onChange: (v: Choice) => void
}) {
  const set = (p: Partial<Choice>) => onChange({ ...value, ...p })
  const levels = readOnly ? choices.levels.filter(l => l.id === 'read') : choices.levels
  const days = [...new Set([...DAYS.filter(d => d < choices.max_days), choices.max_days, value.days])].sort((a, b) => a - b)
  return (
    <>
      <fieldset className="consent-q">
        <legend>Which apps?</legend>
        {choices.apps.length === 0 ? (
          <p className="consent-hint">You don't own an app yet. This connection will cover the apps you create.</p>
        ) : (
          <>
            <div className="consent-seg">
              <label><input type="radio" name="consent-scope" checked={!value.all} onChange={() => set({ all: false })} />Only the apps I pick</label>
              <label><input type="radio" name="consent-scope" checked={value.all} onChange={() => set({ all: true })} />{choices.every_app ? `Every app (${choices.apps.length})` : `All my apps (${choices.apps.length})`}</label>
            </div>
            {value.all
              ? <p className="consent-hint">Includes apps added later.</p>
              : <AppList apps={choices.apps} picked={value.apps} onChange={apps => set({ apps })} />}
          </>
        )}
      </fieldset>

      <fieldset className="consent-q">
        <legend>What may it do?</legend>
        {pinned ? (
          <p className="consent-hint">A platform admin limits this app to <strong>{pinned}</strong>.</p>
        ) : (
          <>
            {levels.map(l => (
              <Option key={l.id} label={l.label} description={l.description} checked={value.preset == null && value.level === l.id} onPick={() => set({ level: l.id, preset: null })} />
            ))}
            {!readOnly && presets.map(p => (
              <Option key={`p${p.id}`} label={p.name} description={p.description || 'Set up by your platform admin.'} checked={value.preset === p.id} onPick={() => set({ preset: p.id })} />
            ))}
          </>
        )}
      </fieldset>

      <label className="consent-days">
        <span>For how long?</span>
        <select value={value.days} onChange={e => set({ days: Number(e.target.value) })}>
          {days.map(d => <option key={d} value={d}>{daysLabel(d)}</option>)}
        </select>
      </label>
    </>
  )
}

function Option({ label, description, checked, onPick }: { label: string; description: string; checked: boolean; onPick: () => void }) {
  return (
    <label className={checked ? 'consent-opt on' : 'consent-opt'}>
      <input type="radio" name="consent-level" checked={checked} onChange={onPick} />
      <span><strong>{label}</strong><small>{description}</small></span>
    </label>
  )
}

function AppList({ apps, picked, onChange }: { apps: Choices['apps']; picked: number[]; onChange: (ids: number[]) => void }) {
  const [q, setQ] = useState('')
  const needle = q.trim().toLowerCase()
  const shown = apps.filter(a => !needle || a.name.toLowerCase().includes(needle) || a.slug.includes(needle))
  const chosen = apps.filter(a => picked.includes(a.id))
  const toggle = (id: number) => onChange(picked.includes(id) ? picked.filter(x => x !== id) : [...picked, id])
  return (
    <>
      {apps.length >= SEARCH_FROM && (
        <input type="search" className="consent-search" placeholder="Find an app" aria-label="Find an app" value={q} onChange={e => setQ(e.target.value)} />
      )}
      <div className="consent-apps">
        {shown.map(a => (
          <label key={a.id}>
            <input type="checkbox" checked={picked.includes(a.id)} onChange={() => toggle(a.id)} />
            <span>{a.name}</span>
            {a.slug !== a.name && <code>{a.slug}</code>}
          </label>
        ))}
        {shown.length === 0 && <p className="consent-hint">No app matches "{q}".</p>}
      </div>
      <p className="consent-hint" aria-live="polite">
        {chosen.length === 0 ? 'Pick at least one app.' : `Picked: ${chosen.map(a => a.name).join(', ')}`}
      </p>
    </>
  )
}
