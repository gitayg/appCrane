import { useEffect, useRef, useState } from 'react'
import { loadAlertPrefs, saveAlertPref, applyChange, currentValue } from './alertPrefsApi'
import { PrefSelect } from './PrefSelect'
import { ServerAlerts } from './ServerAlerts'
import type { AlertPrefs, AppFamily, PersonFamily, PrefChange, ServerFamily } from './types'
import { TableScroll } from '../TableScroll'

const FILTER_AT = 8
const dim = { color: 'var(--dim)', fontSize: '.82rem' }
const ROLE_LABEL: Record<string, string> = { platform_admin: 'platform admin', owner: 'owner', admin: 'app admin' }
const keyOf = (c: Pick<PrefChange, 'app_id' | 'family'>) => `${c.app_id ?? 'all'}:${c.family}`

// Your account (/account): which operational alert e-mails the signed-in person gets,
// per app (GET/PUT /api/me/alert-prefs).
export function MyAlertsCard() {
  const [prefs, setPrefs] = useState<AlertPrefs | null>(null)
  const [loadError, setLoadError] = useState('')
  const [error, setError] = useState('')
  const [pending, setPending] = useState<Set<string>>(new Set())
  const [filter, setFilter] = useState('')
  const seq = useRef(0)

  useEffect(() => {
    loadAlertPrefs()
      .then(setPrefs)
      .catch(e => setLoadError(e instanceof Error ? e.message : 'Request failed'))
  }, [])

  async function change(c: PrefChange) {
    if (!prefs) return
    const k = keyOf(c)
    const before = currentValue(prefs, c)
    const mine = ++seq.current
    setError('')
    setPrefs(p => (p ? applyChange(p, c) : p))
    setPending(s => new Set(s).add(k))
    try {
      const next = await saveAlertPref(c)
      if (mine === seq.current) setPrefs(next)
    } catch (e) {
      setPrefs(p => (p ? applyChange(p, { ...c, enabled: before }) : p))
      setError(`Not saved: ${e instanceof Error ? e.message : 'Request failed'}`)
    } finally {
      setPending(s => { const n = new Set(s); n.delete(k); return n })
    }
  }

  if (!prefs) {
    return (
      <div className="setting-card">
        <h3>My alerts</h3>
        <p style={dim}>{loadError || 'Loading...'}</p>
      </div>
    )
  }

  const appFamilies = prefs.families.filter(f => f.scope === 'app')
  if (prefs.apps.length === 0 && !prefs.server) {
    return (
      <div className="setting-card">
        <h3>My alerts</h3>
        <p style={dim}>You get no operational alert e-mails: they go to app owners, app admins and platform admins.</p>
      </div>
    )
  }

  const q = filter.trim().toLowerCase()
  const apps = q ? prefs.apps.filter(a => a.name.toLowerCase().includes(q) || a.slug.toLowerCase().includes(q)) : prefs.apps
  const busy = (app_id: number | null, family: string) => pending.has(keyOf({ app_id, family: family as AppFamily }))

  return (
    <div className="setting-card">
      <h3>My alerts</h3>
      <p style={{ ...dim, margin: '4px 0 10px' }}>
        Choose which operational alert e-mails you get. "All my apps" sets the default; an app set to Default follows it.
      </p>

      {prefs.apps.length > 0 && (
        <>
          {prefs.apps.length > FILTER_AT && (
            <input className="apps-filter-input" type="search" placeholder="Filter apps" aria-label="Filter apps"
              value={filter} onChange={e => setFilter(e.target.value)}
              style={{ maxWidth: 260, marginBottom: 8, padding: '4px 8px', fontSize: '.82rem' }} />
          )}
          <TableScroll><table className="apps-table">
            <thead>
              <tr>
                <th>App</th>
                {appFamilies.map(f => <th key={f.key} title={f.description}>{f.label}</th>)}
              </tr>
            </thead>
            <tbody>
              <tr>
                <td><b>All my apps</b></td>
                {appFamilies.map(f => {
                  const fam = f.key as AppFamily
                  return (
                    <td key={fam}>
                      <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                        <input type="checkbox" checked={prefs.defaults[fam]} disabled={busy(null, fam)}
                          aria-label={`All my apps: ${f.label}`}
                          onChange={e => change({ app_id: null, family: fam, enabled: e.target.checked })} />
                        {prefs.defaults[fam] ? 'On' : 'Off'}
                      </label>
                    </td>
                  )
                })}
              </tr>
              {apps.map(a => (
                <tr key={a.id}>
                  <td>
                    {a.name} <code style={{ ...dim, fontSize: '.76rem' }}>{a.slug}</code>
                    <span className="badge badge-pending" style={{ marginLeft: 6 }}>{ROLE_LABEL[a.role] || a.role}</span>
                  </td>
                  {appFamilies.map(f => {
                    const fam = f.key as AppFamily
                    return (
                      <td key={fam}>
                        <PrefSelect value={a.prefs[fam]} fallback={prefs.defaults[fam]}
                          label={`${a.name}: ${f.label}`} disabled={busy(a.id, fam)}
                          onChange={v => change({ app_id: a.id, family: fam, enabled: v })} />
                      </td>
                    )
                  })}
                </tr>
              ))}
              {apps.length === 0 && (
                <tr><td colSpan={appFamilies.length + 1} style={dim}>No app matches "{filter}".</td></tr>
              )}
            </tbody>
          </table></TableScroll>
          <ul style={{ ...dim, margin: '8px 0 0', paddingLeft: 18 }}>
            {appFamilies.map(f => <li key={f.key}><b>{f.label}</b>: {f.description}</li>)}
          </ul>
        </>
      )}

      {prefs.families.filter(f => f.scope === 'person').map(f => {
        const fam = f.key as PersonFamily
        return (
          <label key={fam} style={{ display: 'flex', alignItems: 'flex-start', gap: 8, margin: '16px 0 0', fontSize: '.84rem' }}>
            <input type="checkbox" checked={prefs.person[fam]} disabled={busy(null, fam)}
              onChange={e => change({ app_id: null, family: fam, enabled: e.target.checked })} />
            <span><b>{f.label}</b><span style={{ color: 'var(--dim)' }}>: {f.description}</span></span>
          </label>
        )
      })}

      {prefs.server && (
        <ServerAlerts families={prefs.families} server={prefs.server}
          busy={(fam: ServerFamily) => busy(null, fam)}
          onToggle={(fam, on) => change({ app_id: null, family: fam, enabled: on })} />
      )}

      {error && <p role="alert" style={{ color: 'var(--red)', fontSize: '.82rem', marginTop: 8 }}>{error}</p>}
    </div>
  )
}
