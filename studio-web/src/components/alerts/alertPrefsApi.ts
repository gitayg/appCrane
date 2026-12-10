import { adminApi } from '../../adminApi'
import type { AlertPrefs, AppFamily, PrefChange, ServerFamily } from './types'

const PATH = '/api/me/alert-prefs'

export const loadAlertPrefs = () => adminApi.get<AlertPrefs>(PATH)
export const saveAlertPref = (c: PrefChange) => adminApi.put<AlertPrefs>(PATH, c)

// The value a change replaces, so a failed save can put back exactly that one
// field without undoing other saves that landed meanwhile.
export function currentValue(p: AlertPrefs, c: PrefChange): boolean | null {
  if (c.app_id === null) {
    if (c.family === 'server' || c.family === 'jobs') return p.server?.[c.family] ?? false
    return p.defaults[c.family as AppFamily]
  }
  return p.apps.find(a => a.id === c.app_id)?.prefs[c.family as AppFamily] ?? null
}

export function applyChange(p: AlertPrefs, c: PrefChange): AlertPrefs {
  if (c.app_id === null) {
    if (c.family === 'server' || c.family === 'jobs') {
      return p.server ? { ...p, server: { ...p.server, [c.family as ServerFamily]: !!c.enabled } } : p
    }
    return { ...p, defaults: { ...p.defaults, [c.family as AppFamily]: !!c.enabled } }
  }
  return {
    ...p,
    apps: p.apps.map(a => a.id === c.app_id ? { ...a, prefs: { ...a.prefs, [c.family as AppFamily]: c.enabled } } : a),
  }
}
