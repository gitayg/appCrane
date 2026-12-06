import { useEffect, useState } from 'react'
import { adminApi, ApiError } from '../../adminApi'

/** GET /api/pro/apps-limit, and the `apps` block of GET /api/pro. */
export interface AppsLimit {
  count: number
  limit: number | null
  unlimited: boolean
  source: 'free' | 'licence' | 'trial'
  near_limit: boolean
  at_limit: boolean
}

export const LICENCE_CONTACT_URL = 'https://appcrane.dev/contact.html#pro-licence'
export const LICENCE_TERMS_URL = 'https://appcrane.dev/licence-terms.html'
export const PRO_CARD_PATH = '/settings#security'

export const fetchAppsLimit = () => adminApi.get<AppsLimit>('/api/pro/apps-limit')

/** Fired after the licence is saved or removed, so the logo and limit notices refresh. */
export const LICENCE_CHANGED_EVENT = 'appcrane:licence-changed'
export const announceLicenceChanged = () => window.dispatchEvent(new Event(LICENCE_CHANGED_EVENT))

/** The app limit, or null while loading or when the server does not answer. */
export function useAppsLimit(): AppsLimit | null {
  const [limit, setLimit] = useState<AppsLimit | null>(null)
  useEffect(() => {
    let alive = true
    const load = () => { fetchAppsLimit().then(l => { if (alive) setLimit(l) }).catch(() => {}) }
    load()
    window.addEventListener(LICENCE_CHANGED_EVENT, load)
    return () => { alive = false; window.removeEventListener(LICENCE_CHANGED_EVENT, load) }
  }, [])
  return limit
}

/** A create refused because the server is at its free app limit (402 APP_LIMIT). */
export function isAppLimitError(e: unknown): e is ApiError {
  return e instanceof ApiError && e.code === 'APP_LIMIT'
}

export function contactUrlOf(details: Record<string, unknown> | undefined): string {
  const u = details?.contact_url
  return typeof u === 'string' && /^https:\/\//.test(u) ? u : LICENCE_CONTACT_URL
}
