import { useEffect, useState } from 'react'
import { isSafeRedirect } from '../utils/safeRedirect'

/** The guest sign-in page (/guest, server/routes/guests.js) for where this visitor was going, or '' when this server has no guests. */
export function useGuestSignInLink(): string {
  const [href, setHref] = useState('')
  useEffect(() => {
    fetch('/guest/in-use')
      .then(r => (r.ok ? r.json() as Promise<{ in_use?: boolean }> : null))
      .then(r => {
        if (!r?.in_use) return
        const to = new URLSearchParams(window.location.search).get('redirect')
        setHref('/guest' + (isSafeRedirect(to) ? '?redirect=' + encodeURIComponent(to as string) : ''))
      })
      .catch(() => {})
  }, [])
  return href
}
