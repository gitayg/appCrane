import { useEffect, useState, type ReactNode } from 'react'
import { useLocation } from 'react-router-dom'
import { createSessionChecker } from '../sessionExpiry'

/**
 * Asks the server whether the dashboard session still works: when the
 * dashboard loads, on every page change, and when the tab comes back into view.
 * A refusal sends the browser to sign in (sessionExpiry.ts); the throttle in
 * createSessionChecker keeps quick navigation to one request per 15 s.
 *
 * Until the first answer the pages are not rendered, so an expired session
 * goes straight to sign-in instead of flashing an empty shell. A network
 * failure counts as a working session, so being offline never blocks the page
 * or signs anyone out.
 */
export function SessionWatch({ children }: { children: ReactNode }) {
  const location = useLocation()
  const [checker] = useState(() => createSessionChecker())
  const [verified, setVerified] = useState(false)

  useEffect(() => {
    let live = true
    void checker.check().then(ok => { if (live && ok) setVerified(true) })
    return () => { live = false }
  }, [checker, location.pathname, location.search, location.hash])

  useEffect(() => {
    const recheck = () => { if (document.visibilityState === 'visible') void checker.check() }
    window.addEventListener('focus', recheck)
    document.addEventListener('visibilitychange', recheck)
    return () => {
      window.removeEventListener('focus', recheck)
      document.removeEventListener('visibilitychange', recheck)
    }
  }, [checker])

  return verified ? <>{children}</> : null
}
