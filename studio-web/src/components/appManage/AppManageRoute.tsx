import { Navigate, useSearchParams } from 'react-router-dom'
import { isAdmin, useMe } from '../../hooks/useMe'
import { AppManager } from '../../pages/AppManager'
import { AppManagePage } from './AppManagePage'

/** /app: the manage page for ?slug=, or, with no slug, the old app picker for a platform admin and the Manage list for everyone else. */
export function AppManageRoute() {
  const [params] = useSearchParams()
  const slug = params.get('slug')
  const me = useMe()
  if (slug) return <AppManagePage key={slug} slug={slug} />
  if (!me) return null
  return isAdmin(me) ? <AppManager /> : <Navigate to="/applications" replace />
}
