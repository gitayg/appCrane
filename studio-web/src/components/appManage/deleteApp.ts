import { adminApi } from '../../adminApi'

/** Ask twice, delete the app and leave its page. Throws what the server refused with. */
export async function confirmAndDeleteApp(slug: string, name: string) {
  if (!confirm(`Delete "${name}"?`)) return
  if (!confirm(`This is irreversible. Really delete "${name}"?`)) return
  await adminApi.del(`/api/apps/${slug}?confirm=true`)
  window.location.assign('/applications')
}
