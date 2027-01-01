export interface GrantAccess { level: string | null; apps: string[] | null; blueprint: string | null }

/** One line for a connection's access, for both lists of connected apps. */
export function grantText(c: { read_only: boolean; access?: GrantAccess }): string {
  const a = c.access
  const what = a?.blueprint || a?.level || (c.read_only ? 'Look only' : 'Everything')
  const where = !a?.apps ? 'every app' : a.apps.length === 0 ? 'no app left' : a.apps.length > 3 ? `${a.apps.length} apps` : a.apps.join(', ')
  return `${what} · ${where}`
}
