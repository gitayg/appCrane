export type NoticeEnv = 'production' | 'sandbox'

interface EnvRow { live?: boolean; deploy?: { status?: string } | null }

/**
 * Whether an environment has a release behind its URL. `live` is the server's
 * answer, by the same rule the route is written with (any live deployment);
 * the newest deployment alone says 'failed' while the release before it still
 * runs. Absent on an older server, where the newest one has to do.
 */
export function envLive(e: EnvRow | undefined): boolean {
  return e?.live ?? e?.deploy?.status === 'live'
}

/** A first deploy is on its way. */
export function envDeploying(e: EnvRow | undefined): boolean {
  return !envLive(e) && ['pending', 'building', 'deploying'].includes(e?.deploy?.status ?? '')
}
