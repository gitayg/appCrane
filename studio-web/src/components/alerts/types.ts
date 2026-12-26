// Shapes of GET/PUT /api/me/alert-prefs.
export type AppFamily = 'outage' | 'disk' | 'capacity' | 'app_jobs' | 'app_errors'
export type ServerFamily = 'server' | 'jobs'
export type Family = AppFamily | ServerFamily

export interface FamilyDef {
  key: Family
  label: string
  scope: 'app' | 'server'
  description: string
}

export interface AppAlertRow {
  id: number
  slug: string
  name: string
  role: 'platform_admin' | 'owner' | 'admin'
  prefs: Record<AppFamily, boolean | null>
}

export interface AlertPrefs {
  families: FamilyDef[]
  defaults: Record<AppFamily, boolean>
  server: Record<ServerFamily, boolean> | null
  apps: AppAlertRow[]
}

export interface PrefChange {
  app_id: number | null
  family: Family
  enabled: boolean | null
}
