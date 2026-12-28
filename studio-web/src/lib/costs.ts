/** Amounts and months of /api/admin/costs and /api/apps/:slug/costs. */
export interface CostRow {
  slug: string; name: string; owner: string | null; team: string | null; team_set: boolean
  ai_app_usd: number; ai_build_usd: number; ai_unpriced: number
  mem_gb_hours: number; mem_avg_mb: number; cpu_hours: number; disk_bytes: number | null
  hosting_usd: number | null; total_usd: number
}

export const usd = (n: number | null) => (n === null ? '–' : n.toLocaleString(undefined, { style: 'currency', currency: 'USD' }))
export const size = (b: number | null) => (b === null ? '–' : b >= 1024 ** 3 ? `${(b / 1024 ** 3).toFixed(1)} GB` : `${Math.round(b / 1024 ** 2)} MB`)
export const memory = (mb: number) => (mb >= 1024 ? `${(mb / 1024).toFixed(1)} GB` : `${mb} MB`)
export const monthName = (m: string) => new Date(`${m}-15T12:00:00Z`).toLocaleDateString(undefined, { month: 'long', year: 'numeric', timeZone: 'UTC' })
