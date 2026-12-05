import { serverDate } from '../../utils/serverDate'

export type OwnershipState = 'owned' | 'dormant' | 'orphaned'

export interface ReportOwner {
  id: number
  name: string | null
  email: string | null
  kind: string
  active: boolean
  last_activity_at: string | null
  last_activity_source: 'audit' | 'deploy' | 'granted' | null
  last_sign_in_at: string | null
}

export interface ReportApp {
  id: number
  slug: string
  name: string | null
  state: OwnershipState
  active_owner_count: number
  single_owner: boolean
  last_owner_activity_at: string | null
  idle_since: string | null
  dormant_since: string | null
  last_production_deploy: { id: number; version: string | null; status: string; at: string | null } | null
  owners: ReportOwner[]
}

export interface OwnershipSummary { apps: number; owned: number; dormant: number; orphaned: number; single_owner: number }

export interface OwnershipReportData {
  generated_at: string
  dormant_after_days: number
  summary: OwnershipSummary
  apps: ReportApp[]
}

export const STATE_LABEL: Record<OwnershipState, string> = {
  owned: 'Owned',
  dormant: 'Owners inactive',
  orphaned: 'No owner',
}

export const STATE_COLOR: Record<OwnershipState, string> = {
  owned: 'var(--green)',
  dormant: 'var(--orange)',
  orphaned: 'var(--red)',
}

export const SOURCE_LABEL: Record<string, string> = {
  audit: 'change or agent call',
  deploy: 'deploy',
  granted: 'became owner',
}

export const shortDate = (iso: string | null) => (iso ? iso.slice(0, 10) : '-')

export function daysAgo(iso: string | null, now = Date.now()): string {
  if (!iso) return 'never'
  const d = Math.floor((now - serverDate(iso).getTime()) / 86_400_000)
  return d <= 0 ? 'today' : d === 1 ? '1 day ago' : `${d} days ago`
}
