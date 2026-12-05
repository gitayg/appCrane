// GET /api/governance/overview (server/services/governance/overview.js).

export interface AppRef { slug: string; name: string }

export interface CountRow { key: string; label: string; count: number; apps: AppRef[] }
// pro_required: an AppCrane Pro feature that is not installed; the row has no count then.
export interface ControlRow extends CountRow { of: number; pro_required?: string }

export interface RiskApp extends AppRef {
  score: number
  open_advisories: number
  signals: { key: string; label: string; weight: number }[]
}

export interface Risk {
  apps_total: number
  ai_act: CountRow[]
  data_classification: CountRow[]
  controls: ControlRow[]
  platform: { egress_mode: string | null; image_trust_mode: string; pro_required?: string[] }
  riskiest: RiskApp[]
  apps_with_signals: number
}

export interface ApprovalItem {
  id: number
  app: AppRef | null
  title: string
  detail: string | null
  requested_by: string | null
  created_at: string | null
  age_days: number | null
  due_at?: string | null
  overdue: boolean
  link: string
}

export interface ApprovalKind {
  key: string
  label: string
  count: number
  overdue?: number
  items: ApprovalItem[]
  link: string | null
}

export interface Approvals { total: number; oldest_age_days: number | null; kinds: ApprovalKind[] }

export interface EnvScan {
  env: string
  apps_with_findings: number
  findings: number
  advisories: number
  fixable: number
  no_fix: number
  errors: number
  skipped: number
  apps: (AppRef & { findings: number; scanned_at: string | null })[]
}

export interface PatchRun {
  kind: 'dependency' | 'runtime'
  id: number
  status: string
  app: AppRef
  subject: string
  advisory: string
  from_version: string | null
  to_version: string | null
  reason: string | null
  started_at: string | null
  finished_at: string | null
  link: string
}

export interface Patch {
  severity: null
  severity_note: string
  scans: { by_env: EnvScan[]; never_scanned: number; never_scanned_apps: AppRef[] }
  open_advisories: {
    count: number
    apps: number
    oldest: { app: AppRef; advisory: string; package: string; ecosystem: string; first_seen: string | null; age_days: number | null }[]
  }
  runs: { counts: Record<string, { dependency: number; runtime: number; total: number }>; recent: PatchRun[] }
}

export interface Change {
  time: string
  source: 'release' | 'audit'
  source_id: number
  category: string
  app: AppRef | null
  action: string
  audit_action?: string
  actor: { name: string | null; kind: string | null } | null
  outcome: string | null
  detail: string | null
}

export interface Changes {
  total: number
  shown: number
  truncated: boolean
  by_category: { key: string; label: string; count: number }[]
  shown_by_actor: { human: number; agent: number; automatic: number }
  distinct_actors_shown: number
  rows: Change[]
}

export interface Integrity {
  status: 'verified' | 'problems' | 'not_verified'
  last_verified_at: string | null
  last_verified_age_days: number | null
  checked: number
  problems: number
  unsealed: number
  link: string
}

export interface Ownership { apps: number; owned: number; dormant: number; orphaned: number; single_owner: number; link: string }

export interface Overview {
  generated_at: string
  window: { days: number; from: string; to: string }
  risk: Risk
  approvals: Approvals
  patch: Patch
  production_changes: Changes
  audit_integrity: Integrity
  ownership: Ownership
}

export const appHref = (slug: string, tab = 'overview') => `/app?slug=${encodeURIComponent(slug)}&tab=${tab}`
