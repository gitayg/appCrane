// GET /api/attestation/report (server/services/attestation/report.js).

export type AttestationStatus = 'ok' | 'attention' | 'info' | 'not_measured'

export interface AttestationItem {
  id: string
  label: string
  value: string | null
  status: AttestationStatus
  source: string
  detail: string | null
  controls: { soc2: string[]; iso27001: string[]; nist171: string[] }
}

export interface AttestationGroup {
  id: string
  title: string
  items: AttestationItem[]
}

export interface AttestationReport {
  kind: 'appcrane-attestation-report'
  format_version: number
  generated_at: string
  appcrane_version: string
  install_id: string
  statement: string
  disclaimer: string
  frameworks: Record<string, string>
  summary: { total: number } & Record<AttestationStatus, number>
  sections: AttestationGroup[]
  signature: { algorithm: string; key: string; canonicalization: string; content_sha256: string; value: string; verify: string }
}
