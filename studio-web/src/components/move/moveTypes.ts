// server/services/moveApp: one app as a file, and that file brought in.
export type MoveStatus = 'exporting' | 'uploading' | 'reading' | 'ready' | 'importing' | 'done' | 'failed'

export interface MoveBase<R, D = null> {
  id: string; filename: string; size_bytes: number; status: MoveStatus; step: string | null; error: string | null
  report: R | null; result: D | null; created_at: string; expires_at: string
}

export interface ExportReport { code: string; environments_with_files: string[]; databases: { engine: string; env: string }[]; variables: number; env_files: number; people: number }
export type AppExport = MoveBase<ExportReport>

export interface BringReport {
  name: string; slug: string; slug_taken: boolean; server: string | null; exported_at: string | null
  code: 'repository' | 'image' | 'github' | 'upload'; source: string | null
  files: { bytes: number; environments: string[] }
  databases: { engine: string; env: string }[]; separate_sandbox_db: boolean
  variables: number; env_files: number; people: { total: number; known_here: number }
}
export interface BringResult { slug: string; name: string; code: string; commit: string | null; people: { added: number; missing: string[] } | null; todo: string[] }
export type AppBring = MoveBase<BringReport, BringResult>

const ENGINES: Record<string, string> = { postgres: 'Postgres', mariadb: 'MariaDB', mongo: 'MongoDB', redis: 'Redis' }
export const databasesText = (list: { engine: string; env: string }[]) => list.map(d => `${ENGINES[d.engine] || d.engine} (${d.env})`).join(', ')
export const count = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`
