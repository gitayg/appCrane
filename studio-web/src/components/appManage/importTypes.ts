export type { ManageCtx } from './types'

export interface ImportReport {
  source: 'supabase' | 'anything' | 'postgres' | 'files'
  tables: { name: string; rows: number | null }[]
  users: { table: string; count: number | null } | null
  policies?: { count: number; tables: string[]; text: string }
  storage?: { name: string; files: number }[]
  old_links?: { host: string; count: number }[]
  vector_tables?: string[]
  database_file: string | null
  files: { count: number; bytes: number; csv: number; sample: string[] }
  env_files: string[]
  target: { envs: string[]; shared: boolean; has_data: boolean }
}

export interface DataImport {
  id: string; env: string; filename: string; size_bytes: number
  status: 'reading' | 'ready' | 'importing' | 'done' | 'failed' | 'undone'
  step: string | null; error: string | null; can_undo: boolean
  report: ImportReport | null
  result: {
    tables: { name: string; rows: number }[]
    skipped: { kind: string; name: string; reason: string }[]
    people: string[]
    files: { count: number; bytes: number; path: string } | null
    replaced: boolean
    database?: { env: string; db_name: string; used_by: string[] }
  } | null
}

export interface ImportPeople { total: number; with_access: number; can_grant: string[]; no_account: string[] }
