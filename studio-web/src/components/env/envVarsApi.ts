import { adminApi } from '../../adminApi'
import type { ExternalRefSource } from './externalSecretRef'

export type EnvName = 'production' | 'sandbox'
export type EnvStore = 'secrets_manager'

export interface MaskedEnvVar {
  id?: number
  key: string
  value: string
  length?: number
  preview?: string
  fingerprint?: string
  error?: string
  updated_at?: string
  // The owner marked it "not a secret": value is the value itself.
  not_secret?: boolean
  // Set on a reference: value is `secretsmanager:<NAME>` or a `ref+<store>://` reference, never the secret.
  source?: EnvStore | ExternalRefSource
}

export interface MaskedEnvList {
  env: EnvName
  vars: MaskedEnvVar[]
  warnings?: string[]
  can_reveal?: boolean
  reveal_refusal?: string
}

export interface RevealedEnvVar {
  env: EnvName
  key: string
  value: string
  fingerprint?: string
  updated_at?: string
  source?: EnvStore
}

export interface SecretsProviderStatus {
  active: boolean
  provider: string | null
  region: string | null
  platform_secret_configured: boolean
  app_prefix: string | null
  app_secrets: boolean
}

const base = (slug: string, env: EnvName) =>
  `/api/apps/${encodeURIComponent(slug)}/env/${env}`

// The masked list: no ?reveal, so opening a card decrypts nothing for the
// viewer, writes no env-reveal row and mails nobody.
export const loadMaskedEnv = (slug: string, env: EnvName) =>
  adminApi.get<MaskedEnvList>(base(slug, env))

export const revealEnvVar = (slug: string, env: EnvName, key: string) =>
  adminApi.post<RevealedEnvVar>(`${base(slug, env)}/${encodeURIComponent(key)}/reveal`)

export const setEnvVar = (slug: string, env: EnvName, key: string, value: string, store?: EnvStore) =>
  adminApi.put<{ message?: string }>(base(slug, env), { vars: { [key]: value }, ...(store && { store }) })

/** Show a variable to everyone with access to the app, or make it a secret again. */
export const setNotSecret = (slug: string, env: EnvName, key: string, notSecret: boolean) =>
  adminApi.put<{ not_secret: boolean }>(`${base(slug, env)}/${encodeURIComponent(key)}/not-secret`, { not_secret: notSecret })

export const deleteEnvVar = (slug: string, env: EnvName, key: string) =>
  adminApi.del<{ message?: string; aws_secret_retained?: string }>(`${base(slug, env)}/${encodeURIComponent(key)}`)

// Platform admin only.
export const loadSecretsProviderStatus = () =>
  adminApi.get<SecretsProviderStatus>('/api/settings/secrets-provider')
