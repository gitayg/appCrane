// Managed MongoDB under APPCRANE_FIPS (server/services/fipsMongo.js).
import { adminApi } from '../../adminApi'

export type MongoMissing = 'image' | 'verification' | 'licence' | 'convert'

/** GET /api/managed-db/mongo-fips: any signed-in user. */
export type MongoProvisionView = {
  mode: 'off' | 'prefer' | 'require'
  edition: 'community' | 'enterprise-fips'
  fips: boolean
  missing: MongoMissing[]
  refused: boolean
  warning: string | null
  settings_path: string
  licence_url: string
}

/** GET/PUT /api/managed-db/mongo-enterprise: platform admin. */
export type MongoEnterpriseView = {
  image: string | null
  verified: { image: string; version: string; openssl: string | null; checked_at: string } | null
  licence: { by: string; at: string; reference: string | null } | null
  server: { edition: string; image: string; since: string; by: string } | null
  ready: boolean
  missing: MongoMissing[]
  server_edition: 'community' | 'enterprise-fips' | null
  plan: { mode: string; edition: string; refusal: string | null; warning: string | null; missing: MongoMissing[] }
  statement: string
  suggested_image: string
  licence_url: string
  fips_doc_url: string
  settings_path: string
}

export const MISSING_TEXT: Record<MongoMissing, string> = {
  image: 'No MongoDB Enterprise image is set.',
  verification: 'The MongoDB Enterprise image has not been checked yet.',
  licence: 'Nobody has confirmed the MongoDB subscription that covers MongoDB Enterprise here.',
  convert: 'The existing MongoDB server still runs Community and has to be converted to Enterprise.',
}

export const getMongoProvisionView = () => adminApi.get<MongoProvisionView>('/api/managed-db/mongo-fips')
export const getMongoEnterprise = () => adminApi.get<MongoEnterpriseView>('/api/managed-db/mongo-enterprise')
export const putMongoEnterprise = (body: { image?: string; acknowledge?: boolean; reference?: string; withdraw?: boolean }) =>
  adminApi.put<MongoEnterpriseView>('/api/managed-db/mongo-enterprise', body)
export const convertMongo = () =>
  adminApi.post<MongoEnterpriseView & { message: string }>('/api/managed-db/mongo-enterprise/convert', { confirm: true })
