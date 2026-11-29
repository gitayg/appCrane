import { useEffect, useState } from 'react'
import { MongoEnterpriseForm } from './MongoEnterpriseForm'
import { MISSING_TEXT, getMongoEnterprise, type MongoEnterpriseView, type MongoMissing } from './mongoFips'

/**
 * Shown where a MongoDB database is about to be created (or was refused with
 * FIPS_MONGO_COMMUNITY): why Community is refused under APPCRANE_FIPS, what is
 * missing, and the fix. A platform admin gets the set-up form in place; anyone
 * else is told who can do it and where.
 */
export function MongoFipsNotice({ mode, missing, refused, settingsPath, onReady }: {
  mode: string
  missing: MongoMissing[]
  refused: boolean
  settingsPath: string
  onReady?: () => void
}) {
  const [admin, setAdmin] = useState<MongoEnterpriseView | null>(null)
  const [checked, setChecked] = useState(false)
  useEffect(() => {
    getMongoEnterprise().then(setAdmin).catch(() => setAdmin(null)).finally(() => setChecked(true))
  }, [])

  const tone = refused
    ? { border: '1px solid rgba(239,68,68,.45)', background: 'rgba(239,68,68,.07)' }
    : { border: '1px solid rgba(249,115,22,.4)', background: 'rgba(249,115,22,.08)' }
  return (
    <div role={refused ? 'alert' : 'status'} data-testid="mongo-fips-notice" style={{ ...tone, borderRadius: 6, padding: 12, lineHeight: 1.5, fontSize: '.85rem' }}>
      <div style={{ fontWeight: 600, marginBottom: 4 }}>
        {refused ? 'MongoDB needs MongoDB Enterprise here' : 'This MongoDB database will run outside FIPS mode'}
      </div>
      <p style={{ margin: '0 0 6px' }}>
        This AppCrane runs with APPCRANE_FIPS={mode}. MongoDB Community cannot run in FIPS mode: FIPS mode is a MongoDB Enterprise feature.
        {refused
          ? ' So AppCrane does not create a MongoDB database on Community.'
          : ' Under prefer the database is created on Community with a warning; under require it would be refused.'}
      </p>
      <ul style={{ margin: '0 0 6px', paddingLeft: 18 }}>
        {missing.map(m => <li key={m}>{MISSING_TEXT[m]}</li>)}
      </ul>
      {admin ? (
        <MongoEnterpriseForm view={admin} onChange={(v) => { setAdmin(v); if (v.plan && !v.plan.refusal && !v.plan.warning) onReady?.() }} />
      ) : checked ? (
        <p style={{ margin: 0 }}>
          A platform admin sets this up once under <a href={settingsPath}>Settings, Security, MongoDB under FIPS</a>: the MongoDB
          Enterprise image and a confirmation that the organisation's MongoDB subscription covers it (MongoDB Enterprise has no product
          key). Then create the database again.
        </p>
      ) : null}
    </div>
  )
}
