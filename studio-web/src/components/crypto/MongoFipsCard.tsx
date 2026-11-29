import { useEffect, useState } from 'react'
import { MongoEnterpriseForm } from './MongoEnterpriseForm'
import { MISSING_TEXT, getMongoEnterprise, type MongoEnterpriseView } from './mongoFips'

const dim = { color: 'var(--dim)', fontSize: '.82rem', lineHeight: 1.5 }

/** Settings > Security: MongoDB under FIPS (/api/managed-db/mongo-enterprise). */
export function MongoFipsCard() {
  const [view, setView] = useState<MongoEnterpriseView | null>(null)
  const [err, setErr] = useState('')
  useEffect(() => { getMongoEnterprise().then(setView).catch(e => setErr(String(e?.message || e))) }, [])
  return (
    <div className="card" id="mongo-enterprise">
      <h3>MongoDB under FIPS</h3>
      <p style={{ ...dim, margin: '4px 0 10px' }}>
        MongoDB documents FIPS mode as a MongoDB Enterprise feature, so the default managed MongoDB (Community) cannot run in it.
        With APPCRANE_FIPS=require, AppCrane creates new MongoDB databases only on MongoDB Enterprise in FIPS mode, set up here.
        See docs/FIPS.md and the <a href={view?.fips_doc_url || 'https://www.mongodb.com/docs/manual/tutorial/configure-fips/'} target="_blank" rel="noreferrer">MongoDB FIPS documentation</a>.
      </p>
      {err && <p style={dim}>{err}</p>}
      {view && (
        <>
          <p style={{ ...dim, margin: '0 0 10px' }}>
            APPCRANE_FIPS={view.plan.mode}. New MongoDB databases: {view.plan.refusal ? 'refused' : view.plan.edition === 'enterprise-fips' ? 'MongoDB Enterprise in FIPS mode' : `MongoDB Community${view.plan.warning ? ', with a warning' : ''}`}.
            {view.plan.missing.length > 0 && view.plan.mode !== 'off' && <> Missing: {view.plan.missing.map(m => MISSING_TEXT[m]).join(' ')}</>}
          </p>
          <MongoEnterpriseForm view={view} onChange={setView} />
        </>
      )}
    </div>
  )
}
