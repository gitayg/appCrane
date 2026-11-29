import { useState } from 'react'
import { convertMongo, putMongoEnterprise, type MongoEnterpriseView } from './mongoFips'
import { serverDate } from '../../utils/serverDate'

const dim = { color: 'var(--dim)', fontSize: '.82rem', lineHeight: 1.5 }

/**
 * The MongoDB Enterprise set-up (PUT /api/managed-db/mongo-enterprise): the
 * pinned image AppCrane measures before storing, the subscription
 * confirmation (there is no product key), and the conversion of an existing
 * Community server. Used by the Settings card and, for a platform admin, in
 * the provisioning dialog when a MongoDB database is refused.
 */
export function MongoEnterpriseForm({ view, onChange }: { view: MongoEnterpriseView; onChange: (v: MongoEnterpriseView) => void }) {
  const [image, setImage] = useState(view.image || view.suggested_image)
  const [agree, setAgree] = useState(false)
  const [reference, setReference] = useState(view.licence?.reference || '')
  const [busy, setBusy] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [note, setNote] = useState<string | null>(null)

  async function run(what: string, fn: () => Promise<MongoEnterpriseView>, done: string) {
    setBusy(what); setError(null); setNote(null)
    try {
      onChange(await fn())
      setNote(done)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(null)
    }
  }

  const imageChecked = Boolean(view.image && view.verified && view.verified.image === view.image)
  return (
    <div style={{ display: 'grid', gap: 12 }}>
      <div>
        <label htmlFor="mongo-ent-image" style={{ ...dim, display: 'block', marginBottom: 4 }}>
          1. MongoDB Enterprise image (pinned: a full version tag or a digest)
        </label>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <input id="mongo-ent-image" type="text" value={image} onChange={e => setImage(e.target.value)} style={{ flex: '1 1 320px', fontFamily: 'monospace' }} />
          <button className="btn" disabled={Boolean(busy) || !image.trim() || (imageChecked && image.trim() === view.image)}
            onClick={() => run('image', () => putMongoEnterprise({ image: image.trim() }), 'Image checked and saved.')}>
            {busy === 'image' ? 'Pulling and checking...' : 'Check and save'}
          </button>
        </div>
        <p style={{ ...dim, margin: '4px 0 0' }}>
          {imageChecked
            ? <>Checked: MongoDB {view.verified!.version} Enterprise, {view.verified!.openssl || 'OpenSSL unknown'}, started in FIPS mode ({serverDate(view.verified!.checked_at).toLocaleString()}).</>
            : <>AppCrane pulls the image and checks that it is MongoDB Enterprise {'8.0'} and that mongod starts in FIPS mode before saving it. The official ubi9 images pass; the ubuntu2204 ones have no FIPS provider.</>}
        </p>
      </div>

      <div>
        <div style={{ ...dim, marginBottom: 4 }}>2. MongoDB subscription</div>
        {view.licence ? (
          <p style={{ ...dim, margin: 0 }}>
            Confirmed by {view.licence.by} on {new Date(view.licence.at).toLocaleString()}
            {view.licence.reference ? <> (reference: {view.licence.reference})</> : null}.{' '}
            <button className="btn btn-sm" disabled={Boolean(busy)} onClick={() => run('withdraw', () => putMongoEnterprise({ withdraw: true }), 'Confirmation withdrawn.')}>Withdraw</button>
          </p>
        ) : (
          <>
            <p style={{ ...dim, margin: '0 0 6px' }}>
              MongoDB Enterprise has no product key to enter. MongoDB's free licence covers evaluation and development only;
              anything else needs a subscription (see the <a href={view.licence_url} target="_blank" rel="noreferrer">MongoDB Customer Agreement</a>).
              AppCrane records who confirmed it and when.
            </p>
            <label style={{ display: 'flex', gap: 8, alignItems: 'flex-start', fontSize: '.85rem' }}>
              <input type="checkbox" checked={agree} onChange={e => setAgree(e.target.checked)} />
              <span>{view.statement}</span>
            </label>
            <div style={{ display: 'flex', gap: 8, marginTop: 6, flexWrap: 'wrap' }}>
              <input type="text" value={reference} maxLength={200} onChange={e => setReference(e.target.value)}
                placeholder="Subscription or contract reference (optional)" aria-label="Subscription or contract reference" style={{ flex: '1 1 260px' }} />
              <button className="btn btn-accent" disabled={Boolean(busy) || !agree}
                onClick={() => run('ack', () => putMongoEnterprise({ acknowledge: true, reference: reference.trim() }), 'Subscription confirmed.')}>
                {busy === 'ack' ? 'Saving...' : 'Confirm'}
              </button>
            </div>
          </>
        )}
      </div>

      {view.server_edition === 'community' && (
        <div>
          <div style={{ ...dim, marginBottom: 4 }}>3. The existing MongoDB server</div>
          <p style={{ ...dim, margin: '0 0 6px' }}>
            It holds Community data. Its databases keep working, but no new database is created on it under APPCRANE_FIPS=require.
            Converting restarts it on MongoDB Enterprise in FIPS mode on the same data: every app's MongoDB connection drops while it
            restarts, and a login that asks for SCRAM-SHA-1 stops working (SCRAM-SHA-256, the default, keeps working). If Enterprise
            does not start in FIPS mode, AppCrane starts Community again.
          </p>
          <button className="btn btn-red" disabled={Boolean(busy) || !view.ready}
            title={view.ready ? undefined : 'Check the image and confirm the subscription first'}
            onClick={() => {
              if (!window.confirm('Restart the shared MongoDB server on MongoDB Enterprise in FIPS mode? Every app\'s MongoDB connection drops while it restarts.')) return
              run('convert', convertMongo, 'Converted: the MongoDB server runs Enterprise in FIPS mode.')
            }}>
            {busy === 'convert' ? 'Converting...' : 'Convert to Enterprise'}
          </button>
        </div>
      )}
      {view.server_edition === 'enterprise-fips' && view.server && (
        <p style={{ ...dim, margin: 0 }}>The MongoDB server runs Enterprise in FIPS mode ({view.server.image}) since {new Date(view.server.since).toLocaleString()}.</p>
      )}
      {note && <p className="saved-msg" style={{ margin: 0 }}>{note}</p>}
      {error && <p role="alert" style={{ color: 'var(--red, #c62828)', fontSize: '.85rem', margin: 0 }}>{error}</p>}
    </div>
  )
}
