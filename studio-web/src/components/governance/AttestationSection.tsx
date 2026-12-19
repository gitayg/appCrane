import { useState } from 'react'
import { adminApi, authHeaders } from '../../adminApi'
import { Marker, Section, tableWrap, when, type Level } from './parts'
import type { AttestationItem, AttestationReport, AttestationStatus } from './attestationTypes'
import { sessionFetch } from '../../sessionExpiry'

const LEVEL: Record<AttestationStatus, Level> = { ok: 'ok', attention: 'warn', info: 'none', not_measured: 'unmeasured' }
const LABEL: Record<AttestationStatus, string> = { ok: 'OK', attention: 'Needs attention', info: 'For information', not_measured: 'Not measured' }

function saveJson(r: AttestationReport) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(r, null, 2)], { type: 'application/json' }))
  const a = document.createElement('a')
  a.href = url
  a.download = `attestation-report-${r.generated_at.slice(0, 10)}.json`
  a.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

async function openPrintable() {
  // Opened before the request so the browser does not treat it as an unrequested pop-up.
  const w = window.open('', '_blank')
  try {
    const r = await sessionFetch('/api/attestation/report.html', { headers: authHeaders() })
    if (!r.ok) {
      const body = await r.json().catch(() => ({}))
      throw new Error(body?.error?.message || `HTTP ${r.status}`)
    }
    const url = URL.createObjectURL(new Blob([await r.text()], { type: 'text/html' }))
    if (w) w.location.href = url
    else window.location.href = url
    setTimeout(() => URL.revokeObjectURL(url), 60_000)
  } catch (e) {
    w?.close()
    throw e
  }
}

function Refs({ c }: { c: AttestationItem['controls'] }) {
  return (
    <div style={{ fontSize: '.75rem', color: 'var(--dim)' }}>
      <div>SOC 2 {c.soc2.join(', ')}</div>
      <div>ISO 27001 {c.iso27001.join(', ')}</div>
      <div>800-171 {c.nist171.join(', ')}</div>
    </div>
  )
}

/** Platform admin: a signed report of this install's security configuration as measured now, for the customer's own audit. */
export function AttestationSection() {
  const [r, setR] = useState<AttestationReport | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const fail = (e: unknown) => setError(e instanceof Error ? e.message : String(e))

  const generate = () => {
    setBusy(true)
    adminApi.get<AttestationReport>('/api/attestation/report')
      .then(x => { setR(x); setError('') })
      .catch(fail)
      .finally(() => setBusy(false))
  }

  const actions = (
    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
      <button className="btn" disabled={busy} onClick={generate}>{busy ? 'Measuring...' : r ? 'Measure again' : 'Create report'}</button>
      <button className="btn" disabled={!r} onClick={() => r && saveJson(r)}>Download signed JSON</button>
      <button className="btn" onClick={() => openPrintable().catch(fail)}>Open printable report</button>
    </div>
  )

  return (
    <Section id="attestation" title="Attestation report" actions={actions}>
      <p className="settings-hint" style={{ marginTop: 0 }}>
        Measures this install's security settings now, signs the result and maps each item to SOC 2, ISO 27001 and NIST SP 800-171 controls.
        It is evidence for your own audit, not an audit result. The printable report can be saved as a PDF from the browser.
      </p>
      {error && <p style={{ color: 'var(--red)' }}>{error}</p>}
      {r && (
        <>
          <p style={{ fontWeight: 600, margin: '0 0 4px' }}>{r.statement}</p>
          <p style={{ color: 'var(--dim)', fontSize: '.8rem', margin: '0 0 10px' }}>
            AppCrane {r.appcrane_version} | measured {when(r.generated_at)} | {r.disclaimer}
          </p>
          <div style={{ display: 'flex', gap: 18, flexWrap: 'wrap', marginBottom: 12 }}>
            <span>{r.summary.total} items</span>
            {(Object.keys(LEVEL) as AttestationStatus[]).map(s => <Marker key={s} level={LEVEL[s]}>{LABEL[s]}: {r.summary[s]}</Marker>)}
          </div>
          {r.sections.map(sec => (
            <div key={sec.id} style={{ marginBottom: 14 }}>
              <h3 style={{ margin: '8px 0 6px' }}>{sec.title}</h3>
              <div style={tableWrap}>
                <table>
                  <thead><tr><th style={{ width: '24%' }}>Item</th><th>Measured value</th><th style={{ width: 150 }}>Status</th><th style={{ width: '18%' }}>Controls</th></tr></thead>
                  <tbody>
                    {sec.items.map(i => (
                      <tr key={i.id}>
                        <td style={{ verticalAlign: 'top' }}>{i.label}<div style={{ fontSize: '.75rem', color: 'var(--dim)' }}>{i.source}</div></td>
                        <td style={{ verticalAlign: 'top' }}>
                          {i.value ?? <span style={{ color: 'var(--dim)' }}>none</span>}
                          {i.detail && <div style={{ fontSize: '.8rem', color: 'var(--dim)', marginTop: 2 }}>{i.detail}</div>}
                        </td>
                        <td style={{ verticalAlign: 'top' }}><Marker level={LEVEL[i.status]}>{LABEL[i.status]}</Marker></td>
                        <td style={{ verticalAlign: 'top' }}><Refs c={i.controls} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ))}
          <p style={{ fontSize: '.75rem', color: 'var(--dim)', overflowWrap: 'anywhere' }}>
            Signed {r.signature.algorithm} {r.signature.value}. {r.signature.verify}
          </p>
        </>
      )}
    </Section>
  )
}
