import { useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { WebhookSecretRotate } from '../appManage/WebhookSecretRotate'
import { TableScroll } from '../TableScroll'

type Check = { name: string; ok: boolean; detail: string }
type Legacy = { id: string; count: number; detail: string }
type Note = { id: string; detail: string }
export type CryptoStatus = {
  mode: 'off' | 'prefer' | 'require' | 'invalid'
  modeError: string | null
  fipsActive: boolean
  provider: string
  fipsProvider?: {
    loadedFrom: string | null
    bundled: boolean
    version: string | null
    cmvpCertificate: string | null
    buildinfoMismatch: boolean
    pinnedVersion: string | null
    pinnedCertificate: string | null
    outdated: boolean
    opensslConf: string | null
  }
  openssl: string
  node: string
  sharedOpenssl: boolean
  nodeFipsHint: string
  hostSetting: string
  kernelFips: { state: 'enabled' | 'disabled' | 'unknown'; detail: string }
  gvisor: { platformDefault: string | null; apps: { slug: string; source: string }[]; error: string | null; note?: string } | null
  scanner: { image: string | null; isDefault: boolean; error: string | null } | null
  warnings: Note[]
  shortHmacKeys?: { count: number; unreadable: number; items: { kind: string; app?: string; env?: string; sink?: string; fix: string }[] }
  outsideThisProcess: (Note & { satisfied?: boolean })[]
  images?: { mode?: string; error?: string; engines: { engine: string; image: string; fips: boolean; refusal?: string | null; warning?: string | null }[]; servers: { engine: string; name: string; image: string | null; fips: boolean }[] } | null
  selfCheck: { ok: boolean; md5Available: boolean; checks: Check[] }
  scryptAvailable: boolean
  mariadbKeyFileKdf: string | null
  legacy: Legacy[]
  documentedExceptions: Note[]
  claimable: boolean
  mongo?: {
    server_edition: 'community' | 'enterprise-fips' | null
    new_databases: string
    refused: boolean
    missing: string[]
    apps_on_community: string[]
    ok: boolean
    error: string | null
  }
}

const dim = { color: 'var(--dim)', fontSize: '.82rem' }

/** The GitHub App row: Settings -> GitHub App's "Send webhook settings to GitHub", which issues a new 32-byte secret. */
function GithubAppWebhookSync({ onDone }: { onDone: () => void }) {
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState('')
  async function sync() {
    if (busy || !confirm('Send webhook settings to the GitHub App?\n\nThis replaces the short GitHub App webhook secret with a new 32-byte one on GitHub and here.')) return
    setBusy(true); setMsg('')
    try { await adminApi.post('/api/github-app/webhook-config', {}); setMsg('Sent to GitHub.'); onDone() } catch (e) { setMsg(String((e as Error)?.message || e)) } finally { setBusy(false) }
  }
  return <><button className="btn btn-xs" disabled={busy} onClick={sync}>Send webhook settings to GitHub</button>{msg && <span> {msg}</span>}</>
}

export function CryptographyCard() {
  const [s, setS] = useState<CryptoStatus | null>(null)
  const [err, setErr] = useState('')
  const reload = () => { adminApi.get<CryptoStatus>('/api/settings/crypto').then(setS).catch(e => setErr(String(e?.message || e))) }
  useEffect(reload, [])
  if (err) return <div className="card"><h3>Cryptography</h3><p style={dim}>{err}</p></div>
  if (!s) return null
  const row = (label: string, value: string, good?: boolean) => (
    <tr>
      <td style={{ ...dim, paddingRight: 14 }}>{label}</td>
      <td style={good === undefined ? undefined : { color: good ? 'var(--green, #2e7d32)' : 'var(--red, #c62828)' }}>{value}</td>
    </tr>
  )
  return (
    <div className="card">
      <h3>Cryptography</h3>
      <p style={{ ...dim, margin: '4px 0 10px' }}>
        FIPS 140-3 mode is set by APPCRANE_FIPS (off, prefer, require) and needs Node running a validated OpenSSL FIPS provider; sudo scripts/fips-enable.sh installs the one AppCrane ships. See docs/FIPS.md.
      </p>
      <TableScroll><table style={{ borderCollapse: 'collapse', marginBottom: 10 }}>
        <tbody>
          {row('APPCRANE_FIPS', s.modeError ? `invalid: ${s.modeError}` : s.mode)}
          {row('FIPS provider active', s.fipsActive ? 'yes' : 'no', s.fipsActive)}
          {row('Provider', s.provider)}
          {s.fipsProvider && row('Provider module', s.fipsProvider.loadedFrom || 'not visible (not loaded, or not Linux)')}
          {s.fipsProvider && row("AppCrane's provider build", s.fipsProvider.buildinfoMismatch ? 'no: fips.so does not match its BUILDINFO' : s.fipsProvider.bundled ? `yes, ${s.fipsProvider.version}${s.fipsProvider.outdated ? ` (this release installs ${s.fipsProvider.pinnedVersion})` : ''}` : 'no', s.fipsProvider.buildinfoMismatch || s.fipsProvider.outdated ? false : s.fipsProvider.bundled ? true : undefined)}
          {s.fipsProvider?.opensslConf && row('OPENSSL_CONF', s.fipsProvider.opensslConf)}
          {row('OpenSSL', s.openssl)}
          {row('Node', s.node)}
          {row('Node OpenSSL', s.sharedOpenssl ? 'system (--shared-openssl)' : 'bundled')}
          {row('Host kernel FIPS', s.kernelFips.state, s.kernelFips.state === 'unknown' ? undefined : s.kernelFips.state === 'enabled')}
          {row('APPCRANE_FIPS_HOST', s.hostSetting)}
          {row('Self-check', s.selfCheck.ok ? 'passed' : 'FAILED', s.selfCheck.ok)}
          {row('MD5 refused', s.selfCheck.md5Available ? 'no' : 'yes', !s.selfCheck.md5Available)}
          {row('MariaDB key file KDF', s.mariadbKeyFileKdf || 'n/a')}
          {s.scanner && row('Image scanner', s.scanner.error ? 'invalid APPCRANE_TRIVY_IMAGE' : `${s.scanner.image}${s.scanner.isDefault ? ' (upstream, no FIPS build)' : ''}`, s.scanner.error || s.scanner.isDefault ? false : undefined)}
          {s.gvisor && row('Apps under gVisor (runsc)', s.gvisor.error ? `unreadable: ${s.gvisor.error}` : `${s.gvisor.apps.length}${s.gvisor.platformDefault === 'runsc' ? ' (platform default is runsc)' : ''}`)}
          {s.mongo && row('Managed MongoDB', s.mongo.error ? `unreadable: ${s.mongo.error}`
            : `server: ${s.mongo.server_edition === 'enterprise-fips' ? 'Enterprise, FIPS mode' : s.mongo.server_edition === 'community' ? 'Community (no FIPS mode)' : 'none yet'}; new databases: ${s.mongo.refused ? 'refused' : s.mongo.new_databases === 'enterprise-fips' ? 'Enterprise, FIPS mode' : 'Community'}`,
          s.mode === 'off' && !s.mongo.error ? undefined : s.mongo.ok)}
        </tbody>
      </table></TableScroll>
      {s.mongo && s.mongo.apps_on_community.length > 0 && s.mode !== 'off' && (
        <p style={dim}>
          On the Community MongoDB server (outside FIPS mode; their data is untouched and they keep working): {s.mongo.apps_on_community.join(', ')}.
          {' '}Convert it under <a href="#mongo-enterprise">MongoDB under FIPS</a> below.
        </p>
      )}
      {s.selfCheck.checks.some(c => !c.ok) && (
        <ul style={dim}>{s.selfCheck.checks.filter(c => !c.ok).map(c => <li key={c.name}>{c.name}: {c.detail}</li>)}</ul>
      )}
      {s.gvisor && s.gvisor.apps.length > 0 && (
        <>
          <h4 style={{ margin: '8px 0 4px' }}>Apps under gVisor: they manage their own cryptography, outside AppCrane's FIPS claim</h4>
          <ul style={{ ...dim, margin: 0 }} data-testid="gvisor-apps">{s.gvisor.apps.map(a => <li key={a.slug}>{a.slug} ({a.source})</li>)}</ul>
        </>
      )}
      <h4 style={{ margin: '8px 0 4px' }}>Warnings</h4>
      {s.warnings.length === 0
        ? <p style={dim}>None.</p>
        : <ul style={{ margin: 0 }}>{s.warnings.map(w => <li key={w.id}>{w.detail}</li>)}</ul>}
      {s.shortHmacKeys && s.shortHmacKeys.count > 0 && (
        <>
          <h4 style={{ margin: '8px 0 4px' }}>Rotate before enabling FIPS (HMAC keys under 14 bytes)</h4>
          <ul style={{ ...dim, margin: 0 }}>{s.shortHmacKeys.items.map((k, i) => (
            <li key={`${k.kind}-${i}`}>{k.kind}{k.app ? ` ${k.app}` : ''}{k.env ? ` (${k.env})` : ''}{k.sink ? ` sink ${k.sink}` : ''}: {k.fix}
              {k.kind === 'app-webhook' && k.app && <> <WebhookSecretRotate slug={k.app} onDone={reload} /></>}
              {k.kind === 'github-app-webhook' && <> <GithubAppWebhookSync onDone={reload} /></>}
            </li>
          ))}</ul>
        </>
      )}
      <h4 style={{ margin: '8px 0 4px' }}>Still on a non-approved algorithm</h4>
      {s.legacy.length === 0
        ? <p style={dim}>Nothing.</p>
        : <ul style={{ margin: 0 }}>{s.legacy.map(l => <li key={l.id}>{l.detail}</li>)}</ul>}
      <h4 style={{ margin: '8px 0 4px' }}>Documented exceptions</h4>
      <ul style={{ ...dim, margin: 0 }}>{s.documentedExceptions.map(x => <li key={x.id}>{x.detail}</li>)}</ul>
      <h4 style={{ margin: '8px 0 4px' }}>Outside this process (check with their own tools)</h4>
      <ul style={{ ...dim, margin: 0 }}>{s.outsideThisProcess.map(x => <li key={x.id}>{x.satisfied ? 'FIPS build: ' : ''}{x.detail}</li>)}</ul>
      {s.images && !s.images.error && (
        <>
          <h4 style={{ margin: '8px 0 4px' }}>Managed database images</h4>
          <ul style={{ ...dim, margin: 0 }}>
            {s.images.engines.map(e => <li key={e.engine}>{e.engine}: {e.image} ({e.fips ? 'FIPS image' : 'not a FIPS image'}){e.refusal ? ` - ${e.refusal}` : e.warning ? ` - ${e.warning}` : ''}</li>)}
            {s.images.servers.filter(v => !v.fips).map(v => <li key={`srv-${v.engine}`}>Running {v.engine} server {v.name} is on {v.image || 'an unknown image'}, not a FIPS image; it stays outside the claim until it is moved.</li>)}
          </ul>
        </>
      )}
      <p style={{ ...dim, marginTop: 10 }}>
        {s.claimable
          ? 'This process runs with a FIPS provider, its self-check passed, nothing is on a legacy algorithm and the scanner is not the upstream image (apps, including those under gVisor, manage their own cryptography and are outside the claim). Whether the provider and the scanner are CMVP-validated modules, and whether Caddy, the database images and the rest of the host are in FIPS mode, is not visible from here.'
          : 'Do not claim FIPS 140-3 mode for this deployment yet.'}
      </p>
    </div>
  )
}
