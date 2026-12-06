// 1. Cryptography: what Settings -> Cryptography measures (fipsMode.cryptoStatus),
// Caddy's Go module (fipsGoBinaries.caddyFipsStatus, read-only: systemctl show,
// /proc and the binary's build information), and a live TLS handshake to this
// install's public endpoint offering only X25519MLKEM768.

import { cryptoStatus } from '../../fipsMode.js';
import { caddyFipsStatus } from '../../fipsGoBinaries.js';
import { scannerImageStatus } from '../../imageScan.js';
import { item, notMeasured } from '../item.js';
import { isolation } from '../isolationSource.js';
import { GROUP, probeTlsGroup, publicEndpoint } from '../tlsProbe.js';

function fipsItems(c) {
  const out = [];
  out.push(item({
    id: 'crypto.fips_setting', label: 'FIPS mode setting (APPCRANE_FIPS)', source: 'fipsMode.fipsSetting',
    value: c.mode,
    status: c.mode === 'require' ? 'ok' : c.mode === 'invalid' ? 'attention' : 'info',
    detail: c.modeError || (c.mode === 'require' ? 'AppCrane refuses to start unless the FIPS provider is active and its self-check passes.'
      : c.mode === 'prefer' ? 'AppCrane starts either way and warns when the FIPS provider is not active.'
        : 'FIPS mode is not requested; nothing is checked at startup.'),
  }));
  out.push(item({
    id: 'crypto.fips_active', label: 'FIPS provider active in this process', source: 'crypto.getFips() via fipsMode.cryptoStatus',
    value: c.fipsActive ? 'yes (crypto.getFips() = 1)' : 'no (crypto.getFips() = 0)',
    status: c.fipsActive ? 'ok' : c.mode === 'off' ? 'info' : 'attention',
    detail: c.fipsActive ? null : c.nodeFipsHint,
  }));
  const p = c.fipsProvider || {};
  out.push(item({
    id: 'crypto.node_provider', label: 'Node OpenSSL provider', source: 'fipsProvider.fipsProviderInfo + describeProvider',
    value: `${c.provider}; OpenSSL ${c.openssl}; Node ${c.node}`,
    status: p.buildinfoMismatch || p.outdated ? 'attention' : 'info',
    detail: [
      p.bundled && p.cmvpCertificate ? `The loaded fips.so matches its BUILDINFO, which records CMVP certificate #${p.cmvpCertificate}.` : null,
      c.fipsActive && !p.bundled ? 'The CMVP certificate of the loaded provider is not known here: only AppCrane\'s own build records it.' : null,
      p.buildinfoMismatch ? `${p.loadedFrom} does not match the SHA-256 in its BUILDINFO.` : null,
      p.outdated ? `Installed ${p.version}; this release installs ${p.pinnedVersion}.` : null,
      p.pinnedVersion ? `This release installs OpenSSL FIPS provider ${p.pinnedVersion}${p.pinnedCertificate ? ` (CMVP #${p.pinnedCertificate})` : ''} with scripts/fips-enable.sh.` : null,
    ].filter(Boolean).join(' ') || null,
  }));
  const sc = c.selfCheck || { ok: false, checks: [] };
  const failed = sc.checks.filter((x) => !x.ok).map((x) => x.name);
  out.push(item({
    id: 'crypto.self_check', label: 'Known-answer self-check', source: 'fipsMode.selfCheck',
    value: `${sc.checks.length - failed.length} of ${sc.checks.length} passed (${sc.checks.map((x) => x.name).join(', ')}); MD5 ${sc.md5Available ? 'available' : 'refused'}`,
    status: !sc.ok || (c.fipsActive && sc.md5Available) ? 'attention' : 'ok',
    detail: failed.length ? `Failed: ${failed.join(', ')}.` : c.fipsActive && sc.md5Available ? 'MD5 answers, so the FIPS provider is not the one answering.' : null,
  }));
  const legacyCount = (c.legacy || []).reduce((n, l) => n + (l.count || 0), 0);
  out.push(item({
    id: 'crypto.legacy_algorithms', label: 'Stored secrets on a non-approved algorithm', source: 'fipsMode.cryptoStatus (legacy)',
    value: String(legacyCount), status: legacyCount ? 'attention' : 'ok',
    detail: legacyCount ? c.legacy.map((l) => l.detail).join(' ') : 'No scrypt password hashes and no SHA-1 wrapped database key file.',
  }));
  const sk = c.shortHmacKeys || { count: 0 };
  out.push(item({
    id: 'crypto.short_hmac_keys', label: 'Stored HMAC keys shorter than 112 bits', source: 'fipsShortKeys.shortHmacKeys',
    value: String(sk.count || 0), status: sk.count ? 'attention' : 'ok',
    detail: sk.count ? 'The FIPS provider refuses these keys; rotate them before enabling FIPS mode.' : null,
  }));
  const k = c.kernelFips || { state: 'unknown', detail: '' };
  out.push(item({
    id: 'crypto.host_kernel_flag', label: 'Host kernel FIPS flag', source: 'fipsMode.kernelFips (/proc/sys/crypto/fips_enabled)',
    value: k.state, status: k.state === 'enabled' ? 'ok' : k.state === 'unknown' ? 'not_measured' : 'info',
    detail: `${k.detail}. This reads the flag only; whether the host OS cryptography is validated is the customer's (see Customer responsibility).`,
  }));
  return out;
}

function caddyItem(s) {
  if (!s || !s.found) {
    return notMeasured({ id: 'crypto.caddy', label: 'Caddy TLS cryptographic module', source: 'fipsGoBinaries.caddyFipsStatus', reason: s?.detail ? `${s.detail} on this host` : 'Caddy status could not be read' });
  }
  return item({
    id: 'crypto.caddy', label: 'Caddy TLS cryptographic module', source: 'fipsGoBinaries.caddyFipsStatus',
    value: [s.binary, s.version && `Caddy ${s.version}`, s.goVersion, `GOFIPS140=${s.module || 'not set'}`, `fips140=${s.fips}`, !s.running && 'not running']
      .filter(Boolean).join('; '),
    status: s.ok ? 'ok' : s.validated === false && !s.module ? 'info' : 'attention',
    detail: s.detail,
  });
}

function tlsItem(target, r) {
  const label = `Post-quantum key exchange on the public endpoint (${GROUP} only)`;
  const source = 'attestation/tlsProbe.probeTlsGroup (node:tls, getEphemeralKeyInfo)';
  if (!target.endpoint) return notMeasured({ id: 'crypto.tls_pq', label, source, reason: target.reason });
  if (r.outcome === 'unreachable') return notMeasured({ id: 'crypto.tls_pq', label, source, reason: `${r.target}: ${r.error}` });
  if (r.outcome === 'refused') {
    return item({ id: 'crypto.tls_pq', label, source, status: 'attention', value: `${r.target} refused a handshake offering only ${GROUP}`, detail: r.error });
  }
  const verified = r.authorized ? 'the certificate verified' : `the certificate did not verify (${r.authorizationError || 'unknown reason'})`;
  return item({
    id: 'crypto.tls_pq', label, source,
    value: `${r.target}: negotiated group ${r.group ?? 'not reported by Node'}; ${r.protocol}; ${r.cipher}`,
    status: r.group === GROUP ? 'ok' : r.group ? 'attention' : 'info',
    detail: r.group ? `Node reported the group as ${JSON.stringify({ type: r.group_type, name: r.group })}; ${verified}.`
      : `The handshake completed but Node did not report the group name; ${verified}.`,
  });
}

/** deps: { env, crypto: overrides for cryptoStatus, caddy: () => status, probe: (endpoint) => result } */
export async function cryptoSection(db, deps = {}) {
  const env = deps.env || process.env;
  let c = null;
  let cryptoError = null;
  try {
    c = cryptoStatus(db, { env, gvisor: isolation.runscUnderFips(db), scanner: scannerImageStatus(env), ...(deps.crypto || {}) });
  } catch (e) {
    cryptoError = String(e?.message || e).slice(0, 200);
  }
  const items = c ? fipsItems(c) : [notMeasured({ id: 'crypto.fips_setting', label: 'FIPS mode setting (APPCRANE_FIPS)', source: 'fipsMode.cryptoStatus', reason: `could not be read: ${cryptoError}` })];
  let caddy;
  try { caddy = await (deps.caddy || caddyFipsStatus)(); } catch (e) { caddy = { found: false, detail: String(e?.message || e).slice(0, 200) }; }
  items.push(caddyItem(caddy));
  const target = publicEndpoint(env);
  const r = target.endpoint ? await (deps.probe || probeTlsGroup)(target.endpoint) : null;
  items.push(tlsItem(target, r));
  return items;
}
