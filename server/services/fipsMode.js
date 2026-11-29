/**
 * FIPS 140-3 mode: what this Node's OpenSSL is doing, what APPCRANE_FIPS asks
 * for, and what is still on a non-approved algorithm. docs/FIPS.md is the
 * deployer's side.
 *
 *   APPCRANE_FIPS=off      (default) nothing is checked.
 *   APPCRANE_FIPS=prefer   start either way; warn when the FIPS provider is not
 *                          active or the self-check fails.
 *   APPCRANE_FIPS=require  refuse to start unless crypto.getFips() is 1 AND the
 *                          self-check passes (MD5 refused, the approved
 *                          algorithms AppCrane uses answer their known vectors).
 *
 *   APPCRANE_FIPS_HOST=report  (default) the kernel FIPS flag is read and
 *                              shown, and under prefer/require a host that is
 *                              not in FIPS mode is a warning.
 *   APPCRANE_FIPS_HOST=require refuse to start unless the kernel FIPS flag
 *                              (/proc/sys/crypto/fips_enabled) reads 1.
 *
 * Node has no API that names the loaded OpenSSL providers. getFips() says
 * whether one is active; fipsProvider.js finds the fips.so it was loaded from
 * (/proc/self/maps) and whether it is AppCrane's build.
 */
import crypto from 'crypto';
import { readFileSync } from 'fs';
import { parsePasswordHash, PBKDF2_SCHEME, scryptAvailable } from './encryption.js';
import { keyFileUsesLegacyKdf, keyFileKdf } from './managedDbEncryption.js';
import { fipsProviderInfo, describeProvider } from './fipsProvider.js';
import { shortHmacKeys } from './fipsShortKeys.js';

export const FIPS_MODES = Object.freeze(['off', 'prefer', 'require']);

export function fipsSetting(env = process.env) {
  const v = String(env.APPCRANE_FIPS ?? 'off').trim().toLowerCase() || 'off';
  if (!FIPS_MODES.includes(v)) throw new Error(`APPCRANE_FIPS must be one of ${FIPS_MODES.join(', ')}, not ${JSON.stringify(v)}`);
  return v;
}

export const FIPS_HOST_MODES = Object.freeze(['report', 'require']);

export function fipsHostSetting(env = process.env) {
  const v = String(env.APPCRANE_FIPS_HOST ?? 'report').trim().toLowerCase() || 'report';
  if (!FIPS_HOST_MODES.includes(v)) throw new Error(`APPCRANE_FIPS_HOST must be one of ${FIPS_HOST_MODES.join(', ')}, not ${JSON.stringify(v)}`);
  return v;
}

export const KERNEL_FIPS_PATH = '/proc/sys/crypto/fips_enabled';

/**
 * The host kernel's FIPS flag: 'enabled' (1), 'disabled' (0), or 'unknown'
 * (the file is absent, as on macOS or a kernel without FIPS support, or it
 * holds something else). `read` is injectable for tests.
 */
export function kernelFips({ read = () => readFileSync(KERNEL_FIPS_PATH, 'utf8') } = {}) {
  let raw;
  try {
    raw = read();
  } catch (e) {
    return {
      state: 'unknown',
      detail: e?.code === 'ENOENT'
        ? `${KERNEL_FIPS_PATH} does not exist (not Linux, or a kernel without FIPS support)`
        : `${KERNEL_FIPS_PATH} could not be read: ${String(e?.code || e?.message || e).slice(0, 120)}`,
    };
  }
  const v = String(raw).trim();
  if (v === '1') return { state: 'enabled', detail: `${KERNEL_FIPS_PATH} is 1` };
  if (v === '0') return { state: 'disabled', detail: `${KERNEL_FIPS_PATH} is 0: the host kernel is not in FIPS mode` };
  return { state: 'unknown', detail: `${KERNEL_FIPS_PATH} holds ${JSON.stringify(v.slice(0, 20))}, not 0 or 1` };
}

/** True when this Node links the system OpenSSL (built --shared-openssl) rather than its bundled copy. */
export function isSharedOpenssl(config = process.config) {
  const v = config?.variables?.node_shared_openssl;
  return v === true || v === 'true';
}

/** How to put this kind of Node into FIPS mode. The two kinds need opposite things. */
export function nodeFipsHint(sharedOpenssl) {
  return sharedOpenssl
    ? 'this Node uses the system OpenSSL (built --shared-openssl). On RHEL or UBI nodejs, FIPS mode follows the host:'
      + ' enable it on the host (fips=1 on the kernel command line, for example fips-mode-setup --enable) and do NOT'
      + ' pass --enable-fips or --force-fips, which that build rejects at startup. On another distribution\'s shared'
      + ' build, activate the fips provider in the system OpenSSL configuration'
    : 'this Node bundles its own OpenSSL. Run sudo scripts/fips-enable.sh, which installs the OpenSSL FIPS provider'
      + ' AppCrane ships, runs openssl fipsinstall on this machine and sets OPENSSL_CONF for the service. By hand: set'
      + ' OPENSSL_CONF to a configuration that includes the `openssl fipsinstall` output and activates the fips provider'
      + ' (OPENSSL_MODULES, or `module =`, naming the validated fips.so) and set default_properties = fips=yes';
}

// Published vectors: FIPS 180-2 "abc"; RFC 4231 test case 1 (a 20-byte key: the
// provider under fipsinstall -pedantic refuses HMAC keys under 112 bits on Node
// 24, so test case 2's 4-byte "Jefe" fails there); RFC 7914 section
// 11 (PBKDF2-HMAC-SHA256, c=1); GCM spec test case 14 (AES-256, zero key/IV).
const KAT = {
  sha256: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
  hmac: 'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7',
  pbkdf2: '55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783',
  gcmCt: 'cea7403d4d606b6e074ec5d3baf39d18',
  gcmTag: 'd0d1c8a799996bf0265b98b5d48ab919',
};

function attempt(name, fn) {
  try {
    const ok = fn() === true;
    return { name, ok, detail: ok ? 'ok' : 'wrong output' };
  } catch (e) {
    return { name, ok: false, detail: String(e?.code || e?.message || e).slice(0, 160) };
  }
}

/**
 * { ok, md5Available, checks }. `ok` means every approved algorithm worked;
 * whether MD5 being available is a failure is the caller's (require mode's)
 * decision. `c` is injectable for tests.
 */
export function selfCheck(c = crypto) {
  const checks = [
    attempt('sha256', () => c.createHash('sha256').update('abc').digest('hex') === KAT.sha256),
    attempt('hmac-sha256', () => c.createHmac('sha256', Buffer.alloc(20, 0x0b)).update('Hi There').digest('hex') === KAT.hmac),
    attempt('pbkdf2-hmac-sha256', () => c.pbkdf2Sync('passwd', 'salt', 1, 64, 'sha256').toString('hex') === KAT.pbkdf2),
    attempt('aes-256-gcm', () => {
      const e = c.createCipheriv('aes-256-gcm', Buffer.alloc(32), Buffer.alloc(12));
      const ct = Buffer.concat([e.update(Buffer.alloc(16)), e.final()]);
      const tag = e.getAuthTag();
      if (ct.toString('hex') !== KAT.gcmCt || tag.toString('hex') !== KAT.gcmTag) return false;
      const d = c.createDecipheriv('aes-256-gcm', Buffer.alloc(32), Buffer.alloc(12), { authTagLength: 16 });
      const bad = Buffer.from(tag);
      bad[0] ^= 1;
      d.setAuthTag(bad);
      d.update(ct);
      try { d.final(); return false; } catch { return true; }
    }),
    attempt('csprng', () => c.randomBytes(32).length === 32),
  ];
  let md5Available;
  try {
    c.createHash('md5').update('x').digest();
    md5Available = true;
  } catch {
    md5Available = false;
  }
  return { ok: checks.every((x) => x.ok), md5Available, checks };
}

/**
 * Call once at startup, before anything else touches crypto. Throws in
 * `require` mode when the process is not in FIPS mode, and with
 * APPCRANE_FIPS_HOST=require when the kernel FIPS flag is not 1; returns the
 * result otherwise. `getFips`, `check`, `kernel` and `sharedOpenssl` are
 * injectable for tests.
 */
export function enforceFipsAtStartup({
  env = process.env, getFips = () => crypto.getFips(), check = () => selfCheck(), log = console,
  kernel = () => kernelFips(), sharedOpenssl = isSharedOpenssl(), provider = () => fipsProviderInfo({ env }),
} = {}) {
  const mode = fipsSetting(env);
  const host = fipsHostSetting(env);
  if (mode === 'off' && host === 'report') return { mode, host, fipsActive: getFips() === 1, checked: false };
  const k = kernel();
  if (host === 'require' && k.state !== 'enabled') {
    throw Object.assign(new Error(`APPCRANE_FIPS_HOST=require: refusing to start. The host kernel is not in FIPS mode (${k.detail}).`), { code: 'FIPS_HOST_REQUIRED' });
  }
  const hostProblems = k.state === 'enabled' ? [] : [`host kernel FIPS mode is ${k.state} (${k.detail}); a FIPS 140-3 claim for this deployment needs the host in FIPS mode`];
  if (mode === 'off') return { mode, host, fipsActive: getFips() === 1, checked: false, kernel: k };
  const fipsActive = getFips() === 1;
  const sc = check();
  const problems = [];
  if (!fipsActive) problems.push(`crypto.getFips() is ${getFips()}, not 1 (Node is not running with a FIPS provider: ${nodeFipsHint(sharedOpenssl)})`);
  if (sc.md5Available) problems.push('MD5 is available, so the FIPS provider is not the one answering');
  for (const x of sc.checks) if (!x.ok) problems.push(`self-check ${x.name} failed: ${x.detail}`);
  const pi = provider();
  if (pi.buildinfoMismatch) problems.push(`${pi.loadedFrom} does not match the SHA-256 in its BUILDINFO, so it is not the provider AppCrane built; run sudo scripts/fips-enable.sh`);
  if (problems.length && mode === 'require') {
    throw Object.assign(new Error(`APPCRANE_FIPS=require: refusing to start. ${problems.join('; ')}`), { code: 'FIPS_REQUIRED' });
  }
  for (const p of problems) log.warn(`[fips] APPCRANE_FIPS=prefer: ${p}`);
  for (const p of hostProblems) log.warn(`[fips] APPCRANE_FIPS=${mode}: ${p}`);
  if (pi.outdated) log.warn(`[fips] installed FIPS provider is ${pi.version}; this release installs ${pi.pinnedVersion}. Run sudo scripts/fips-enable.sh to move to it.`);
  if (fipsActive) log.info?.(`[fips] ${describeProvider(true, pi)}`);
  return { mode, host, fipsActive, checked: true, problems, hostProblems, kernel: k, selfCheck: sc, provider: pi };
}

/** Users whose stored password is not PBKDF2 (scrypt, or not parseable). */
export function legacyPasswordCount(db) {
  const rows = db.prepare('SELECT password_hash FROM users WHERE password_hash IS NOT NULL').all();
  let scrypt = 0;
  let unreadable = 0;
  for (const r of rows) {
    const p = parsePasswordHash(r.password_hash);
    if (!p) unreadable++;
    else if (p.scheme !== PBKDF2_SCHEME) scrypt++;
  }
  return { scrypt, unreadable };
}

// Components AppCrane runs or depends on whose cryptography this process
// cannot see or change. docs/FIPS.md ("What the deployer must provide").
const OUTSIDE_THIS_PROCESS = Object.freeze([
  { id: 'caddy', detail: 'Caddy terminates TLS for every app. It needs a build with a validated Go cryptographic module (GOFIPS140, or a vendor FIPS build).' },
  { id: 'host', detail: 'The host OS, kernel and SSH. The kernel flag above is the only part visible from here.' },
  { id: 'docker', detail: 'Docker CE and containerd have no FIPS build, and image pulls (registry TLS) go through them.' },
  { id: 'gvisor', detail: 'gVisor (runsc) has no FIPS build and hides the kernel FIPS flag from the sandbox. Under APPCRANE_FIPS=require, a start that needs runsc is refused.' },
  { id: 'trivy', detail: 'The image scanner (Trivy) has no upstream FIPS build. APPCRANE_TRIVY_IMAGE selects a FIPS build.' },
  { id: 'claude-code', detail: 'The Claude Code CLI in the coder image is a native binary that does not use the image\'s Node at runtime, so a FIPS Node there does not put its TLS through a FIPS provider. Its TLS library is not documented.' },
  { id: 'mongo', detail: 'MongoDB Community cannot run in FIPS mode; FIPS mode is a MongoDB Enterprise feature.' },
  { id: 'images', detail: 'The managed database images and the coder image need their own OpenSSL in FIPS mode.' },
]);

/** Everything the Settings "Cryptography" card and Job Health show. Never a key, hash or secret. */
export function cryptoStatus(db, {
  env = process.env, getFips = () => crypto.getFips(), check = () => selfCheck(), kernel = () => kernelFips(),
  sharedOpenssl = isSharedOpenssl(), gvisor = null, scanner = null, provider = () => fipsProviderInfo({ env }),
  shortKeys = () => shortHmacKeys(db), caddy = null, images = null,
} = {}) {
  let mode;
  let modeError = null;
  try { mode = fipsSetting(env); } catch (e) { mode = 'invalid'; modeError = e.message; }
  let hostSetting;
  try { hostSetting = fipsHostSetting(env); } catch (e) { hostSetting = `invalid (${e.message})`; }
  const k = kernel();
  const fipsActive = getFips() === 1;
  const sc = check();
  const pw = legacyPasswordCount(db);
  const scryptOk = scryptAvailable();
  let mariadbLegacy = null;
  let kdf = null;
  try {
    mariadbLegacy = keyFileUsesLegacyKdf(db) ? 1 : 0;
    kdf = keyFileKdf(env).name;
  } catch (e) {
    kdf = `invalid (${e.message})`;
  }
  const legacy = [];
  if (pw.scrypt) {
    legacy.push({
      id: 'password-scrypt',
      count: pw.scrypt,
      detail: scryptOk
        ? `${pw.scrypt} user password(s) still scrypt; each is re-hashed to PBKDF2-HMAC-SHA256 at that user's next password sign-in.`
        : `${pw.scrypt} user password(s) are scrypt and this process cannot compute scrypt; those users must have their password reset.`,
    });
  }
  if (pw.unreadable) legacy.push({ id: 'password-unreadable', count: pw.unreadable, detail: `${pw.unreadable} stored password(s) are in no known format; those users cannot sign in with a password.` });
  if (mariadbLegacy) {
    legacy.push({
      id: 'mariadb-keyfile-sha1',
      count: 1,
      detail: 'The managed MariaDB key file is wrapped with EVP_BytesToKey/SHA-1 (the only derivation MariaDB before 12.0 accepts). Set APPCRANE_TDE_KDF=pbkdf2-sha256 with a MariaDB 12.x image.',
    });
  }
  const pi = provider();
  const warnings = [];
  if (pi.buildinfoMismatch) warnings.push({ id: 'provider-modified', detail: `${pi.loadedFrom} does not match the SHA-256 recorded in its BUILDINFO: it is not the provider AppCrane built. Run sudo scripts/fips-enable.sh.` });
  if (pi.outdated) warnings.push({ id: 'provider-outdated', detail: `The installed FIPS provider is ${pi.version}; this release installs ${pi.pinnedVersion} (CMVP #${pi.pinnedCertificate}). Run sudo scripts/fips-enable.sh to move to it.` });
  if (k.state !== 'enabled') warnings.push({ id: 'host-kernel', detail: `Host kernel FIPS mode is ${k.state}: ${k.detail}.` });
  if (!fipsActive) warnings.push({ id: 'node-provider', detail: `The FIPS provider is not active: ${nodeFipsHint(sharedOpenssl)}.` });
  const gvisorApps = gvisor?.apps || [];
  if (gvisor?.platformDefault === 'runsc' || gvisorApps.length) {
    const names = gvisorApps.map((a) => a.slug).join(', ');
    warnings.push({
      id: 'gvisor',
      detail: `${gvisor.platformDefault === 'runsc' ? 'The platform default runtime is gVisor (runsc)' : 'Some apps run under gVisor (runsc)'}`
        + `${names ? `: ${names}` : ''}. gVisor has no FIPS 140-3 validated module, and its sandbox has no`
        + ' /proc/sys/crypto/fips_enabled, so OpenSSL inside those containers does not enter approved mode.'
        + ` ${mode === 'require' ? 'Under APPCRANE_FIPS=require those starts are refused.' : 'Under APPCRANE_FIPS=require those starts would be refused.'}`,
    });
  }
  const sk = shortKeys();
  if (sk.count) warnings.push({ id: 'short-hmac-keys', detail: `Rotate before enabling FIPS: ${sk.count} stored HMAC key(s) are shorter than 14 bytes, which the FIPS provider refuses (FIPS 140-3 requires at least 112 bits). They keep working outside FIPS.` });
  if (gvisor?.error) warnings.push({ id: 'gvisor-unreadable', detail: `The runtime policy could not be read: ${gvisor.error}` });
  if (scanner?.error) warnings.push({ id: 'scanner-image', detail: scanner.error });
  else if (scanner?.isDefault) {
    warnings.push({
      id: 'scanner-image',
      detail: `The image scanner is the upstream ${scanner.image}, which has no FIPS build. Set APPCRANE_TRIVY_IMAGE to a FIPS build of Trivy (a vendor build, or one built with GOFIPS140).`,
    });
  }
  return {
    mode,
    modeError,
    hostSetting,
    kernelFips: k,
    fipsActive,
    provider: describeProvider(fipsActive, pi),
    fipsProvider: pi,
    openssl: process.versions.openssl,
    node: process.version,
    sharedOpenssl,
    nodeFipsHint: nodeFipsHint(sharedOpenssl),
    gvisor: gvisor ? { platformDefault: gvisor.platformDefault || null, apps: gvisorApps, error: gvisor.error || null } : null,
    scanner: scanner ? { image: scanner.image || null, isDefault: Boolean(scanner.isDefault), error: scanner.error || null } : null,
    warnings,
    shortHmacKeys: sk,
    selfCheck: sc,
    scryptAvailable: scryptOk,
    mariadbKeyFileKdf: kdf,
    legacy,
    documentedExceptions: [
      { id: 'pki-sha1-key-id', detail: 'dbPki.js: SHA-1 of the public key as the X.509 subject/authority key identifier (RFC 5280 4.2.1.2 method 1). An identifier, not a security function.' },
    ],
    caddy,
    images,
    outsideThisProcess: OUTSIDE_THIS_PROCESS.map((x) => (x.id === 'caddy' && caddy?.ok ? { ...x, satisfied: true, detail: caddy.detail } : x)),
    claimable: fipsActive && sc.ok && !sc.md5Available && legacy.length === 0
      && k.state !== 'disabled' && !warnings.some((w) => ['gvisor', 'gvisor-unreadable', 'scanner-image', 'provider-modified'].includes(w.id)),
  };
}
