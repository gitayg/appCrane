/**
 * Which OpenSSL FIPS provider this process loaded, and whether it is the one
 * AppCrane ships (scripts/fips-enable.sh installs it under
 * /opt/appcrane/fips/<version>/, with a BUILDINFO written by
 * scripts/fips/build-provider.sh).
 *
 * Node has no API that names the loaded providers. On Linux, the shared
 * object the fips provider was loaded from is in /proc/self/maps; its
 * SHA-256 is compared with the one BUILDINFO recorded at build time.
 */
import { createHash } from 'crypto';
import { readFileSync, statSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';

export const BUNDLED_FIPS_PREFIX = '/opt/appcrane/fips';
const PROVIDER_ENV = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'scripts', 'fips', 'provider.env');

/** The path of the mapped fips.so in /proc/self/maps text, or null. */
export function loadedFipsModule(mapsText) {
  for (const line of String(mapsText || '').split('\n')) {
    const path = line.trim().split(/\s+/).slice(5).join(' ');
    if (path.endsWith('/fips.so')) return path;
  }
  return null;
}

/** KEY=value lines (BUILDINFO, provider.env) as an object. */
export function parseKeyValues(text) {
  const out = {};
  for (const raw of String(text || '').split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq > 0) out[line.slice(0, eq).trim()] = line.slice(eq + 1).trim();
  }
  return out;
}

const hashCache = new Map();
function sha256File(path) {
  const st = statSync(path);
  const key = `${path}:${st.size}:${st.mtimeMs}`;
  if (!hashCache.has(key)) hashCache.set(key, createHash('sha256').update(readFileSync(path)).digest('hex'));
  return hashCache.get(key);
}

function readOr(read, path) {
  try { return read(path); } catch { return null; }
}

/**
 * {
 *   loadedFrom     path of the mapped fips.so, or null (not loaded, or not Linux)
 *   bundled        true when it is AppCrane's build: a BUILDINFO two levels up
 *                  whose fips_so_sha256 matches the file
 *   version, cmvpCertificate   from that BUILDINFO
 *   buildinfoMismatch          BUILDINFO is there but the fips.so hash differs
 *   pinnedVersion, pinnedCertificate   what this release installs (scripts/fips/provider.env)
 *   outdated       bundled, but a different version from the one this release pins
 *   opensslConf    OPENSSL_CONF as this process saw it
 * }
 * `maps`, `read` and `hash` are injectable for tests.
 */
export function fipsProviderInfo({
  env = process.env,
  maps = () => readFileSync('/proc/self/maps', 'utf8'),
  read = (p) => readFileSync(p, 'utf8'),
  hash = sha256File,
  providerEnvPath = PROVIDER_ENV,
} = {}) {
  let mapsText = null;
  try { mapsText = maps(); } catch { mapsText = null; }
  const loadedFrom = loadedFipsModule(mapsText);
  const pinned = parseKeyValues(readOr(read, providerEnvPath));
  const info = {
    loadedFrom,
    mapsReadable: mapsText !== null,
    bundled: false,
    version: null,
    cmvpCertificate: null,
    buildinfoMismatch: false,
    pinnedVersion: pinned.FIPS_PROVIDER_VERSION || null,
    pinnedCertificate: pinned.FIPS_CMVP_CERT || null,
    outdated: false,
    opensslConf: env.OPENSSL_CONF || null,
  };
  if (!loadedFrom) return info;
  const root = dirname(dirname(dirname(loadedFrom)));
  const bi = readOr(read, join(root, 'BUILDINFO'));
  if (bi === null) return info;
  const b = parseKeyValues(bi);
  let actual = null;
  try { actual = hash(loadedFrom); } catch { actual = null; }
  if (!b.fips_so_sha256 || actual !== b.fips_so_sha256) {
    info.buildinfoMismatch = true;
    return info;
  }
  info.bundled = true;
  info.version = b.provider_version || null;
  info.cmvpCertificate = b.cmvp_certificate || null;
  info.outdated = Boolean(info.pinnedVersion && info.version && info.version !== info.pinnedVersion);
  return info;
}

/** One line for the card's Provider row. */
export function describeProvider(fipsActive, info) {
  if (!fipsActive) return 'default (crypto.getFips() = 0)';
  if (info?.bundled) {
    return `OpenSSL FIPS Provider ${info.version}${info.cmvpCertificate ? ` (CMVP #${info.cmvpCertificate})` : ''}, AppCrane's build, loaded from ${info.loadedFrom}`;
  }
  if (info?.loadedFrom) return `fips (crypto.getFips() = 1), loaded from ${info.loadedFrom}; not AppCrane's build, so its version is not known here`;
  return 'fips (crypto.getFips() = 1); the module path is not visible from this process';
}
