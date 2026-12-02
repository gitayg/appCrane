/**
 * Which image each managed database engine runs, and what APPCRANE_FIPS says
 * about it.
 *
 *   APPCRANE_FIPS=off      MANAGED_DB_<ENGINE>_IMAGE, else the upstream default
 *                          (postgres:16-alpine, mariadb:11.4, redis:8.10-alpine).
 *   APPCRANE_FIPS=prefer   MANAGED_DB_<ENGINE>_IMAGE, else AppCrane's FIPS image.
 *                          An override that is not an AppCrane FIPS image is
 *                          used, with a warning.
 *   APPCRANE_FIPS=require  as prefer, but a non-FIPS override is refused with
 *                          FIPS_IMAGE_REFUSED.
 *
 * AppCrane's FIPS images (infra/fips/, built by .github/workflows/fips-images.yml)
 * are the official images with OpenSSL 3.5.9 and its FIPS provider (CMVP #5586)
 * resolved ahead of the image's own OpenSSL. An image counts as one of them when
 * its repository is <registry>/appcrane-<engine>-fips, the registry being
 * APPCRANE_FIPS_IMAGE_REGISTRY (a mirror of the same images) or the default
 * below; the tag or digest is not checked. docs/FIPS-IMAGES.md.
 *
 * A server that already exists keeps its non-FIPS image when FIPS is turned on
 * (serverImageFor). Moving Postgres from postgres:16-alpine to the Debian-based
 * FIPS image changes the C library, and with it text collation, so indexes on
 * text built under musl are not valid under glibc. That move is a dump and
 * restore, not a container recreate, so it is never done implicitly.
 */
import { fipsSetting } from './fipsMode.js';
import { AppError } from '../utils/errors.js';
import log from '../utils/logger.js';

export const FIPS_IMAGE_ENGINES = Object.freeze(['postgres', 'mariadb', 'redis']);

export const DEFAULT_FIPS_IMAGE_REGISTRY = 'ghcr.io/gitayg';

/** Tags pushed by fips-images.yml: the server version, then the OpenSSL build. */
// Pinned by digest from the first fips-images.yml run of tag fips-images-v1, so a
// re-pushed tag cannot change what a FIPS server pulls.
export const FIPS_IMAGE_TAGS = Object.freeze({
  postgres: '16.16-openssl3.5.9@sha256:eeaaacfbead0b5c67e4743dec1af8b65a65b45000411e4574b35b6c696348f81',
  mariadb: '11.4.14-openssl3.5.9@sha256:13f7ffcece248a9d9c7e71315b4fe95c268477e95251cfaa068159602f6a5e02',
  redis: '8.10.3-openssl3.5.9@sha256:92962ac1781e4eb68f34923cf120a5194cf1df858e7f2c033f51e48667fc3015',
});

export const UPSTREAM_IMAGES = Object.freeze({
  postgres: 'postgres:16-alpine',
  mariadb: 'mariadb:11.4',
  redis: 'redis:8.10-alpine',
});

const OVERRIDE_ENV = Object.freeze({
  postgres: 'MANAGED_DB_POSTGRES_IMAGE',
  mariadb: 'MANAGED_DB_MARIADB_IMAGE',
  redis: 'MANAGED_DB_REDIS_IMAGE',
});

function assertEngine(engine) {
  if (!FIPS_IMAGE_ENGINES.includes(engine)) throw new Error(`fipsImages: no FIPS image for engine '${engine}'`);
}

export function fipsImageRegistry(env = process.env) {
  return String(env.APPCRANE_FIPS_IMAGE_REGISTRY || '').trim().replace(/\/+$/, '') || DEFAULT_FIPS_IMAGE_REGISTRY;
}

export function fipsImageRepository(engine, env = process.env) {
  assertEngine(engine);
  return `${fipsImageRegistry(env)}/appcrane-${engine}-fips`;
}

export function fipsImageRef(engine, env = process.env) {
  return `${fipsImageRepository(engine, env)}:${FIPS_IMAGE_TAGS[engine]}`;
}

/** The repository part of an image reference: no digest, no tag (a registry port is kept). */
export function imageRepository(image) {
  const noDigest = String(image || '').trim().split('@')[0];
  const slash = noDigest.lastIndexOf('/');
  const colon = noDigest.lastIndexOf(':');
  return colon > slash ? noDigest.slice(0, colon) : noDigest;
}

export function isFipsImage(engine, image, env = process.env) {
  assertEngine(engine);
  if (!image) return false;
  return imageRepository(image) === fipsImageRepository(engine, env);
}

/**
 * What image `engine` gets under the current settings, without throwing.
 * `refusal` is set when APPCRANE_FIPS=require refuses it.
 */
export function describeImage(engine, env = process.env) {
  assertEngine(engine);
  const mode = fipsSetting(env);
  const override = String(env[OVERRIDE_ENV[engine]] || '').trim();
  let image;
  let source;
  if (override) { image = override; source = 'override'; }
  else if (mode === 'off') { image = UPSTREAM_IMAGES[engine]; source = 'upstream'; }
  else { image = fipsImageRef(engine, env); source = 'fips'; }
  const fips = isFipsImage(engine, image, env);
  const why = fips ? null
    : `${OVERRIDE_ENV[engine]}=${image} is not an AppCrane FIPS image (expected ${fipsImageRepository(engine, env)}:<tag>), `
      + 'so its OpenSSL is not known to run the FIPS provider';
  return {
    engine,
    image,
    source,
    fips,
    mode,
    overrideEnv: OVERRIDE_ENV[engine],
    refusal: mode === 'require' && !fips ? why : null,
    warning: mode === 'prefer' && !fips ? why : null,
  };
}

const warned = new Set();

/**
 * The image to create a container from. Throws FIPS_IMAGE_REFUSED under
 * require for a non-FIPS override; logs once per engine and image under prefer.
 */
export function resolveImage(engine, env = process.env) {
  const d = describeImage(engine, env);
  if (d.refusal) {
    throw new AppError(
      `APPCRANE_FIPS=require refuses the managed ${engine} image: ${d.refusal}. `
      + `Unset ${d.overrideEnv} to use ${fipsImageRef(engine, env)}, set it to an image from that repository, `
      + 'or run AppCrane with APPCRANE_FIPS=prefer.',
      409, 'FIPS_IMAGE_REFUSED',
    );
  }
  if (d.warning && !warned.has(`${engine}|${d.image}`)) {
    warned.add(`${engine}|${d.image}`);
    log.warn(`[fips] APPCRANE_FIPS=prefer: the managed ${engine} image runs outside FIPS mode: ${d.warning}.`);
  }
  return d.image;
}

/**
 * The image for a container that is (re)created for a server or instance
 * that already holds data. `recorded` is the image that data was created
 * with (managed_db_servers.image, or the existing container's image), or
 * null for a new one.
 *
 * A recorded non-FIPS image is kept when the resolved one is a FIPS image:
 * FIPS images are applied to new servers only, and an existing one moves by
 * an explicit switch. Under require that recorded image is still kept, not
 * refused, because refusing a recreate would take every app's database down
 * on a routine configuration change; fipsImageReport lists it as non-FIPS.
 * Every other change (a new pin, FIPS image to FIPS image) is today's
 * behaviour: the resolved image.
 */
export function serverImageFor(engine, recorded, env = process.env) {
  const image = resolveImage(engine, env);
  if (!recorded || recorded === image) return { image, kept: false };
  if (isFipsImage(engine, image, env) && !isFipsImage(engine, recorded, env)) {
    const key = `kept|${engine}|${recorded}`;
    if (!warned.has(key)) {
      warned.add(key);
      log.warn(
        `[fips] APPCRANE_FIPS=${fipsSetting(env)}: the existing managed ${engine} data was created with ${recorded}, `
        + `which is not a FIPS image; it keeps that image until it is switched to ${image} explicitly (docs/FIPS-IMAGES.md).`,
      );
    }
    return { image: recorded, kept: true };
  }
  return { image, kept: false };
}

/**
 * For Settings -> Cryptography: each engine's configured image and each
 * running server or instance image, FIPS or not. `servers` is
 * [{ engine, name, image }]. Never throws.
 */
export function fipsImageReport(servers = [], env = process.env) {
  let mode;
  try { mode = fipsSetting(env); } catch (e) { return { error: e.message, engines: [], servers: [] }; }
  return {
    mode,
    registry: fipsImageRegistry(env),
    engines: FIPS_IMAGE_ENGINES.map((engine) => {
      const d = describeImage(engine, env);
      return { engine, image: d.image, source: d.source, fips: d.fips, refusal: d.refusal, warning: d.warning };
    }),
    servers: servers
      .filter((s) => FIPS_IMAGE_ENGINES.includes(s.engine))
      .map((s) => ({ engine: s.engine, name: s.name, image: s.image || null, fips: isFipsImage(s.engine, s.image, env) })),
  };
}
