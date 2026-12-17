import { dirname } from 'path';
import log from '../utils/logger.js';

// Visits on routes that skip forward_auth (headless apps, auth-bypass paths,
// the isolated platform host's machine route, a custom domain without
// custom_domain_auth), counted from a log Caddy writes and AppCrane tails
// (visitLogTail.js). Routes behind forward_auth are still counted at
// /api/identity/verify (envActivity.js noteRequest), with the signed-in user.
//
// Measured against caddy:2 (2.11.9), not assumed:
//   - `log_name <names…>` sends a request's access line ONLY to the loggers it
//     names: a route naming just appcrane_visits left the site's own access
//     log. So a route in a site that already has the redacting access log
//     names both (ACCESS_LOGGER, VISITS_LOGGER).
//   - `no_hostname` keeps the visits logger off the site's hostnames, so only
//     tagged requests reach it. But once a site has a logger, a request that
//     names none and matches no host logger went to Caddy's DEFAULT logger,
//     unfiltered, on stderr (the journal), query string included. A site whose
//     only logger is the visits logger therefore also gets QUIET_LOGGER, bound
//     to its hostnames, writing to `discard`.
//   - A logger name defined in several site blocks is one logger, and the LAST
//     definition wins silently, so every site emits the identical block below.
//   - `log_append` adds the field late, after the handlers ran, so a request
//     whose upstream failed still carries it; `log_append` inside
//     handle_errors marks the same line (SKIP_FIELD), which is how a request
//     answered by Caddy's error routes (the /api/_crashed rewrite that wakes a
//     sleeping env, the crash page, Caddy's own page) is told apart.
//   - The filter's `delete` drops the request (address, headers, URI and its
//     query), the response headers and the sizes: a line is about 180 bytes of
//     level, ts, logger, msg, status and the app id and environment.

export const VISITS_LOGGER = 'appcrane_visits';
export const QUIET_LOGGER = 'appcrane_quiet';
export const ACCESS_LOGGER = 'appcrane_access';
export const ENV_FIELD = 'appcrane_env';
export const SKIP_FIELD = 'appcrane_skip';
const VISITS_LOG_NAME = 'appcrane-visits.log';
const LOG_DIR_DEFAULT = '/var/log/caddy';
const plainAbsolute = (p) => /^(\/[A-Za-z0-9_.-]+)+$/.test(p) && !p.split('/').some(seg => seg === '.' || seg === '..');

// Caddy rolls the file at 10 MiB and keeps one rolled copy, so at most about
// 20 MiB (less, gzipped) are on disk; AppCrane reads it every 30 s and keeps the
// open descriptor across a roll, so it reads what was written before the roll.
export const ROLL_SIZE = '10MiB';

/**
 * CADDY_VISITS_LOG_FILE when it is a plain absolute path, else appcrane-visits.log
 * beside the access log (the directory of a plain CADDY_ACCESS_LOG_FILE, else
 * /var/log/caddy). The value goes into the Caddyfile verbatim, hence the check.
 */
export function visitsLogPath() {
  const p = process.env.CADDY_VISITS_LOG_FILE;
  if (p && plainAbsolute(p)) return p;
  if (p) log.warn(`[caddy] CADDY_VISITS_LOG_FILE is not a plain absolute path, using the access log's directory`);
  const access = process.env.CADDY_ACCESS_LOG_FILE;
  const dir = access && plainAbsolute(access) ? dirname(access) : LOG_DIR_DEFAULT;
  return `${dir}/${VISITS_LOG_NAME}`;
}

/**
 * The loggers a site with tagged routes needs. `quiet`: the site has no other
 * logger bound to its hostnames (see QUIET_LOGGER above). The file is 0644:
 * Caddy writes it as its own user and AppCrane may run as another; a line holds
 * no request detail.
 */
export function visitsLoggers(indent, { quiet }) {
  const i2 = indent + '    ', i3 = i2 + '    ', i4 = i3 + '    ';
  let s = `${indent}# Visits to app routes without AppCrane sign-in (services/caddyVisits.js).\n` +
    `${indent}log ${VISITS_LOGGER} {\n` +
    `${i2}no_hostname\n` +
    `${i2}output file ${visitsLogPath()} {\n` +
    `${i3}mode 0644\n` +
    `${i3}roll_size ${ROLL_SIZE}\n` +
    `${i3}roll_keep 1\n` +
    `${i2}}\n` +
    `${i2}format filter {\n` +
    `${i3}wrap json\n` +
    `${i3}fields {\n` +
    ['request', 'resp_headers', 'user_id', 'bytes_read', 'size', 'duration'].map(f => `${i4}${f} delete\n`).join('') +
    `${i3}}\n` +
    `${i2}}\n` +
    `${indent}}\n`;
  if (quiet) {
    s += `${indent}log ${QUIET_LOGGER} {\n` +
      `${i2}output discard\n` +
      `${indent}}\n`;
  }
  return s;
}

/** The two lines that count a route's requests for one app env. */
export function visitTag(indent, appId, env, { accessLogged }) {
  const names = accessLogged ? `${ACCESS_LOGGER} ${VISITS_LOGGER}` : VISITS_LOGGER;
  return `${indent}log_name ${names}\n` +
    `${indent}log_append ${ENV_FIELD} "${Number(appId)}:${env === 'sandbox' ? 'sandbox' : 'production'}"\n`;
}

/** First line of a handle_errors block on a site with tagged routes. */
export function visitSkip(indent) {
  return `${indent}log_append ${SKIP_FIELD} 1\n`;
}

// Whether the Caddyfile AppCrane generated last carries the visits logger.
// visitLogTail.visitsMeasured() needs this AND a readable file.
let emitted = false;
export function setVisitsEmitted(v) { emitted = !!v; }
export function visitsEmitted() { return emitted; }
