// Address services that turn an IP into a host name: 203-0-113-7.sslip.io
// resolves to 203.0.113.7. The installer uses one to try AppCrane without a
// domain (scripts/lib/trial-address.sh). Every host under them belongs to
// someone else, and they are not on the Public Suffix List, so "same
// registrable domain" does not mean "ours" there: no embedding default
// (utils/embed.js), and a same-site request proves nothing (sessionCookie.js).
const SHARED = ['sslip.io', 'nip.io', 'xip.io', 'traefik.me'];

const host = (d) => String(d || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/[/:].*$/, '');

/** True when `domain` (default: this server's) sits under a shared address service. */
export function onSharedDomain(domain = process.env.CRANE_DOMAIN) {
  const h = host(domain);
  return SHARED.some((s) => h === s || h.endsWith(`.${s}`));
}
