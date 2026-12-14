// The FIPS half of the host update's Caddy step. scripts/fips-caddy.sh installs
// a Caddy built with the Go Cryptographic Module in place of the apt binary; a
// release that moves its pin reaches a host only when the script runs again, so
// the host update runs it when /usr/bin/caddy is not the pinned build. apt still
// knows the diverted package, and its candidate tells when the pin is behind.

import { fileURLToPath } from 'url';

export const FIPS_CADDY_SCRIPT = fileURLToPath(new URL('../../scripts/fips-caddy.sh', import.meta.url));
const CADDY = '/usr/bin/caddy';
// Both written only by fips-caddy.sh install, both removed by its revert.
const MARKER = '/var/lib/appcrane-fips/caddy.sha256';
const DIVERTED = '/usr/bin/caddy.apt';

const lastLine = (s) => s.trim().split('\n').filter(Boolean).slice(-1)[0] || 'no output';

/** True only when fips-caddy.sh installed this Caddy: its marker and its own diversion. */
export async function isFipsCaddy({ run, exists }) {
  if (!exists(MARKER)) return false;
  return (await run('dpkg-divert', ['--truename', CADDY], { timeout: 10000 })).out.trim() === DIVERTED;
}

// apt (2.12.0-1, 1:2.12.0~beta.1-1) or plain (2.11.9) to {nums, pre}.
function parseVersion(v) {
  let s = String(v).trim().replace(/^\d+:/, '').replace(/^v/, '');
  s = s.replace(/-\d[^-]*$/, '');
  const [base, pre = null] = s.split(/[~-](.*)/s);
  return { nums: base.split('.').map((n) => parseInt(n, 10) || 0), pre };
}

/** <0, 0, >0 as a is older, equal or newer than b; a pre-release is older than its release. */
export function compareCaddyVersions(a, b) {
  const x = parseVersion(a);
  const y = parseVersion(b);
  for (let i = 0; i < Math.max(x.nums.length, y.nums.length); i++) {
    const d = (x.nums[i] || 0) - (y.nums[i] || 0);
    if (d) return d;
  }
  if (x.pre === y.pre) return 0;
  if (x.pre === null) return 1;
  if (y.pre === null) return -1;
  return x.pre.localeCompare(y.pre, undefined, { numeric: true });
}

const upstream = (v) => String(v).replace(/^\d+:/, '').replace(/-\d[^-]*$/, '');

async function aptBehind({ run, refresh, pinned }) {
  await refresh();
  const policy = (await run('apt-cache', ['policy', 'caddy'], { timeout: 30000 })).out;
  const candidate = /Candidate:\s*(\S+)/.exec(policy)?.[1];
  if (!candidate || candidate === '(none)' || compareCaddyVersions(candidate, pinned) <= 0) return null;
  return `FIPS Caddy ${pinned} is pinned; Caddy ${upstream(candidate)} is available from apt: `
    + 'AppCrane needs a new FIPS build (fips-go tag) before this host can move.';
}

const sha256 = async (run) => (await run('sha256sum', [CADDY], { timeout: 30000 })).out.trim().split(/\s+/)[0] || '';

async function installedVersion(run) {
  const v = await run('env', ['GODEBUG=fips140=on', CADDY, 'version'], { timeout: 10000 });
  return /v?(\d+\.\d+\.\d+\S*)/.exec(v.out)?.[1] || 'an unknown version';
}

/** Put the FIPS build pinned in scripts/fips-caddy.sh on this host. Same statuses as the apt path. */
export async function updateFipsCaddy({ run, refresh, root, exists, log }) {
  const script = FIPS_CADDY_SCRIPT;
  if (!exists(script)) return { status: 'skipped', message: `Caddy is the FIPS build, but ${script} is missing, so it was left alone.` };
  const p = await run('bash', [script, 'pinned'], { timeout: 10000 });
  const pinned = /^version=(\S+)$/m.exec(p.out)?.[1];
  const want = /^sha256=([0-9a-f]{64})$/m.exec(p.out)?.[1];
  if (!p.ok || !pinned || !want) return { status: 'failed', message: `The pinned FIPS Caddy could not be read from ${script}: ${lastLine(p.err || p.out)}` };

  const warning = await aptBehind({ run, refresh, pinned });
  const result = (r) => (warning ? { ...r, warning, message: `${r.message} ${warning}` } : r);

  if (await sha256(run) === want) {
    return result({ status: 'current', from: pinned, message: `FIPS Caddy ${pinned} is installed, the build this AppCrane release pins.` });
  }
  const from = await installedVersion(run);
  log.info(`Installing FIPS Caddy ${pinned} in place of ${from}...`);
  const inst = await root('bash', [script, 'install'], { timeout: 600000 });
  if (!inst.ok || await sha256(run) !== want) {
    const active = (await run('systemctl', ['is-active', 'caddy'], { timeout: 10000 })).out.trim() === 'active';
    const why = inst.ok ? 'the binary at /usr/bin/caddy is still not the pinned one' : lastLine(inst.err || inst.out);
    return result({ status: 'failed', from, message: `FIPS Caddy ${pinned} was not installed (${why}); Caddy is `
      + `${active ? 'running' : 'NOT running: run journalctl -u caddy on this server'}.` });
  }
  return result({ status: 'upgraded', from, to: pinned, message: `FIPS Caddy upgraded from ${from} to ${pinned}.` });
}
