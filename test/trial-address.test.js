import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'child_process';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { cleanDomain, envForDomain, ownAddresses, withEnv } from '../cli/address.js';
import { onSharedDomain } from '../server/utils/sharedDomain.js';

// isolation settings are read from the database (sessionCookie.js).
const DATA = mkdtempSync(join(tmpdir(), 'crane-trial-db-'));
process.env.DATA_DIR = DATA;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';
after(() => rmSync(DATA, { recursive: true, force: true }));
(await import('../server/db.js')).initDb();

// Trying AppCrane without a domain: the address the installer picks, what is
// not trusted on it, and moving to a real domain. scripts/lib/trial-address.sh
// runs for real, with `ip` and `curl` replaced.

const LIB = new URL('../scripts/lib/trial-address.sh', import.meta.url).pathname;

function trial({ card = '', cloud = '', set = '' }) {
  const bin = mkdtempSync(join(tmpdir(), 'crane-trial-'));
  try {
    writeFileSync(join(bin, 'ip'), `#!/bin/sh\n[ -n "${card}" ] && echo "1.1.1.1 via 10.0.0.1 dev eth0 src ${card} uid 0"\nexit 0\n`);
    // Only the Google Cloud path answers.
    writeFileSync(join(bin, 'curl'), `#!/bin/sh\ncase "$*" in *computeMetadata*) printf '%s' "${cloud}";; *) exit 7;; esac\n`);
    for (const f of ['ip', 'curl']) chmodSync(join(bin, f), 0o755);
    const r = spawnSync('bash', ['-euo', 'pipefail', '-c', `. "${LIB}"; trial_address && echo "$TRIAL_DOMAIN|$TRIAL_TLS"`],
      { stdio: ['ignore', 'pipe', 'pipe'], env: { HOME: bin, PATH: `${bin}:${process.env.PATH}`, ...(set ? { CRANE_TRIAL_IP: set } : {}) }, encoding: 'utf8' });
    return r.status === 0 ? r.stdout.trim() : `refused: ${r.stderr.trim()}`;
  } finally { rmSync(bin, { recursive: true, force: true }); }
}

test('a public address gets a public certificate, a private one a self-signed one', () => {
  assert.equal(trial({ card: '203.0.113.7' }), '203-0-113-7.sslip.io|');
  assert.equal(trial({ card: '10.128.0.4', cloud: '34.1.2.3' }), '34-1-2-3.sslip.io|', 'cloud metadata');
  assert.equal(trial({ card: '192.168.64.5' }), '192-168-64-5.sslip.io|internal');
  assert.equal(trial({ card: '172.20.0.2', cloud: '<html>not an ip' }), '172-20-0-2.sslip.io|internal');
  assert.equal(trial({ card: '100.64.0.9' }), '100-64-0-9.sslip.io|internal');
  assert.equal(trial({ card: '10.0.0.4', set: '198.51.100.9' }), '198-51-100-9.sslip.io|');
  assert.match(trial({ set: '999.1.1.1' }), /^refused/);
  assert.match(trial({}), /^refused: Could not find/);
});

test('Caddy signs its own certificate only for CRANE_TLS=internal without a given one', () => {
  const src = readFileSync(new URL('../server/services/caddy.js', import.meta.url), 'utf8');
  assert.match(src, /if \(manualTls\)[\s\S]{0,400}else if \(process\.env\.CRANE_TLS === 'internal'\)[\s\S]{0,300}tls internal/);
});

test('other sites on the shared address service are not trusted', async () => {
  const before = process.env.CRANE_DOMAIN;
  const { platformRegistrableDomain } = await import('../server/utils/embed.js');
  const { cookieWriteAllowed } = await import('../server/utils/sessionCookie.js');
  const from = (site) => cookieWriteAllowed({ method: 'POST', headers: { 'sec-fetch-site': site, host: process.env.CRANE_DOMAIN }, get(h) { return this.headers[h.toLowerCase()]; } });
  try {
    process.env.CRANE_DOMAIN = '203-0-113-7.sslip.io';
    assert.ok(onSharedDomain());
    assert.equal(platformRegistrableDomain(), null);
    assert.equal(from('same-site'), false);
    assert.equal(from('same-origin'), true);
    process.env.CRANE_DOMAIN = 'crane.example.com';
    assert.ok(!onSharedDomain() && !onSharedDomain('mysslip.io'));
    assert.equal(platformRegistrableDomain(), 'example.com');
  } finally { if (before === undefined) delete process.env.CRANE_DOMAIN; else process.env.CRANE_DOMAIN = before; }
});

test('crane domain: the name, the .env it writes, and whether DNS points here', () => {
  assert.equal(cleanDomain('https://Crane.Example.com/'), 'crane.example.com');
  for (const bad of ['crane', '203.0.113.7', 'a b.com', 'x.com;rm', '-a.com', 'a.com\nX=1', '']) assert.equal(cleanDomain(bad), null, bad);
  const env = 'PORT=5001\nCRANE_DOMAIN=192-168-64-5.sslip.io\nSMTP_FROM=appcrane@192-168-64-5.sslip.io\nCRANE_TLS=internal\nTLS_CERT_FILE=\nTLS_KEY_FILE=\nENCRYPTION_KEY=$&abc\n';
  assert.equal(envForDomain(env, 'crane.example.com'),
    'PORT=5001\nCRANE_DOMAIN=crane.example.com\nSMTP_FROM=appcrane@crane.example.com\nCRANE_TLS=\nTLS_CERT_FILE=\nTLS_KEY_FILE=\nENCRYPTION_KEY=$&abc\n');
  assert.match(envForDomain(env, 'crane.example.com', { cert: '/c.pem', key: '/k.pem' }), /TLS_CERT_FILE=\/c\.pem\nTLS_KEY_FILE=\/k\.pem\n/);
  assert.match(envForDomain(env.replace('appcrane@192-168-64-5.sslip.io', 'it@acme.test'), 'crane.example.com'), /SMTP_FROM=it@acme\.test/);
  assert.equal(withEnv('A=1', 'B', '2'), 'A=1\nB=2\n');
  const mine = ownAddresses('203-0-113-7.sslip.io', { eth0: [{ family: 'IPv4', address: '10.0.0.4', internal: false }], lo: [{ family: 'IPv4', address: '127.0.0.1', internal: true }] });
  assert.deepEqual([...mine], ['10.0.0.4', '203.0.113.7']);
});
