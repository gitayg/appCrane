import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { restartService } from '../cli/restartService.js';

// apphub, 2026-12-06: `node cli/index.js update` run as ubuntu (not root, with
// passwordless sudo) ended in "Failed to restart appcrane.service: Interactive
// authentication required." and the hint "Try manually: systemctl restart
// appcrane", which fails the same way. Running the whole update under sudo
// leaves root-owned files in the checkout, so only the restart may use sudo.

function stubs({ systemctlOk, sudoOk }) {
  const dir = mkdtempSync(join(tmpdir(), 'crane-restart-'));
  const calls = join(dir, 'calls.log');
  writeFileSync(join(dir, 'systemctl'), `#!/bin/sh
echo "systemctl $*" >> "${calls}"
${systemctlOk ? 'exit 0' : `echo "Failed to restart $2.service: Interactive authentication required." >&2
echo "See system logs and 'systemctl status $2.service' for details." >&2
exit 1`}
`, { mode: 0o755 });
  writeFileSync(join(dir, 'sudo'), `#!/bin/sh
echo "sudo $*" >> "${calls}"
${sudoOk ? 'if [ "$*" = "-n systemctl restart appcrane" ]; then exit 0; fi' : ''}
echo "sudo: a password is required" >&2
exit 1
`, { mode: 0o755 });
  const lines = [];
  const log = { ok: (m) => lines.push(['ok', m]), warn: (m) => lines.push(['warn', m]), dim: (m) => lines.push(['dim', m]) };
  return {
    env: { ...process.env, PATH: `${dir}:/usr/bin:/bin` },
    log, lines,
    calls: () => (existsSync(calls) ? readFileSync(calls, 'utf8').trim().split('\n') : []),
  };
}

test('not root: a refused systemctl restart is retried with sudo -n, and that counts as restarted', () => {
  const s = stubs({ systemctlOk: false, sudoOk: true });
  const ok = restartService('appcrane', { log: s.log, version: '9.9.9', env: s.env, isRoot: false });
  assert.deepEqual(s.calls(), ['systemctl restart appcrane', 'sudo -n systemctl restart appcrane']);
  assert.equal(ok, true);
  assert.equal(s.lines.at(-1)[0], 'ok');
  assert.match(s.lines.at(-1)[1], /^AppCrane v9\.9\.9 restarted/);
});

test('not root and sudo needs a password: the hint is the sudo command, not the one that just failed', () => {
  const s = stubs({ systemctlOk: false, sudoOk: false });
  const ok = restartService('appcrane', { log: s.log, version: '9.9.9', env: s.env, isRoot: false });
  assert.equal(ok, false);
  const printed = s.lines.map(([, m]) => m).join('\n');
  assert.match(printed, /Interactive authentication required/);
  assert.match(printed, /Run it yourself: sudo systemctl restart appcrane/);
  assert.doesNotMatch(printed, /Try manually: systemctl/);
});

test('root: one systemctl restart and no sudo, as before', () => {
  const failed = stubs({ systemctlOk: false, sudoOk: true });
  assert.equal(restartService('appcrane', { log: failed.log, version: '9.9.9', env: failed.env, isRoot: true }), false);
  assert.deepEqual(failed.calls(), ['systemctl restart appcrane']);
  assert.deepEqual(failed.lines.at(-1), ['dim', 'Try manually: systemctl restart appcrane']);

  const fine = stubs({ systemctlOk: true, sudoOk: true });
  assert.equal(restartService('appcrane', { log: fine.log, version: '9.9.9', env: fine.env, isRoot: true }), true);
  assert.deepEqual(fine.calls(), ['systemctl restart appcrane']);
});

test('not root but systemctl allowed (polkit rule): no sudo', () => {
  const s = stubs({ systemctlOk: true, sudoOk: true });
  assert.equal(restartService('appcrane', { log: s.log, version: '9.9.9', env: s.env, isRoot: false }), true);
  assert.deepEqual(s.calls(), ['systemctl restart appcrane']);
});

test('crane update restarts through restartService', () => {
  const src = readFileSync(new URL('../cli/index.js', import.meta.url), 'utf8');
  const update = src.slice(src.indexOf(".command('update')"), src.indexOf('// ── Caddy'));
  assert.match(update, /restartService\('appcrane', \{ log: out, version: toVersion \}\)/);
  assert.doesNotMatch(update, /execFileSync\('systemctl'/);
});
