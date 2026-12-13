import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, symlinkSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseUnit, serviceInstall, wrongCheckout, rootOnOthersCheckout } from '../server/services/serviceInstall.js';

// 2026-12-01: `crane` on PATH still pointed into a retired checkout, and
// `crane update` reset that tree to the new release instead of the live one.
// The update now compares its own checkout with what appcrane.service runs.

const FLYBOX = `ExecStart={ path=/root/appCrane/scripts/safe-boot.sh ; argv[]=/root/appCrane/scripts/safe-boot.sh ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }
MainPID=4242
LoadState=loaded
WorkingDirectory=/root/appCrane`;

test('the unit\'s directory and Node come from systemd, the Node from the running server', () => {
  assert.deepEqual(parseUnit(FLYBOX), { dir: '/root/appCrane', exec: '/root/appCrane/scripts/safe-boot.sh', pid: 4242 });
  assert.equal(parseUnit('LoadState=not-found\nWorkingDirectory=\nExecStart=\nMainPID=0'), null);
  assert.deepEqual(parseUnit('ExecStart={ path=/opt/x/scripts/safe-boot.sh ; argv[]=/opt/x/scripts/safe-boot.sh }\nMainPID=0\nLoadState=loaded\nWorkingDirectory=[not set]').dir, '/opt/x');
  const svc = serviceInstall({ show: () => FLYBOX, children: (pid) => (pid === 4242 ? [4300] : []), exe: (pid) => ({ 4242: '/usr/bin/bash', 4300: '/usr/bin/node' })[pid] });
  assert.deepEqual(svc, { dir: '/root/appCrane', node: '/usr/bin/node', safeBoot: true });
  assert.equal(serviceInstall({ show: () => { throw new Error('no systemctl'); } }), null, 'no systemd: nothing to compare');
});

test('an update from any other checkout is refused; the live one, or a symlink to it, goes ahead', () => {
  const root = mkdtempSync(join(tmpdir(), 'crane-checkout-'));
  const live = join(root, 'appCrane'), retired = join(root, 'cloudCrane');
  mkdirSync(live); mkdirSync(retired);
  symlinkSync(live, join(root, 'link'));
  assert.match(wrongCheckout(retired, { dir: live }), /belongs to .*cloudCrane, but appcrane\.service runs .*appCrane\. Nothing was changed/);
  assert.equal(wrongCheckout(live, { dir: live }), null);
  assert.equal(wrongCheckout(join(root, 'link'), { dir: live }), null);
  assert.equal(wrongCheckout(retired, null), null, 'no service: the update runs as before');
});

test('crane update checks the checkout before it fetches, and uses the running server\'s Node', () => {
  const src = readFileSync(new URL('../cli/index.js', import.meta.url), 'utf8');
  const update = src.slice(src.indexOf(".command('update')"), src.indexOf('// ── Caddy'));
  const check = update.indexOf('wrongCheckout(projectDir, svc)');
  assert.ok(check > 0 && check < update.indexOf("execFileSync('git', ['fetch', 'origin']"), 'the check runs before anything changes');
  assert.match(update.slice(check, check + 200), /if \(wrong\) \{ out\.err\(wrong\); process\.exit\(1\); \}/);
  assert.match(update, /const svcNode = svc\?\.node \|\| serviceNode\(\);/);
});

test('root may not update a checkout another user owns; its owner and a root-owned install go ahead', () => {
  assert.match(rootOnOthersCheckout('/home/ubuntu/appCrane', { uid: 0, ownerOf: () => 1000 }), /belongs to another user \(uid 1000\).*Nothing was changed\. Run crane update as that user, without sudo/);
  assert.equal(rootOnOthersCheckout('/home/ubuntu/appCrane', { uid: 1000, ownerOf: () => 1000 }), null);
  assert.equal(rootOnOthersCheckout('/root/appCrane', { uid: 0, ownerOf: () => 0 }), null);
  const src = readFileSync(new URL('../cli/index.js', import.meta.url), 'utf8');
  const update = src.slice(src.indexOf(".command('update')"), src.indexOf('// ── Caddy'));
  const check = update.indexOf('rootOnOthersCheckout(projectDir)');
  assert.ok(check > 0 && check < update.indexOf("execFileSync('git', ['fetch', 'origin']"), 'the check runs before anything changes');
  assert.match(update.slice(check, check + 120), /if \(asRoot\) \{ out\.err\(asRoot\); process\.exit\(1\); \}/);
});
