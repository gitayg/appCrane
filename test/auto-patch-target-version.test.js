import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// tiny-barons, 2026-12-14: auto-patch moved nanoid 3.3.12 to 3.3.18, and the
// sandbox scan afterwards still listed GHSA-28wg on nanoid 5.1.11, a copy its
// server package declares and the run never touched. The check counted that
// copy and reverted a correct fix. Only the copy the run moved counts, plus
// any vulnerable copy the scan before the fix did not have.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-target-version-'));
const { compareSandboxScans } = await import('../server/services/releaseCheck.js');

const ADV = 'GHSA-28wg-ghj8-5hjv';
const nano = (version, fixed) => ({ name: 'nanoid', version, ecosystem: 'npm', ids: [ADV], fixed });
const scan = (...findings) => ({ ok: true, scanned: true, findings });
const target = { kind: 'npm', ecosystem: 'npm', name: 'nanoid', advisory: ADV, version: '3.3.12' };
const before = scan(nano('3.3.12', '3.3.18'), nano('5.1.11', '5.1.16'));

test('the other copy with the same advisory, already there before the fix, does not undo it', async () => {
  const v = await compareSandboxScans(before, scan(nano('5.1.11', '5.1.16')), target);
  assert.equal(v.ok, true, v.why);
});

test('the copy the run moved still in the release fails', async () => {
  const v = await compareSandboxScans(before, scan(nano('3.3.12', '3.3.18'), nano('5.1.11', '5.1.16')), target);
  assert.equal(v.ok, false);
  assert.match(v.why, /still in the release/);
});

test('a vulnerable copy the scan before the fix did not have fails', async () => {
  const v = await compareSandboxScans(before, scan(nano('3.3.15', '3.3.18'), nano('5.1.11', '5.1.16')), target);
  assert.equal(v.ok, false);
  assert.match(v.why, /still in the release/);
});

test('a target without a version keeps the old rule: any copy with the advisory fails', async () => {
  const { version: _v, ...noVersion } = target;
  const v = await compareSandboxScans(before, scan(nano('5.1.11', '5.1.16')), noVersion);
  assert.equal(v.ok, false);
});
