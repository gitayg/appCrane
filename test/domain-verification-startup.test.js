import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-domain-verify-start-'));

const { initDb, getDb } = await import('../server/db.js');
const dv = await import('../server/services/domainVerification.js');
initDb();

// A restart used to wait a full hour for the first check, so Job Health
// reported the job late after any restart (app.opswat.com, 2026-12-06).
test('the SSO domain check runs shortly after startup, not an hour later', async () => {
  dv.startDomainVerifier({ firstRunMs: 20 });
  const deadline = Date.now() + 3000;
  let n = 0;
  while (Date.now() < deadline) {
    n = getDb().prepare("SELECT COUNT(*) AS n FROM job_runs WHERE job = 'domain-verification'").get().n;
    if (n) break;
    await new Promise(r => setTimeout(r, 20));
  }
  dv.stopDomainVerifier();
  assert.equal(n, 1);
});
