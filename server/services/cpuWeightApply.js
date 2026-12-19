// Give running AppCrane containers the CPU weight they would get if created
// today (cpuPriority.js CPU_SHARES), in place.
//
// --cpu-shares is one of the settings `docker update` changes on a running
// container: nothing restarts, so a managed database created before the
// weights existed gets its priority without the 10-30 s outage of a recreate.
// Only containers cpuAdmission.containersWithoutWeight() reports (AppCrane's
// own, at a weight AppCrane never sets) are touched; a container that already
// carries one of AppCrane's weights, or that is not AppCrane's, is left alone.
import { execFile } from 'child_process';
import { CPU_SHARES } from './cpuPriority.js';
import { measureCpu, containersWithoutWeight } from './cpuAdmission.js';

function defaultDocker(args) {
  return new Promise((resolve, reject) => {
    execFile('docker', args, { timeout: 15_000 }, (err, stdout, stderr) => {
      if (err) reject(new Error((stderr || err.message).trim().split('\n')[0]));
      else resolve(String(stdout).trim());
    });
  });
}

/** The weight a container of this kind is created with today. */
export function wantShares(kind) {
  return kind === 'db' ? CPU_SHARES.db : CPU_SHARES.app;
}

/**
 * Apply the weights. Returns { applied: [{name,label,kind,from,to}], failed: [{name,label,error}], remaining: [labels] }.
 * Never throws for one container: the others still get theirs.
 */
export async function applyCpuWeights({ docker = defaultDocker, measure = measureCpu } = {}) {
  const before = await measure({ fresh: true });
  if (before.error) {
    const e = new Error(before.error);
    e.code = 'DOCKER_UNAVAILABLE';
    throw e;
  }
  const applied = [];
  const failed = [];
  for (const c of containersWithoutWeight(before)) {
    const to = wantShares(c.kind);
    try {
      await docker(['update', `--cpu-shares=${to}`, c.name]);
      applied.push({ name: c.name, label: c.label, kind: c.kind, from: c.shares || 1024, to });
    } catch (e) {
      failed.push({ name: c.name, label: c.label, error: e.message });
    }
  }
  const after = await measure({ fresh: true });
  const remaining = after.error ? null : containersWithoutWeight(after).map((c) => c.label);
  return { applied, failed, remaining };
}
