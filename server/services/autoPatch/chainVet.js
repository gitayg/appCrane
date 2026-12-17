// The packages a fix moves besides the fixed one (verifyNpmBump's `moved`)
// pass the checks the fixed version itself passes in worker.js: no OSV
// advisory against that exact version, and published at least the policy's
// cooldown ago. The same lookups, through the same functions (the worker's
// queryOsv and versionInfo), so the same network paths.
//
// An advisory, or a version the registry does not have, goes to a person. A
// version inside the cooldown defers, as the fixed version does: only time can
// satisfy it. An unreachable OSV or registry defers too.

/**
 * @param {{ target: string, moved: Array<{ name: string, from: string|null, to: string|null }>,
 *   queryOsv: Function, versionInfo: (name: string, version: string) => Promise<{ published: Date }>,
 *   cooldownMs: number, now: number }} a
 * @returns {Promise<{ ok: true } | { ok: false, kind: 'person'|'defer', reason: string, retryAfterMs?: number }>}
 */
export async function vetChain({ target, moved, queryOsv, versionInfo, cooldownMs, now }) {
  const seen = new Set();
  const pkgs = [];
  for (const m of moved) {
    if (m.to === null || seen.has(`${m.name}@${m.to}`)) continue;
    seen.add(`${m.name}@${m.to}`);
    pkgs.push({ name: m.name, version: m.to });
  }
  if (!pkgs.length) return { ok: true };

  const q = await queryOsv(pkgs);
  if (!q?.ok) return { ok: false, kind: 'defer', reason: `OSV could not be asked about the ${pkgs.length} dependencies the fix of ${target} moves; will retry` };
  const flagged = pkgs
    .map((p) => ({ ...p, ids: [...new Set(q.findings.filter((f) => f.name === p.name && f.version === p.version).flatMap((f) => f.ids || []))] }))
    .filter((p) => p.ids.length);
  if (flagged.length) {
    return { ok: false, kind: 'person', reason: `the fix of ${target} also moves ${flagged.map((p) => `${p.name}@${p.version}, which has advisories of its own (${p.ids.join(', ')})`).join('; and ')}; a person must apply this fix.` };
  }

  const waiting = [];
  for (const p of pkgs) {
    let info;
    try { info = await versionInfo(p.name, p.version); } catch (e) {
      if (e.notPublished || /not on the npm registry/.test(e.message)) return { ok: false, kind: 'person', reason: `the fix of ${target} also moves ${p.name}@${p.version}, but ${e.message}; a person must apply this fix.` };
      return { ok: false, kind: 'defer', reason: `the npm registry did not say when ${p.name}@${p.version}, which the fix of ${target} moves, was published; will retry` };
    }
    const readyAt = info.published.getTime() + cooldownMs;
    if (now < readyAt) waiting.push({ ...p, published: info.published, readyAt });
  }
  if (waiting.length) {
    const last = Math.max(...waiting.map((w) => w.readyAt));
    const named = waiting.slice(0, 5).map((w) => `${w.name}@${w.version} (published ${w.published.toISOString()})`).join(', ');
    return {
      ok: false, kind: 'defer', retryAfterMs: last - now,
      reason: `the fix of ${target} also moves ${named}${waiting.length > 5 ? ` and ${waiting.length - 5} more` : ''}, inside the policy's ${cooldownMs / 3600_000}h cooldown, so it is applied after ${new Date(last).toISOString()}.`,
    };
  }
  return { ok: true };
}
