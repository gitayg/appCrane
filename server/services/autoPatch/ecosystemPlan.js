// Auto-patch beyond npm: which files of the repository lock the vulnerable
// version, and the bump of each, for Go (go.mod + go.sum), crates.io
// (Cargo.lock) and PyPI (requirements.txt pins). The worker runs the same
// pipeline around this as around npm: finding, classification, OSV and
// cooldown, branch-tip proof, scan before, data-loss check, one commit,
// sandbox, scan or release check, promotion or dual approval, fallback.
//
// Ecosystem names are OSV's, as the dependency scan writes them into findings
// (ecosystems.js MANIFESTS): 'npm', 'Go', 'crates.io', 'PyPI'.
//
// Every refusal here is { ok: false, reason } and goes to a person with that
// reason; nothing is pushed until every project has bumped and verified.

import { walkManifests } from '../manifestWalk.js';
import { parseGoMod, goModRefusal, goSumHas, pruneGoSum, verifyGoBump, GO_HELPER_MEMORY_MB } from './goBump.js';
import { parseCargoToml, cargoTomlRefusal, cargoLockHas, requirementAllows, verifyCargoBump, CRATES_IO_SOURCES, CARGO_HELPER_MEMORY_MB } from './cargoBump.js';
import { lockingRequirements, bumpRequirements, verifyRequirementsBump } from './pyBump.js';

export const AUTO_PATCHED = ['npm', 'Go', 'crates.io', 'PyPI'];

const WHAT = { npm: 'package-lock.json', Go: 'go.mod and go.sum', 'crates.io': 'Cargo.lock', PyPI: 'requirements.txt pins' };
const NOT_HANDLED = {
  Packagist: 'composer.lock', RubyGems: 'Gemfile.lock', Maven: 'Maven', NuGet: 'NuGet',
};

/** Why an ecosystem is not auto-patched, or null when it is. */
export function unsupportedEcosystem(ecosystem) {
  if (AUTO_PATCHED.includes(ecosystem)) return null;
  const handled = AUTO_PATCHED.map((e) => `${e} (${WHAT[e]})`).join(', ');
  return `${ecosystem}${NOT_HANDLED[ecosystem] ? ` (${NOT_HANDLED[ecosystem]})` : ''} dependencies are not auto-patched; ${handled} are.`;
}

/** The registry the ecosystem's versions come from, for messages. */
export const registryName = (ecosystem) => ({ npm: 'the npm registry', Go: 'the Go module proxy', 'crates.io': 'crates.io', PyPI: 'PyPI' })[ecosystem] || ecosystem;

/** Go versions are "v1.2.3" in go.mod and go.sum, "1.2.3" in OSV ranges. */
export const bareVersion = (ecosystem, v) => (ecosystem === 'Go' ? String(v).replace(/^v/, '') : v);
export const toolVersion = (ecosystem, v) => (ecosystem === 'Go' ? `v${bareVersion(ecosystem, v)}` : v);

const at = (dir, file) => (dir ? `${dir}/${file}` : file);
const where = (dir) => (dir ? `${dir}/` : 'the repository root');
const ancestors = (dir) => { const p = dir ? dir.split('/') : []; return p.map((_, i) => p.slice(0, i).join('/')).concat(dir ? [dir] : ['']); };

async function goProjects({ list, read, name, version }) {
  const no = (reason) => ({ ok: false, reason });
  const dirs = (await walkManifests(list, ['go.sum'])).map((f) => f.dir);
  if (!dirs.length) return no('the repository has no go.sum in the folders the dependency scan reads.');
  const projects = [];
  for (const dir of dirs) {
    const goSumPath = at(dir, 'go.sum');
    const goSum = await read(goSumPath);
    if (goSum == null || !goSumHas(goSum, name, version)) continue;
    const goModPath = at(dir, 'go.mod');
    const goMod = await read(goModPath);
    if (goMod == null) return no(`${where(dir)} has go.sum but no go.mod.`);
    for (const up of ancestors(dir)) {
      if ((await read(at(up, 'go.work'))) != null) return no(`${at(up, 'go.work')} makes ${where(dir)} part of a Go workspace; workspaces are not auto-patched.`);
    }
    if ((await read(at(dir, 'vendor/modules.txt'))) != null) return no(`${where(dir)} vendors its modules (vendor/modules.txt); the vendored copy would not change, so a person must apply this fix.`);
    let mod;
    try { mod = parseGoMod(goMod); } catch (e) { return no(`${goModPath} could not be read (${e.message}).`); }
    const refusal = goModRefusal(mod, name, goModPath);
    if (refusal) return no(refusal);
    if (mod.require.get(name).version !== version) return no(`${goModPath} requires ${name} ${mod.require.get(name).version}, but go.sum reports ${version}; a person must check the module.`);
    projects.push({ dir, lockPath: goSumPath, goModPath, goSumPath, goMod, goSum });
  }
  if (!projects.length) return no(`${name} ${version} is not in any go.sum of the repository (checked ${dirs.map((d) => at(d, 'go.sum')).join(', ')}).`);
  return { ok: true, projects };
}

async function cargoProjects({ list, read, name, version, target }) {
  const no = (reason) => ({ ok: false, reason });
  const dirs = (await walkManifests(list, ['Cargo.lock'])).map((f) => f.dir);
  if (!dirs.length) return no('the repository has no Cargo.lock in the folders the dependency scan reads.');
  const projects = [];
  for (const dir of dirs) {
    const lockPath = at(dir, 'Cargo.lock');
    const cargoLock = await read(lockPath);
    if (cargoLock == null) continue;
    let hits;
    try { hits = cargoLockHas(cargoLock, name, version); } catch (e) { return no(`${lockPath} could not be read (${e.message}).`); }
    if (!hits.length) continue;
    if (hits.some((h) => !CRATES_IO_SOURCES.includes(h.source))) return no(`${name} ${version} in ${lockPath} comes from ${hits[0].source || 'a local path'}, not crates.io.`);
    const tomlPath = at(dir, 'Cargo.toml');
    const cargoToml = await read(tomlPath);
    if (cargoToml == null) return no(`${where(dir)} has Cargo.lock but no Cargo.toml.`);
    for (const up of ancestors(dir)) {
      for (const f of ['.cargo/config.toml', '.cargo/config']) {
        if ((await read(at(up, f))) != null) return no(`${at(up, f)} configures cargo for ${where(dir)}, and the Cargo helper does not see it; a person must apply this fix.`);
      }
    }
    let toml;
    try { toml = parseCargoToml(cargoToml); } catch (e) { return no(`${tomlPath} could not be read (${e.message}).`); }
    const refusal = cargoTomlRefusal(toml, tomlPath);
    if (refusal) return no(refusal);
    for (const d of toml.deps.filter((x) => x.crate === name)) {
      if (requirementAllows(d.spec.version, target) === false) {
        return no(`${tomlPath} requires ${name} "${d.spec.version}" in [${d.table}], which does not allow ${target}; auto-patch does not rewrite version requirements, so a person must apply this fix.`);
      }
    }
    projects.push({ dir, lockPath, tomlPath, cargoToml, cargoLock });
  }
  if (!projects.length) return no(`${name} ${version} is not in any Cargo.lock of the repository (checked ${dirs.map((d) => at(d, 'Cargo.lock')).join(', ')}).`);
  return { ok: true, projects };
}

/**
 * The projects of the branch tip that lock name@version, each one checked.
 * `version` is the scan's form (Go "v1.2.3"), `target` the version to bump to,
 * in the same form.
 * @returns {Promise<{ ok: true, projects: Array<{ lockPath: string }> } | { ok: false, reason: string }>}
 */
export async function locateProjects({ ecosystem, list, read, name, version, target }) {
  if (ecosystem === 'Go') return goProjects({ list, read, name, version });
  if (ecosystem === 'crates.io') return cargoProjects({ list, read, name, version, target });
  if (ecosystem === 'PyPI') {
    const r = await lockingRequirements({ list, read, name, version });
    return r.ok ? { ok: true, projects: r.projects.map((p) => ({ ...p, lockPath: p.reqPath })) } : r;
  }
  return { ok: false, reason: unsupportedEcosystem(ecosystem) };
}

/**
 * Bump every project. `admit(memoryMb)` is called before each helper run and
 * throws to stop the run; `runGoBump` / `runCargoBump` are the helpers.
 * @returns {Promise<{ ok: true, files: Array, original: Array, moved: Array } | { ok: false, reason: string }>}
 */
export async function bumpProjects({ ecosystem, projects, name, from, to, admit, runGoBump, runCargoBump }) {
  const files = [];
  const original = [];
  const moved = new Map();
  const note = (list) => { for (const m of list) if (m.module !== name) moved.set(`${m.module} ${m.from ?? ''} ${m.to ?? ''}`, m); };
  for (const p of projects) {
    if (ecosystem === 'Go') {
      await admit(GO_HELPER_MEMORY_MB);
      let out;
      try { out = await runGoBump({ goMod: p.goMod, goSum: p.goSum, module: name, version: to }); } catch (e) { return { ok: false, reason: `${e.message} (in ${p.goModPath})` }; }
      let b, a;
      try { b = parseGoMod(p.goMod); a = parseGoMod(out.goMod); } catch (e) { return { ok: false, reason: `the bump of ${p.goModPath} left a go.mod auto-patch cannot read (${e.message}).` }; }
      const drop = [...b.require].filter(([m, r]) => a.require.get(m) && a.require.get(m).version !== r.version).map(([module, r]) => ({ module, version: r.version }));
      const after = { goMod: out.goMod, goSum: pruneGoSum(out.goSum, drop) };
      const v = verifyGoBump({ before: { goMod: p.goMod, goSum: p.goSum }, after, module: name, fromVersion: from, toVersion: to });
      if (!v.ok) return { ok: false, reason: `the bump of ${p.goModPath} changed more than auto-patch accepts: ${v.problems.slice(0, 5).join('; ')}.` };
      note(v.moved);
      files.push({ path: p.goModPath, content: after.goMod }, { path: p.goSumPath, content: after.goSum });
      original.push({ path: p.goModPath, content: p.goMod }, { path: p.goSumPath, content: p.goSum });
    } else if (ecosystem === 'crates.io') {
      await admit(CARGO_HELPER_MEMORY_MB);
      let out;
      try { out = await runCargoBump({ cargoToml: p.cargoToml, cargoLock: p.cargoLock, name, from, to }); } catch (e) { return { ok: false, reason: `${e.message} (in ${p.lockPath})` }; }
      const v = verifyCargoBump({ before: p.cargoLock, after: out.cargoLock, name, fromVersion: from, toVersion: to });
      if (!v.ok) return { ok: false, reason: `the update of ${p.lockPath} changed more than auto-patch accepts: ${v.problems.slice(0, 5).join('; ')}.` };
      note(v.moved);
      files.push({ path: p.lockPath, content: out.cargoLock });
      original.push({ path: p.lockPath, content: p.cargoLock });
    } else if (ecosystem === 'PyPI') {
      let text;
      try { text = bumpRequirements(p.text, name, from, to); } catch (e) { return { ok: false, reason: `${e.message} (in ${p.reqPath})` }; }
      const v = verifyRequirementsBump({ before: p.text, after: text, name, fromVersion: from, toVersion: to });
      if (!v.ok) return { ok: false, reason: `the edit of ${p.reqPath} changed more than ${name}: ${v.problems.slice(0, 5).join('; ')}.` };
      files.push({ path: p.reqPath, content: text });
      original.push({ path: p.reqPath, content: p.text });
    } else {
      return { ok: false, reason: unsupportedEcosystem(ecosystem) };
    }
  }
  return { ok: true, files, original, moved: [...moved.values()] };
}

/** "x 1.0 -> 1.1, +y 0.4, -z 0.2" for the commit, the note and the audit. */
export function describeMoved(moved) {
  return moved.map((m) => (m.from && m.to ? `${m.module} ${m.from} -> ${m.to}` : m.to ? `+${m.module} ${m.to}` : `-${m.module} ${m.from}`)).join(', ');
}
