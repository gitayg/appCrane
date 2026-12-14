// The Cargo bump: `cargo update -p <crate>@<old> --precise <new>`, which
// rewrites Cargo.lock only, in a confined helper container that sees
// Cargo.toml and Cargo.lock and nothing else, then a check of the lockfile.
//
// Measured with cargo 1.100 before this was written:
//   * cargo refuses to load a manifest whose targets are missing ("no targets
//     specified", "can't find `tool` bin"), so the helper gets an empty file at
//     every target path Cargo.toml names or implies (stubTargets below). The
//     stubs are never read: `cargo update` resolves, it does not build.
//   * The lockfile's own `version = 4` header was kept.
//   * `--precise` moves what the new version requires with it (regex 1.5.4 ->
//     1.11.1 also moved aho-corasick and regex-syntax and added
//     regex-automata). Each one is listed in the commit, the note and the
//     audit; every changed or added package must come from crates.io.
//   * cargo never rewrites Cargo.toml here. A requirement there that excludes
//     the fixed version is refused before the helper runs (requirementAllows),
//     and cargo itself refuses one in a dependency's own manifest; both go to a
//     person. Version requirements are never rewritten.
//
// CARGO_HOME is a tmpfs, no config file of the app reaches the helper, and the
// network is the internal one whose only exit is a proxy that tunnels to
// index.crates.io (helperEgress.js). The image is pinned by digest.

import { execFile, execFileSync } from 'child_process';
import { mkdtempSync, writeFileSync, readFileSync, rmSync, chmodSync, mkdirSync } from 'fs';
import { join, resolve, dirname } from 'path';
import { randomBytes } from 'crypto';
import { OOM_APP_FLAG } from '../oomPriority.js';
import { CPU_BUILD_FLAG } from '../cpuPriority.js';
import { compareVersions } from '../appScan.js';
import { startHelperProxy, CARGO_EGRESS } from './helperEgress.js';
import { NPM_HELPER_LABEL } from './npmBump.js';

// rust:1-slim-bookworm's multi-arch index (cargo 1.100.1), resolved 2026-12-13
// with `docker buildx imagetools inspect`. Bump it deliberately.
export const CARGO_HELPER_IMAGE = 'rust:1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc';
// Measured 2026-12-13 with this image under Docker Desktop (arm64, cgroup v2),
// the helper's own flags (--read-only, /tmp tmpfs 512m, --cpus 1, user 1000)
// and an empty CARGO_HOME, reading memory.peak at the end and sampling
// anon+shmem every 50 ms:
//   starship v1.17.1 (379 locked crates), rustix 0.38.28 -> 0.38.44:
//     peak 199 / 169 MB (anon+shmem 158 / 159 MB)
//   starship, time 0.3.31 -> 0.3.36: peak 181 / 183 MB (anon+shmem 170 / 176 MB)
//   bevy 0.14 + aws-sdk-s3 + sqlx + actix-web + reqwest + tokio (692 locked
//   crates), serde_json 1.0.120 -> 1.0.157: peak 360 / 357 MB (anon+shmem
//   347 / 346 MB); completes at --memory 1024m and 384m, OOM-killed at 256m
//   (exit 137, a docker `oom` event) and 160m.
// Memory grows with the size of the lockfile (about 0.5 MB a crate), so 1024
// MB is kept: 2.8x the 692-crate case, room for lockfiles about twice as big.
export const CARGO_HELPER_MEMORY_MB = 1024;
export const CRATES_IO_SOURCES = ['registry+https://github.com/rust-lang/crates.io-index', 'sparse+https://index.crates.io/'];
const TIMEOUT_MS = 300_000;
const CRATE_RE = /^[A-Za-z0-9][A-Za-z0-9_-]*$/;
const VERSION_RE = /^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const REL_PATH = /^(?!\/)(?!.*(?:^|\/)\.\.(?:\/|$))[A-Za-z0-9_.\/-]+\.rs$/;

const SCRIPT = ['set -eu', 'cd /work', 'cargo update -p "$1@$2" --precise "$3"'].join('\n');

export function assertCargoTarget(name, from, to) {
  if (typeof name !== 'string' || !CRATE_RE.test(name)) throw new Error(`refusing to bump a crate named ${JSON.stringify(name)}`);
  for (const v of [from, to]) if (typeof v !== 'string' || !VERSION_RE.test(v)) throw new Error(`refusing the crate version ${JSON.stringify(v)}`);
}

/** The docker argv. Asserted by the tests: confinement must not drift. */
export function cargoHelperArgs({ workDir, name, from, to, containerName, network, proxyUrl }) {
  assertCargoTarget(name, from, to);
  if (typeof network !== 'string' || !network) throw new Error('the Cargo helper needs its internal network');
  if (typeof proxyUrl !== 'string' || !/^http:\/\/[a-z0-9-]+:[0-9]+$/.test(proxyUrl)) throw new Error('the Cargo helper needs its egress proxy');
  if (typeof workDir !== 'string' || !workDir.startsWith('/') || workDir.includes(':')) throw new Error('workDir must be an absolute path without ":"');
  return [
    'run', '--rm',
    '--name', containerName,
    '--label', NPM_HELPER_LABEL,
    '--network', network,
    OOM_APP_FLAG,
    CPU_BUILD_FLAG,
    '--pull', 'missing',
    '--user', '1000:1000',
    '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges',
    '--pids-limit', '256',
    '--memory', `${CARGO_HELPER_MEMORY_MB}m`,
    '--cpus', '1',
    '--read-only',
    '--tmpfs', '/tmp:rw,nosuid,size=512m',
    '-v', `${workDir}:/work`,
    '-e', 'HOME=/tmp',
    '-e', 'CARGO_HOME=/tmp/cargo',
    '-e', 'CARGO_REGISTRIES_CRATES_IO_PROTOCOL=sparse',
    '-e', 'CARGO_NET_GIT_FETCH_WITH_CLI=false',
    '-e', 'CARGO_TERM_COLOR=never',
    '-e', `CARGO_HTTP_PROXY=${proxyUrl}`,
    '-e', `HTTPS_PROXY=${proxyUrl}`,
    '-e', `https_proxy=${proxyUrl}`,
    '-e', 'NO_PROXY=',
    '--entrypoint', 'sh',
    CARGO_HELPER_IMAGE,
    '-c', SCRIPT, 'appcrane-auto-patch', name, from, to,
  ];
}

function helperFailure(err, stderr) {
  if (err?.killed || err?.signal) return `the Cargo helper timed out after ${TIMEOUT_MS / 1000}s`;
  const tail = String(stderr || '').trim().split('\n').slice(-8).join('\n');
  return tail || `the Cargo helper exited with code ${err?.code ?? 'unknown'} and no output`;
}

function scratchRoot() {
  const root = resolve(join(process.env.DATA_DIR || './data', 'tmp', 'auto-patch'));
  mkdirSync(root, { recursive: true });
  return root;
}

/** Run the update. Returns { cargoLock } as cargo wrote it. */
export async function runCargoBump({ cargoToml, cargoLock, name, from, to }) {
  assertCargoTarget(name, from, to);
  const stubs = stubTargets(parseCargoToml(cargoToml));
  const workDir = mkdtempSync(join(scratchRoot(), 'cargo-'));
  const containerName = `appcrane-auto-patch-${randomBytes(6).toString('hex')}`;
  let proxy = null;
  try {
    proxy = await startHelperProxy({ tool: 'Cargo', allow: CARGO_EGRESS, scratch: scratchRoot() });
    writeFileSync(join(workDir, 'Cargo.toml'), cargoToml);
    writeFileSync(join(workDir, 'Cargo.lock'), cargoLock);
    for (const s of stubs) {
      mkdirSync(join(workDir, dirname(s)), { recursive: true });
      writeFileSync(join(workDir, s), '');
    }
    chmodSync(workDir, 0o777);
    for (const f of ['Cargo.toml', 'Cargo.lock']) chmodSync(join(workDir, f), 0o666);
    const args = cargoHelperArgs({ workDir, name, from, to, containerName, network: proxy.network, proxyUrl: proxy.url });
    await new Promise((res, rej) => {
      execFile('docker', args, { timeout: TIMEOUT_MS, maxBuffer: 8 * 1024 * 1024 }, (err, _stdout, stderr) => {
        if (!err) return res();
        try { execFileSync('docker', ['rm', '-f', containerName], { stdio: 'ignore', timeout: 15_000 }); } catch (_) {}
        rej(new Error(`cargo could not lock ${name}@${to}: ${helperFailure(err, stderr)}`));
      });
    });
    return { cargoLock: readFileSync(join(workDir, 'Cargo.lock'), 'utf8') };
  } finally {
    if (proxy) await proxy.stop();
    rmSync(workDir, { recursive: true, force: true });
  }
}

// --- Cargo.toml (the subset a bump needs) ---------------------------------------

const unquote = (v) => {
  const s = v.trim();
  return (s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'")) ? s.slice(1, -1) : s;
};

/** { key: value } of a one-line inline table: `{ version = "1", features = [...] }`. */
function inlineTable(text) {
  const body = text.trim().replace(/^\{/, '').replace(/\}$/, '');
  const out = {};
  const re = /([A-Za-z0-9_-]+)\s*=\s*("(?:[^"\\]|\\.)*"|'[^']*'|\[[^\]]*\]|true|false|[0-9]+)/g;
  let m;
  while ((m = re.exec(body))) out[m[1]] = unquote(m[2]);
  return out;
}

const DEP_TABLE = /^(?:target\.[^\]]+\.)?(?:dependencies|dev-dependencies|build-dependencies)$/;
const DEP_SUBTABLE = /^(?:target\.[^\]]+\.)?(?:dependencies|dev-dependencies|build-dependencies)\.([A-Za-z0-9_-]+)$/;

/**
 * Tables, dependencies and target entries of a Cargo.toml.
 * @returns {{ tables: Set<string>, deps: Array<{key: string, crate: string, spec: object, table: string}>, targets: Array<{kind: string, name: string|null, path: string|null}>, packageName: string|null }}
 */
export function parseCargoToml(text) {
  const tables = new Set();
  const deps = [];
  const targets = [];
  let table = '';
  let current = null;
  let sub = null;
  let packageName = null;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s+#.*$/, '').trim();
    if (!line || line.startsWith('#')) continue;
    const arr = /^\[\[([^\]]+)\]\]$/.exec(line);
    if (arr) {
      table = arr[1].trim(); sub = null;
      current = { kind: table, name: null, path: null };
      targets.push(current);
      tables.add(table);
      continue;
    }
    const tab = /^\[([^\]]+)\]$/.exec(line);
    if (tab) {
      table = tab[1].trim(); current = null; sub = null;
      tables.add(table);
      const s = DEP_SUBTABLE.exec(table);
      if (s) { sub = { key: s[1], crate: s[1], spec: {}, table }; deps.push(sub); }
      if (table === 'lib') { current = { kind: 'lib', name: null, path: null }; targets.push(current); }
      continue;
    }
    const kv = /^([A-Za-z0-9_."-]+)\s*=\s*(.*)$/.exec(line);
    if (!kv) continue;
    const key = unquote(kv[1]);
    const value = kv[2].trim();
    if (sub) { sub.spec[key] = unquote(value); if (key === 'package') sub.crate = unquote(value); continue; }
    if (current && (key === 'name' || key === 'path')) { current[key] = unquote(value); continue; }
    if (table === 'package' && key === 'name') packageName = unquote(value);
    if (table === 'package' && key === 'build') targets.push({ kind: 'build', name: null, path: unquote(value) });
    if (DEP_TABLE.test(table)) {
      const spec = value.startsWith('{') ? inlineTable(value) : { version: unquote(value) };
      deps.push({ key, crate: spec.package || key, spec, table });
    }
  }
  return { tables, deps, targets, packageName };
}

/** Empty files the helper needs so cargo will load the manifest. */
export function stubTargets(toml) {
  const out = new Set(['src/lib.rs', 'src/main.rs']);
  const dirOf = { bin: 'src/bin', example: 'examples', test: 'tests', bench: 'benches' };
  for (const t of toml.targets) {
    if (t.path) {
      if (!REL_PATH.test(t.path)) throw new Error(`Cargo.toml names the target path ${JSON.stringify(t.path)}, which the helper will not create`);
      out.add(t.path);
    } else if (dirOf[t.kind] && t.name) {
      if (!CRATE_RE.test(t.name)) throw new Error(`Cargo.toml names the ${t.kind} target ${JSON.stringify(t.name)}, which the helper will not create`);
      out.add(`${dirOf[t.kind]}/${t.name}.rs`);
    }
  }
  return [...out];
}

/** Why this Cargo.toml cannot be bumped by the helper, or null. */
export function cargoTomlRefusal(toml, tomlPath) {
  for (const t of toml.tables) {
    if (t === 'workspace' || t.startsWith('workspace.')) return `${tomlPath} declares a Cargo workspace; workspaces are not auto-patched (the helper sees one Cargo.toml).`;
    if (t === 'patch' || t.startsWith('patch.') || t === 'replace') return `${tomlPath} has a [${t}] section, which auto-patch does not reason about; a person must apply this fix.`;
  }
  for (const d of toml.deps) {
    if (d.spec.path) return `${tomlPath} depends on ${d.key} by local path (${d.spec.path}). The Cargo helper sees only Cargo.toml and Cargo.lock, so a person must apply this fix.`;
    if (d.spec.git) return `${tomlPath} depends on ${d.key} from git (${d.spec.git}). The Cargo helper reaches only the crates.io index, so a person must apply this fix.`;
    if (d.spec.registry || d.spec['registry-index']) return `${tomlPath} depends on ${d.key} from the registry ${d.spec.registry || d.spec['registry-index']}. The Cargo helper reaches only crates.io, so a person must apply this fix.`;
    if (d.spec.workspace === 'true') return `${tomlPath} inherits ${d.key} from a workspace; workspaces are not auto-patched.`;
  }
  try { stubTargets(toml); } catch (e) { return `${e.message}; a person must apply this fix.`; }
  return null;
}

// --- version requirements --------------------------------------------------------

function parts(v) {
  const m = /^(\d+)(?:\.(\d+|\*|x|X))?(?:\.(\d+|\*|x|X))?(?:-([0-9A-Za-z.-]+))?$/.exec(v.trim());
  if (!m) return null;
  const n = (s) => (s === undefined || /^[*xX]$/.test(s) ? null : Number(s));
  return { major: Number(m[1]), minor: n(m[2]), patch: n(m[3]), pre: m[4] || null };
}

const cmp = (a, b) => compareVersions(a, b);
function bound(p, fill) { return `${p.major}.${p.minor ?? fill}.${p.patch ?? fill}`; }

/** One comparator of a Cargo requirement against version v (no pre-release). */
function satisfies(cmpText, v) {
  const m = /^(\^|~|=|>=|<=|>|<)?\s*(.+)$/.exec(cmpText.trim());
  if (!m) return null;
  const op = m[1] || '^';
  if (m[2].trim() === '*') return true;
  const p = parts(m[2]);
  if (!p) return null;
  const lo = bound(p, 0);
  switch (op) {
    case '=': {
      if (p.minor === null) return cmp(v, `${p.major}.0.0`) >= 0 && cmp(v, `${p.major + 1}.0.0`) < 0;
      if (p.patch === null) return cmp(v, lo) >= 0 && cmp(v, `${p.major}.${p.minor + 1}.0`) < 0;
      return cmp(v, lo) === 0;
    }
    case '>': return p.patch === null ? cmp(v, p.minor === null ? `${p.major + 1}.0.0` : `${p.major}.${p.minor + 1}.0`) >= 0 : cmp(v, lo) > 0;
    case '>=': return cmp(v, lo) >= 0;
    case '<': return cmp(v, lo) < 0;
    case '<=': return p.patch === null ? cmp(v, p.minor === null ? `${p.major + 1}.0.0` : `${p.major}.${p.minor + 1}.0`) < 0 : cmp(v, lo) <= 0;
    case '~': {
      const hi = p.minor === null ? `${p.major + 1}.0.0` : `${p.major}.${p.minor + 1}.0`;
      return cmp(v, lo) >= 0 && cmp(v, hi) < 0;
    }
    default: {
      let hi;
      if (p.major > 0 || p.minor === null) hi = `${p.major + 1}.0.0`;
      else if (p.minor > 0 || p.patch === null) hi = `0.${p.minor + 1}.0`;
      else hi = `0.0.${p.patch + 1}`;
      return cmp(v, lo) >= 0 && cmp(v, hi) < 0;
    }
  }
}

/**
 * Does the Cargo requirement allow `version`? true, false, or null when the
 * requirement is not one this reads (then cargo itself decides).
 */
export function requirementAllows(req, version) {
  if (typeof req !== 'string' || !req.trim()) return null;
  if (/-/.test(version)) return null;
  const results = req.split(',').map((c) => satisfies(c, version));
  if (results.some((r) => r === null)) return null;
  return results.every(Boolean);
}

// --- Cargo.lock -------------------------------------------------------------------

/**
 * The lockfile as { header, packages: [{ name, version, source, text }], trailer }.
 * `text` is the block exactly as written, so unchanged blocks compare equal.
 */
export function parseCargoLock(text) {
  const chunks = text.split(/\r?\n(?=\[\[package\]\]\s*$)|\r?\n(?=\[metadata\]\s*$)/m);
  let header = '';
  let trailer = '';
  const packages = [];
  for (const c of chunks) {
    if (/^\[\[package\]\]/.test(c)) {
      const get = (k) => { const m = new RegExp(`^${k}\\s*=\\s*"([^"]*)"`, 'm').exec(c); return m ? m[1] : null; };
      packages.push({ name: get('name'), version: get('version'), source: get('source'), text: c.trim() });
    } else if (/^\[metadata\]/.test(c)) trailer = c.trim();
    else header = c.trim();
  }
  if (!packages.length) throw new Error('Cargo.lock has no [[package]] entries');
  return { header, packages, trailer };
}

/** The [[package]] entries of name@version. */
export function cargoLockHas(text, name, version) {
  return parseCargoLock(text).packages.filter((p) => p.name === name && p.version === version);
}

const fromCratesIo = (p) => !!p.source && CRATES_IO_SOURCES.includes(p.source);

/**
 * Accept the update only if the target moved to the fixed version, the header
 * and non-crates.io packages are untouched, and every package that changed or
 * appeared comes from crates.io.
 * @returns {{ ok: boolean, problems: string[], moved: Array<{module: string, from: string|null, to: string|null}> }}
 */
export function verifyCargoBump({ before, after, name, fromVersion, toVersion }) {
  const problems = [];
  let b, a;
  try { b = parseCargoLock(before); a = parseCargoLock(after); } catch (e) { return { ok: false, problems: [e.message], moved: [] }; }
  if (b.header !== a.header) problems.push('Cargo.lock\'s header (its format version) changed');
  if (b.trailer !== a.trailer) problems.push('Cargo.lock\'s [metadata] changed');
  const id = (p) => `${p.name} ${p.version} ${p.source || ''}`;
  const bm = new Map(b.packages.map((p) => [id(p), p]));
  const am = new Map(a.packages.map((p) => [id(p), p]));
  for (const [k, p] of bm) {
    if (fromCratesIo(p)) continue;
    if (!am.has(k) || am.get(k).text !== p.text) problems.push(`${p.name} ${p.version} (${p.source || 'local'}) changed, and it is not from crates.io`);
  }
  const moved = [];
  const byName = (pkgs) => pkgs.reduce((m, p) => m.set(p.name, [...(m.get(p.name) || []), p.version]), new Map());
  const bn = byName(b.packages);
  const an = byName(a.packages);
  for (const [k, p] of am) {
    if (bm.has(k)) continue;
    if (!fromCratesIo(p)) problems.push(`${p.name} ${p.version} appeared from ${p.source || 'a local path'}, not crates.io`);
  }
  for (const n of new Set([...bn.keys(), ...an.keys()])) {
    const was = (bn.get(n) || []).filter((v) => !(an.get(n) || []).includes(v));
    const now = (an.get(n) || []).filter((v) => !(bn.get(n) || []).includes(v));
    if (!was.length && !now.length) continue;
    if (was.length === 1 && now.length === 1) moved.push({ module: n, from: was[0], to: now[0] });
    else {
      for (const v of was) moved.push({ module: n, from: v, to: null });
      for (const v of now) moved.push({ module: n, from: null, to: v });
    }
  }
  if (a.packages.some((p) => p.name === name && p.version === fromVersion)) problems.push(`${name} ${fromVersion} is still in Cargo.lock`);
  if (!a.packages.some((p) => p.name === name && p.version === toVersion && fromCratesIo(p))) problems.push(`${name} ${toVersion} from crates.io is not in Cargo.lock`);
  return { ok: problems.length === 0, problems, moved };
}
