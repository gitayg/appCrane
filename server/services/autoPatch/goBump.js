// The Go bump: `go get <module>@<version>` in a confined helper container that
// sees go.mod and go.sum and nothing else, then a check of both files that
// refuses anything but requirement versions moving up.
//
// Measured with go 1.27 before this was written (golang.org/x/net v0.10.0 ->
// v0.17.0 in a module with no .go files):
//   * `go get` needs only go.mod and go.sum. It rewrites the require line and
//     adds the new version's go.sum lines.
//   * Minimal version selection raises what the new version requires:
//     golang.org/x/text v0.9.0 -> v0.13.0 moved with it. That is the module
//     graph the new version declares, not a choice; each one is listed in the
//     commit, the note and the audit, and a requirement may only move up.
//   * go.sum keeps the old versions' lines. The dependency scan reads go.sum,
//     so the old zip line would still report the advisory. `go mod tidy` would
//     drop it, but tidy reads the package imports, and the helper has no source
//     (without it tidy removes every requirement). So the old module-zip line
//     (`<module> <old> h1:...`) of each requirement that moved is removed here,
//     and nothing else: the `<old>/go.mod` lines stay, because the module graph
//     still reads those go.mod files.
//
// GOPROXY is proxy.golang.org with no `direct` fallback (no VCS fetch), the
// checksum database stays on, GOTOOLCHAIN=local refuses a toolchain download,
// and the network is the internal one whose only exit is a proxy that tunnels
// to proxy.golang.org and sum.golang.org (helperEgress.js). The image is pinned
// by digest.

import { execFile, execFileSync } from 'child_process';
import { mkdtempSync, writeFileSync, readFileSync, rmSync, chmodSync, mkdirSync } from 'fs';
import { join, resolve } from 'path';
import { randomBytes } from 'crypto';
import { OOM_APP_FLAG } from '../oomPriority.js';
import { CPU_BUILD_FLAG } from '../cpuPriority.js';
import { compareVersions } from '../appScan.js';
import { startHelperProxy, GO_EGRESS } from './helperEgress.js';
import { NPM_HELPER_LABEL } from './npmBump.js';

// golang:1.27-bookworm's multi-arch index, resolved 2026-12-13 with
// `docker buildx imagetools inspect`. Bump it deliberately; never a bare tag.
export const GO_HELPER_IMAGE = 'golang:1.27-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f';
// Measured 2026-12-13 with this image under Docker Desktop (arm64, cgroup v2),
// the helper's own flags (--read-only, /tmp tmpfs 1024m, --cpus 1, user 1000),
// go.mod + go.sum only and an empty module cache, reading memory.peak at the
// end of `go get` and sampling anon+shmem every 50 ms:
//   hugo v0.120.0, golang.org/x/net v0.17.0 -> v0.23.0: peak 55 / 53 MB
//   prometheus v0.48.0, k8s.io/client-go -> v0.29.4: peak 95 / 89 MB
//   prometheus, google.golang.org/grpc -> v1.64.1: peak 302 / 272 MB
//   terraform v1.5.7, google.golang.org/grpc -> v1.64.1: peak 269 / 277 MB
//   prometheus, github.com/aws/aws-sdk-go -> v1.55.5: peak 450 / 438 MB
//   terraform, cloud.google.com/go/storage v1.28.0 -> v1.43.0: peak 682 / 668 MB
// Almost all of it is the module cache on the /tmp tmpfs (shmem 562 MB in the
// storage case; the go process itself stays under 50 MB), so memory follows
// the size of the modules the target pulls in, and the tmpfs cap (1024m) bounds
// it. 1536 MB is kept: 2.25x the largest measured case, and above the tmpfs
// cap plus the go process, so a module too big should fill the tmpfs ("no
// space left") before the cgroup (not measured). aws-sdk-go completes at --memory 1536m and is
// OOM-killed at 256m (exit 137, a docker `oom` event).
export const GO_HELPER_MEMORY_MB = 1536;
const TIMEOUT_MS = 300_000;
const MODULE_RE = /^[a-z0-9][a-z0-9._~\/-]*$/i;
const VERSION_RE = /^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$/;

const SCRIPT = ['set -eu', 'cd /work', 'go get "$1@$2"'].join('\n');

export function assertGoTarget(module, version) {
  if (typeof module !== 'string' || !MODULE_RE.test(module) || module.includes('..')) throw new Error(`refusing to bump a Go module named ${JSON.stringify(module)}`);
  if (typeof version !== 'string' || !VERSION_RE.test(version)) throw new Error(`refusing to bump to Go version ${JSON.stringify(version)}`);
}

/** The docker argv. Asserted by the tests: confinement must not drift. */
export function goHelperArgs({ workDir, module, version, containerName, network, proxyUrl }) {
  assertGoTarget(module, version);
  if (typeof network !== 'string' || !network) throw new Error('the Go helper needs its internal network');
  if (typeof proxyUrl !== 'string' || !/^http:\/\/[a-z0-9-]+:[0-9]+$/.test(proxyUrl)) throw new Error('the Go helper needs its egress proxy');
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
    '--memory', `${GO_HELPER_MEMORY_MB}m`,
    '--cpus', '1',
    '--read-only',
    '--tmpfs', '/tmp:rw,nosuid,size=1024m',
    '-v', `${workDir}:/work`,
    '-e', 'HOME=/tmp',
    '-e', 'GOPATH=/tmp/go',
    '-e', 'GOMODCACHE=/tmp/go/pkg/mod',
    '-e', 'GOCACHE=/tmp/go-build',
    '-e', 'GOENV=off',
    '-e', 'GOFLAGS=-mod=mod',
    '-e', 'GOPROXY=https://proxy.golang.org',
    '-e', 'GOSUMDB=sum.golang.org',
    '-e', 'GONOSUMDB=',
    '-e', 'GONOPROXY=',
    '-e', 'GOPRIVATE=',
    '-e', 'GOINSECURE=',
    '-e', 'GOTOOLCHAIN=local',
    '-e', 'GOWORK=off',
    '-e', 'CGO_ENABLED=0',
    '-e', `HTTPS_PROXY=${proxyUrl}`,
    '-e', `HTTP_PROXY=${proxyUrl}`,
    '-e', 'NO_PROXY=',
    '--entrypoint', 'sh',
    GO_HELPER_IMAGE,
    '-c', SCRIPT, 'appcrane-auto-patch', module, version,
  ];
}

function helperFailure(err, stderr) {
  if (err?.killed || err?.signal) return `the Go helper timed out after ${TIMEOUT_MS / 1000}s`;
  const tail = String(stderr || '').trim().split('\n').slice(-8).join('\n');
  return tail || `the Go helper exited with code ${err?.code ?? 'unknown'} and no output`;
}

function scratchRoot() {
  const root = resolve(join(process.env.DATA_DIR || './data', 'tmp', 'auto-patch'));
  mkdirSync(root, { recursive: true });
  return root;
}

/** Run `go get`. Returns { goMod, goSum } as go wrote them (go.sum not yet pruned). */
export async function runGoBump({ goMod, goSum, module, version }) {
  assertGoTarget(module, version);
  const workDir = mkdtempSync(join(scratchRoot(), 'go-'));
  const containerName = `appcrane-auto-patch-${randomBytes(6).toString('hex')}`;
  let proxy = null;
  try {
    proxy = await startHelperProxy({ tool: 'Go', allow: GO_EGRESS, scratch: scratchRoot() });
    writeFileSync(join(workDir, 'go.mod'), goMod);
    writeFileSync(join(workDir, 'go.sum'), goSum);
    chmodSync(workDir, 0o777);
    for (const f of ['go.mod', 'go.sum']) chmodSync(join(workDir, f), 0o666);
    const args = goHelperArgs({ workDir, module, version, containerName, network: proxy.network, proxyUrl: proxy.url });
    await new Promise((res, rej) => {
      execFile('docker', args, { timeout: TIMEOUT_MS, maxBuffer: 8 * 1024 * 1024 }, (err, _stdout, stderr) => {
        if (!err) return res();
        try { execFileSync('docker', ['rm', '-f', containerName], { stdio: 'ignore', timeout: 15_000 }); } catch (_) {}
        rej(new Error(`go could not resolve ${module}@${version}: ${helperFailure(err, stderr)}`));
      });
    });
    return { goMod: readFileSync(join(workDir, 'go.mod'), 'utf8'), goSum: readFileSync(join(workDir, 'go.sum'), 'utf8') };
  } finally {
    if (proxy) await proxy.stop();
    rmSync(workDir, { recursive: true, force: true });
  }
}

// --- go.mod ------------------------------------------------------------------

const stripComment = (line) => line.replace(/\/\/.*$/, '').trim();
const unquoteGo = (s) => (s.startsWith('"') && s.endsWith('"') ? s.slice(1, -1) : s);

/**
 * The parts of go.mod a bump may touch, and everything else as `other` lines.
 * @returns {{ require: Map<string, {version: string, indirect: boolean}>, replace: Array<{from: string, fromVersion: string|null, to: string, toVersion: string|null}>, other: string[] }}
 */
export function parseGoMod(text) {
  const require = new Map();
  const replace = [];
  const other = [];
  let block = null;
  const add = (verb, body, raw) => {
    const indirect = /\/\/\s*indirect\b/.test(raw);
    const f = stripComment(body).split(/\s+/).filter(Boolean).map(unquoteGo);
    if (verb === 'require') {
      if (f.length !== 2) throw new Error(`go.mod: cannot read the requirement ${JSON.stringify(raw.trim())}`);
      if (require.has(f[0])) throw new Error(`go.mod requires ${f[0]} twice`);
      require.set(f[0], { version: f[1], indirect });
      return;
    }
    if (verb === 'replace') {
      const arrow = f.indexOf('=>');
      if (arrow < 1) throw new Error(`go.mod: cannot read the replace ${JSON.stringify(raw.trim())}`);
      replace.push({ from: f[0], fromVersion: f[1] && arrow === 2 ? f[1] : null, to: f[arrow + 1], toVersion: f[arrow + 2] || null });
    }
    other.push(`${verb} ${stripComment(body)}`);
  };
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (block) {
      if (line === ')') { block = null; continue; }
      if (!stripComment(line)) continue;
      add(block, line, raw);
      continue;
    }
    if (!stripComment(line)) continue;
    const m = /^(require|replace|exclude|retract|tool|ignore|godebug)\s*(\(?)\s*(.*)$/.exec(stripComment(line));
    if (m && m[2] === '(') { block = m[1]; continue; }
    if (m && (m[1] === 'require' || m[1] === 'replace')) { add(m[1], line.slice(m[1].length), raw); continue; }
    other.push(stripComment(line).replace(/\s+/g, ' '));
  }
  return { require, replace, other };
}

const isLocalPath = (p) => /^(?:\.{1,2}\/|\/|\.{1,2}$)/.test(p);

/** Why this go.mod cannot be bumped by the helper, or null. */
export function goModRefusal(mod, module, goModPath) {
  for (const r of mod.replace) {
    if (r.from === module) return `${goModPath} replaces ${module} (=> ${r.to}${r.toVersion ? ` ${r.toVersion}` : ''}); a person must update that replace.`;
    if (isLocalPath(r.to)) return `${goModPath} replaces ${r.from} with the local path ${r.to}. The Go helper sees only go.mod and go.sum, so a person must apply this fix.`;
  }
  if (!mod.require.has(module)) return `${module} is in go.sum but not required by ${goModPath}, so it is not in the build list a bump would change; a person must apply this fix.`;
  return null;
}

// --- go.sum ------------------------------------------------------------------

/** go.sum lines as { module, version, goMod: bool } in file order; blank lines dropped. */
export function goSumEntries(text) {
  return text.split(/\r?\n/).filter((l) => l.trim()).map((l) => {
    const [module, version] = l.trim().split(/\s+/);
    return { module, version: String(version).replace(/\/go\.mod$/, ''), goMod: String(version).endsWith('/go.mod'), line: l };
  });
}

/** Does go.sum hold the module zip of module@version (the line the scan reads)? */
export function goSumHas(text, module, version) {
  return goSumEntries(text).some((e) => !e.goMod && e.module === module && e.version === version);
}

/** go.sum without the module-zip lines of the given module@version pairs. */
export function pruneGoSum(text, drop) {
  const gone = new Set(drop.map((d) => `${d.module} ${d.version}`));
  const nl = text.includes('\r\n') ? '\r\n' : '\n';
  const kept = text.split(/\r?\n/).filter((l) => {
    const [m, v] = l.trim().split(/\s+/);
    return !(v && !v.endsWith('/go.mod') && gone.has(`${m} ${v}`));
  });
  return kept.join(nl);
}

/**
 * Accept the bump only if requirement versions moved up and nothing else in
 * go.mod changed, and go.sum gained nothing but the moved versions' lines.
 * `after.goSum` is the pruned file.
 * @returns {{ ok: boolean, problems: string[], moved: Array<{module: string, from: string, to: string}> }}
 */
export function verifyGoBump({ before, after, module, fromVersion, toVersion }) {
  const problems = [];
  let b, a;
  try { b = parseGoMod(before.goMod); a = parseGoMod(after.goMod); } catch (e) { return { ok: false, problems: [e.message], moved: [] }; }
  const sameList = (x, y) => x.length === y.length && x.every((v, i) => v === y[i]);
  if (!sameList(b.other, a.other)) problems.push('go.mod changed outside its require lines (the go or toolchain line, a replace, exclude or retract)');
  const moved = [];
  for (const name of new Set([...b.require.keys(), ...a.require.keys()])) {
    const x = b.require.get(name);
    const y = a.require.get(name);
    if (!x || !y) { problems.push(`go.mod ${x ? 'dropped' : 'added'} the requirement ${name}`); continue; }
    if (x.indirect !== y.indirect) problems.push(`go.mod changed whether ${name} is indirect`);
    if (x.version === y.version) continue;
    let up = false;
    try { up = compareVersions(y.version, x.version) > 0; } catch { up = false; }
    if (!up) problems.push(`${name} moved from ${x.version} to ${y.version}, which is not up`);
    moved.push({ module: name, from: x.version, to: y.version });
  }
  const target = moved.find((m) => m.module === module);
  if (!target) problems.push(`${module} did not move in go.mod`);
  else if (target.from !== fromVersion || target.to !== toVersion) problems.push(`${module} moved ${target.from} -> ${target.to}, not ${fromVersion} -> ${toVersion}`);

  const zip = (text) => new Set(goSumEntries(text).filter((e) => !e.goMod).map((e) => `${e.module} ${e.version}`));
  const bz = zip(before.goSum);
  const az = zip(after.goSum);
  const newOk = new Set(moved.map((m) => `${m.module} ${m.to}`));
  const oldGone = new Set(moved.map((m) => `${m.module} ${m.from}`));
  for (const k of az) if (!bz.has(k) && !newOk.has(k)) problems.push(`go.sum gained ${k}, which no moved requirement explains`);
  for (const k of bz) if (!az.has(k) && !oldGone.has(k)) problems.push(`go.sum lost ${k}`);
  for (const k of oldGone) if (az.has(k)) problems.push(`go.sum still holds ${k}`);
  if (!az.has(`${module} ${toVersion}`)) problems.push(`go.sum has no line for ${module} ${toVersion}`);
  const bg = new Set(goSumEntries(before.goSum).filter((e) => e.goMod).map((e) => `${e.module} ${e.version}`));
  const ag = new Set(goSumEntries(after.goSum).filter((e) => e.goMod).map((e) => `${e.module} ${e.version}`));
  for (const k of bg) if (!ag.has(k)) problems.push(`go.sum lost the go.mod hash of ${k}`);
  return { ok: problems.length === 0, problems, moved };
}
