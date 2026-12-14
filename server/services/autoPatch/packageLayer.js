// OS-package upgrade layer for image apps (imageWorker.js, packageLayerStore.js).
//
// When a prebuilt image's scan has fixable RCE, high or critical findings in
// its distribution's packages (Trivy ecosystems alpine, debian, ubuntu) and no
// newer upstream tag fixes them, AppCrane builds a thin layer on the exact
// digest that runs and upgrades only those packages.
//
// Three steps, each measured on Docker 29.9.2 (2026-12-14):
//   1. read: a confined `docker run --network none` of the base prints
//      /etc/os-release, its repository files and its installed packages. A
//      repository on a host that is not the distribution's own mirror stops
//      here (a person decides).
//   2. fetch: a confined `docker run` of the base on the auto-patch internal
//      network (no route out) downloads the signed index and the packages into
//      a scratch directory, through the egress proxy whose allow list is the
//      distribution's mirrors (helperEgress.js). The container is thrown away.
//   3. build: `docker build --network none` with the classic builder
//      (DOCKER_BUILDKIT=0): FROM <repo>@<digest>, COPY the downloaded files to
//      /tmp/appcrane-pkglayer, one RUN that installs from there with the
//      network off (apk --no-network, apt-get --no-download) and removes the
//      directory, and the base's User restored. BuildKit refuses a custom
//      network for RUN ("network mode ... not supported by buildkit"), which is
//      why the download is a separate confined run and the build has no network
//      at all; and the production hosts have no buildx (Docker 29.1.3, `docker
//      buildx`: unknown command, measured 2026-12-14), so RUN --mount is not
//      available and the files are copied. The COPY layer keeps their bytes.
// Then verify: a confined run of the built image compares each package with
// its fixed version using the distribution's own comparator (apk version -t,
// dpkg --compare-versions) and lists every installed package, so a package the
// upgrade removed is caught too; and the built image's config must equal the
// base's (entrypoint, cmd, env, user, volumes, ports, labels, workdir, ...).
//
// Every argv is fixed: package names and versions are checked against strict
// patterns and passed as positional arguments to a constant script.

import { execFile } from 'child_process';
import { mkdtemp, mkdir, writeFile, rm, chmod } from 'fs/promises';
import { join, resolve } from 'path';
import { createHash } from 'crypto';
import { OOM_APP_FLAG } from '../oomPriority.js';
import { CPU_APP_FLAG, buildResourceArgs } from '../cpuPriority.js';
import { compareVersions } from '../appScan.js';

export const OS_MANAGERS = Object.freeze({ alpine: 'apk', debian: 'apt', ubuntu: 'apt' });

// The distributions' own mirrors, as the official images write them.
export const MIRRORS = Object.freeze({
  alpine: ['dl-cdn.alpinelinux.org'],
  debian: ['deb.debian.org', 'security.debian.org'],
  ubuntu: ['archive.ubuntu.com', 'security.ubuntu.com', 'ports.ubuntu.com'],
});

const PKG_NAME = /^[a-z0-9][a-z0-9+._-]{0,127}$/;
const PKG_VERSION = /^[A-Za-z0-9][A-Za-z0-9.+~:_-]{0,127}$/;
const USER_RE = /^[A-Za-z0-9._-]{1,64}(?::[A-Za-z0-9._-]{1,64})?$/;
const DIGEST_REF = /^[a-z0-9][a-z0-9._\/:-]*@sha256:[a-f0-9]{64}$/;
export const PKG_DIR = '/tmp/appcrane-pkglayer';

export class LayerRefused extends Error {
  constructor(message) { super(message); this.code = 'LAYER_REFUSED'; }
}

/**
 * Which packages to upgrade: the findings in one OS ecosystem that carry an
 * eligible advisory and a published fixed version. Returns
 * { distro, manager, packages: [{ name, installed, fixed, ids }], advisories }
 * or { reason } when there is nothing a layer can do.
 */
export function planPackageUpgrades(findings, eligibleIds) {
  const eligible = eligibleIds instanceof Set ? eligibleIds : new Set(eligibleIds || []);
  const byDistro = new Map();
  for (const f of findings || []) {
    if (!OS_MANAGERS[f?.ecosystem] || !f.fixed) continue;
    const ids = (f.ids || []).filter((id) => eligible.has(id));
    if (!ids.length) continue;
    if (!byDistro.has(f.ecosystem)) byDistro.set(f.ecosystem, new Map());
    const pkgs = byDistro.get(f.ecosystem);
    const prev = pkgs.get(f.name);
    if (prev) {
      prev.ids = [...new Set([...prev.ids, ...ids])];
      let newer = false;
      try { newer = compareVersions(f.fixed, prev.fixed) > 0; } catch { newer = false; }
      if (newer) prev.fixed = f.fixed;
      continue;
    }
    pkgs.set(f.name, { name: f.name, installed: f.version, fixed: f.fixed, ids });
  }
  if (!byDistro.size) return { reason: 'no eligible finding is in an alpine, debian or ubuntu package with a published fix' };
  if (byDistro.size > 1) return { reason: `the findings name packages of more than one distribution (${[...byDistro.keys()].join(', ')})` };
  const [[distro, pkgs]] = [...byDistro];
  const packages = [...pkgs.values()].sort((a, b) => (a.name < b.name ? -1 : 1));
  const bad = packages.filter((p) => !PKG_NAME.test(p.name) || !PKG_VERSION.test(p.fixed));
  if (bad.length) return { reason: `package names or versions AppCrane will not pass to ${OS_MANAGERS[distro]}: ${bad.map((p) => `${p.name} ${p.fixed}`).join(', ')}` };
  return { distro, manager: OS_MANAGERS[distro], packages, advisories: [...new Set(packages.flatMap((p) => p.ids))].sort() };
}

/** A stable key for one (base digest, distro, package set). */
export function layerKey(baseRef, distro, packages) {
  return createHash('sha256').update(`${baseRef}\n${distro}\n${packages.map((p) => `${p.name}>=${p.fixed}`).sort().join(',')}`).digest('hex').slice(0, 16);
}

/**
 * Hosts named by an image's repository files. `files` is { path: text }.
 * Returns { hosts: [host], bad: [why] }; an entry that is not an http(s) URL
 * (a local path, file:, cdrom:) is bad, since the fetch could not be confined
 * to a mirror for it.
 */
export function repoHosts(distro, files) {
  const hosts = new Set();
  const bad = [];
  const url = (u, where) => {
    const m = /^(https?):\/\/([^/\s:]+)(?::(\d+))?(\/\S*)?$/i.exec(u);
    if (!m) { bad.push(`${where}: ${u.slice(0, 120)}`); return; }
    if (m[3] && !['80', '443'].includes(m[3])) { bad.push(`${where}: port ${m[3]}`); return; }
    hosts.add(m[2].toLowerCase());
  };
  for (const [path, text] of Object.entries(files || {})) {
    for (const raw of String(text).split('\n')) {
      const line = raw.replace(/#.*$/, '').trim();
      if (!line) continue;
      if (OS_MANAGERS[distro] === 'apk') {
        url(line.replace(/^@\S+\s+/, ''), path);
      } else if (/^URIs:/i.test(line)) {
        for (const u of line.slice(5).trim().split(/\s+/)) url(u, path);
      } else if (/^deb(-src)?\s/.test(line)) {
        const rest = line.replace(/^deb(-src)?\s+/, '').replace(/^\[[^\]]*\]\s*/, '');
        url(rest.split(/\s+/)[0], path);
      }
    }
  }
  return { hosts: [...hosts].sort(), bad };
}

/** Refuses when a repository points anywhere but the distribution's mirrors. */
export function assertMirrors(distro, files) {
  const { hosts, bad } = repoHosts(distro, files);
  const allowed = new Set(MIRRORS[distro] || []);
  const foreign = hosts.filter((h) => !allowed.has(h));
  if (bad.length || foreign.length) {
    throw new LayerRefused(`the image's package repositories are not only ${distro}'s own mirrors (${[...foreign, ...bad].join('; ')}), so the download could not be confined to them; a person must decide`);
  }
  if (!hosts.length) throw new LayerRefused(`the image names no ${distro} package repository`);
  return hosts;
}

/** The proxy's allow lists for these hosts: CONNECT to :443, plain GET to :80. */
export function egressFor(hosts) {
  return { allow: hosts.map((h) => `${h}:443`), httpAllow: hosts.map((h) => `${h}:80`) };
}

/** The generated Dockerfile. `user` is the base's Config.User, '' when unset. */
export function layerDockerfile({ baseRef, manager, packages, user }) {
  if (!DIGEST_REF.test(baseRef)) throw new LayerRefused(`the base is not a digest-pinned reference: ${baseRef}`);
  if (user && !USER_RE.test(user)) throw new LayerRefused(`the image's user ${JSON.stringify(user)} cannot be restored safely`);
  const names = packages.map((p) => p.name);
  if (!names.length || !names.every((n) => PKG_NAME.test(n))) throw new LayerRefused('no valid package to upgrade');
  const lines = [`FROM ${baseRef}`];
  if (user) lines.push('USER 0');
  lines.push(`COPY pkg ${PKG_DIR}/`);
  lines.push(`RUN ${JSON.stringify(['sh', '-c', manager === 'apk' ? INSTALL_APK : INSTALL_APT, 'sh', ...names])}`);
  if (user) lines.push(`USER ${user}`);
  return `${lines.join('\n')}\n`;
}

// Package names arrive as positional arguments; the copied files are removed
// in the same RUN so they are not in the upgrade's own layer.
const INSTALL_APK = `set -e; apk --cache-dir ${PKG_DIR}/cache --no-network upgrade "$@"; rm -rf ${PKG_DIR}`;
const INSTALL_APT = `set -e; apt-get -o Dir::State::Lists=${PKG_DIR}/lists -o Dir::Cache=${PKG_DIR}/cache -o Dir::Cache::Archives=${PKG_DIR}/archives `
  + `-o APT::Sandbox::User=root -o Debug::NoLocking=1 install -y --no-download --no-remove --only-upgrade --no-install-recommends "$@"; rm -rf ${PKG_DIR}`;

const confined = (network) => [
  '--pull', 'never',
  '--network', network,
  '--user', '0:0',
  '--cap-drop', 'ALL',
  '--security-opt', 'no-new-privileges',
  '--pids-limit', '128',
];

const READ_SCRIPT = [
  'echo "==> /etc/os-release"; cat /etc/os-release 2>/dev/null',
  'for f in /etc/apk/repositories /etc/apt/sources.list /etc/apt/sources.list.d/*; do [ -f "$f" ] && { echo "==> $f"; cat "$f"; }; done',
  'echo "==> installed"',
  'if command -v apk >/dev/null 2>&1; then apk info 2>/dev/null; elif command -v dpkg-query >/dev/null 2>&1; then dpkg-query -W -f "\\${Package}\\n" 2>/dev/null; fi',
].join('\n');

/** `docker run` that prints the base's os-release, repositories and installed packages. */
export function readArgs(baseRef) {
  return ['run', '--rm', OOM_APP_FLAG, CPU_APP_FLAG, ...confined('none'), '--read-only', '--memory', '64m', '--entrypoint', 'sh', baseRef, '-c', READ_SCRIPT];
}

/** Parse readArgs' output: { osId, files: { path: text }, installed: [name] }. */
export function parseRead(out) {
  const sections = {};
  let cur = null;
  for (const line of String(out).split('\n')) {
    const m = /^==> (.+)$/.exec(line);
    if (m) { cur = m[1]; sections[cur] = []; continue; }
    if (cur) sections[cur].push(line);
  }
  const os = (sections['/etc/os-release'] || []).find((l) => /^ID=/.test(l)) || '';
  const osId = os.slice(3).replace(/^"|"$/g, '').trim() || null;
  const files = {};
  for (const [k, v] of Object.entries(sections)) if (k.startsWith('/etc/ap')) files[k] = v.join('\n');
  const installed = (sections.installed || []).map((l) => l.trim()).filter(Boolean);
  return { osId, files, installed };
}

export const FETCH_CAPS = ['CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'FSETID'];
const FETCH_APK = 'set -eu; p=$1; shift; export http_proxy="$p" https_proxy="$p"; mkdir -p /out/cache; apk --cache-dir /out/cache update -q; apk --cache-dir /out/cache upgrade -q "$@" >/dev/null';
const APT_FETCH_OPTS = '-o Dir::State::Lists=/out/lists -o Dir::Cache=/out/cache -o Dir::Cache::Archives=/out/archives '
  + '-o APT::Sandbox::User=root -o Debug::NoLocking=1 -o "Acquire::http::Proxy=$p" -o "Acquire::https::Proxy=$p"';
const FETCH_APT = `set -eu; p=$1; shift; mkdir -p /out/lists/partial /out/archives/partial /out/cache; `
  + `apt-get ${APT_FETCH_OPTS} update -qq; `
  + `apt-get ${APT_FETCH_OPTS} install -y -qq --download-only --no-remove --only-upgrade --no-install-recommends "$@" >/dev/null`;

/** `docker run` that downloads the index and packages into `outDir`, through the proxy only. */
export function fetchArgs({ baseRef, manager, packages, network, proxyUrl, outDir }) {
  if (!/^http:\/\/[a-z0-9-]+:\d{2,5}$/.test(proxyUrl)) throw new Error(`refusing proxy url ${proxyUrl}`);
  return [
    'run', '--rm', OOM_APP_FLAG, CPU_APP_FLAG, ...confined(network), '--memory', '512m',
    // apk fills its cache by running the upgrade in this throwaway container,
    // which extracts files owned by other users (nginx's var/lib/nginx/* in
    // bookstack: "Permission denied" with no capabilities, measured).
    ...FETCH_CAPS.flatMap((c) => ['--cap-add', c]),
    '-v', `${outDir}:/out`,
    '--entrypoint', 'sh', baseRef, '-c', manager === 'apk' ? FETCH_APK : FETCH_APT, 'sh', proxyUrl, ...packages.map((p) => p.name),
  ];
}

// The version is read from apk's own database, not `apk info -v`: apk-tools
// 2.14 prints the description there, not name-version (measured on
// alpine:3.20.0). /lib/apk/db/installed is the same format under apk-tools 3.0
// (alpine:3.24).
const VERIFY_APK = 'set -u; while [ $# -gt 1 ]; do n=$1; f=$2; shift 2; '
  + 'v=$(awk -v n="$n" \'/^P:/{p=substr($0,3)} /^V:/{if(p==n)print substr($0,3)}\' /lib/apk/db/installed | head -n1); '
  + 'if [ -z "$v" ]; then echo "pkg $n - missing"; else echo "pkg $n $v $(apk version -t "$v" "$f")"; fi; done; echo "==> installed"; apk info 2>/dev/null';
const VERIFY_APT = 'set -u; while [ $# -gt 1 ]; do n=$1; f=$2; shift 2; for v in $(dpkg-query -W -f "\\${Version}\\n" "$n" 2>/dev/null); do '
  + 'if dpkg --compare-versions "$v" ge "$f"; then r=">="; else r="<"; fi; echo "pkg $n $v $r"; done; '
  + 'dpkg-query -W "$n" >/dev/null 2>&1 || echo "pkg $n - missing"; done; echo "==> installed"; dpkg-query -W -f "\\${Package}\\n"';

/** `docker run` of the built image that compares each package with its fixed version. */
export function verifyArgs({ image, manager, packages }) {
  return [
    'run', '--rm', OOM_APP_FLAG, CPU_APP_FLAG, ...confined('none'), '--read-only', '--memory', '64m',
    '--entrypoint', 'sh', image, '-c', manager === 'apk' ? VERIFY_APK : VERIFY_APT, 'sh',
    ...packages.flatMap((p) => [p.name, p.fixed]),
  ];
}

/**
 * Judge verifyArgs' output. Every package must be present and at or above its
 * fixed version, and nothing installed in the base may be gone.
 * Returns { ok, versions: { name: version }, problems: [why] }.
 */
export function judgeVerify(out, packages, baseInstalled = []) {
  const versions = {};
  const problems = [];
  const seen = new Map();
  let installed = null;
  for (const line of String(out).split('\n')) {
    if (line === '==> installed') { installed = []; continue; }
    if (installed) { if (line.trim()) installed.push(line.trim()); continue; }
    const m = /^pkg (\S+) (\S+) (\S+)$/.exec(line.trim());
    if (!m) continue;
    const [, name, version, cmp] = m;
    if (!seen.has(name)) seen.set(name, []);
    seen.get(name).push({ version, cmp });
  }
  for (const p of packages) {
    const rows = seen.get(p.name) || [];
    if (!rows.length || rows.some((r) => r.version === '-')) { problems.push(`${p.name} is not installed in the built image`); continue; }
    for (const r of rows) {
      if (r.cmp === '<') problems.push(`${p.name} is ${r.version}, below the fixed ${p.fixed}`);
      else if (!['=', '>', '>='].includes(r.cmp)) problems.push(`${p.name} ${r.version} could not be compared with ${p.fixed} (${r.cmp})`);
    }
    versions[p.name] = rows.map((r) => r.version).join(',');
  }
  if (installed === null) problems.push('the built image did not list its installed packages');
  else {
    const now = new Set(installed);
    const gone = baseInstalled.filter((n) => !now.has(n));
    if (gone.length) problems.push(`the upgrade removed ${gone.length} package(s): ${gone.slice(0, 10).join(', ')}`);
  }
  return { ok: problems.length === 0, versions, problems };
}

// Config fields that decide how the container runs. The layer must leave all
// of them as the base has them.
export const CONFIG_FIELDS = ['User', 'Entrypoint', 'Cmd', 'Env', 'WorkingDir', 'Volumes', 'ExposedPorts', 'Labels', 'StopSignal', 'Healthcheck', 'Shell', 'OnBuild', 'ArgsEscaped'];

/** Fields whose values differ between two `docker image inspect` Config objects. */
export function configDiff(base, built) {
  const norm = (v) => JSON.stringify(v === undefined || v === null || (Array.isArray(v) && !v.length) || (typeof v === 'object' && v && !Array.isArray(v) && !Object.keys(v).length) || v === '' || v === false ? null : v);
  return CONFIG_FIELDS.filter((k) => norm(base?.[k]) !== norm(built?.[k]));
}

/** The local tag a layer is built under. */
export function layerTag(slug, key) {
  return `appcrane-pkglayer-${String(slug).toLowerCase().replace(/[^a-z0-9-]/g, '-')}:${key}`;
}

const defaultDocker = (args, { timeout = 10 * 60_000, env } = {}) => new Promise((res, rej) => {
  execFile('docker', args, { timeout, maxBuffer: 16 * 1024 * 1024, ...(env ? { env } : {}) }, (err, stdout, stderr) => (err
    ? rej(Object.assign(new Error(`docker ${args[0]} failed: ${String(stderr || err.message).trim().split('\n').slice(-3).join(' | ').slice(0, 600)}`), { code: err.code }))
    : res(String(stdout))));
});

const defaults = {
  docker: defaultDocker,
  startProxy: async (a) => (await import('./helperEgress.js')).startHelperProxy(a),
  withBuild: async (fn) => (await import('../buildGate.js')).withBuild(fn),
  scratchRoot: () => join(resolve(process.env.DATA_DIR || './data'), 'auto-patch', 'pkg-layers'),
};
let testDeps = null;
/** Test seam. */
export function _setPackageLayerDepsForTests(d) { testDeps = d; }
const dep = () => ({ ...defaults, ...(testDeps || {}) });

async function inspectConfig(docker, ref) {
  const out = await docker(['image', 'inspect', '--format', '{{json .Config}}', ref], { timeout: 60_000 });
  return JSON.parse(out.trim() || 'null') || {};
}

/**
 * Build and verify the layer. Returns { layerRef, imageId, versions, hosts }.
 * Throws LayerRefused for anything a person must decide, Error for a failure
 * that may pass on a retry (mirror unreachable, build error). Leaves no tag
 * behind when it fails.
 */
export async function buildPackageLayer({ slug, baseRef, distro, packages, onLog = () => {} }) {
  const d = dep();
  const manager = OS_MANAGERS[distro];
  if (!manager) throw new LayerRefused(`no package manager AppCrane knows for ${distro}`);
  if (!DIGEST_REF.test(baseRef)) throw new LayerRefused(`the base is not a digest-pinned reference: ${baseRef}`);

  let read;
  try {
    read = parseRead(await d.docker(readArgs(baseRef), { timeout: 120_000 }));
  } catch (e) {
    throw new LayerRefused(`the image's package setup could not be read (${e.message}); an image with no shell cannot take a package layer`);
  }
  if (read.osId !== distro) throw new LayerRefused(`the scan says ${distro} but the image's /etc/os-release says ${read.osId || 'nothing'}`);
  const hosts = assertMirrors(distro, read.files);
  const baseConfig = await inspectConfig(d.docker, baseRef);
  const user = typeof baseConfig.User === 'string' ? baseConfig.User : '';
  const dockerfile = layerDockerfile({ baseRef, manager, packages, user });

  const key = layerKey(baseRef, distro, packages);
  const tag = layerTag(slug, key);
  await mkdir(d.scratchRoot(), { recursive: true, mode: 0o700 });
  const scratch = await mkdtemp(join(d.scratchRoot(), 'build-'));
  let built = false;
  try {
    const ctx = join(scratch, 'ctx');
    const pkgDir = join(ctx, 'pkg');
    await mkdir(pkgDir, { recursive: true });
    // Root in the fetch container has no DAC_OVERRIDE, so the mount must be
    // writable by anyone; the scratch directory above it is 0700.
    await chmod(pkgDir, 0o777);

    onLog(`Downloading ${packages.map((p) => p.name).join(', ')} from ${hosts.join(', ')} (confined)`);
    const proxy = await d.startProxy({ tool: 'OS package', ...egressFor(hosts), scratch });
    try {
      await d.docker(fetchArgs({ baseRef, manager, packages, network: proxy.network, proxyUrl: proxy.url, outDir: pkgDir }), { timeout: 15 * 60_000 });
    } finally {
      await proxy.stop();
    }

    await writeFile(join(ctx, 'Dockerfile'), dockerfile);
    onLog(`Building the layer on ${baseRef} with no network`);
    // The classic builder, always: it is the only one on hosts without buildx,
    // so it is the one every host runs and the one the tests run.
    await d.withBuild(() => d.docker(['build', '--network', 'none', '--pull=false', '--force-rm', '-q', '-t', tag, ...buildResourceArgs(), ctx],
      { timeout: 20 * 60_000, env: { ...process.env, DOCKER_BUILDKIT: '0' } }));
    built = true;

    const diff = configDiff(baseConfig, await inspectConfig(d.docker, tag));
    if (diff.length) throw new LayerRefused(`the built layer changed the image's ${diff.join(', ')}; it was not used`);

    const v = judgeVerify(await d.docker(verifyArgs({ image: tag, manager, packages }), { timeout: 120_000 }), packages, read.installed);
    if (!v.ok) throw new LayerRefused(`the built layer did not pass its check: ${v.problems.join('; ')}`);
    const imageId = (await d.docker(['image', 'inspect', '--format', '{{.Id}}', tag], { timeout: 60_000 })).trim();
    onLog(`Layer ${tag} verified: ${Object.entries(v.versions).map(([n, ver]) => `${n} ${ver}`).join(', ')}`);
    return { layerRef: tag, imageId, versions: v.versions, hosts, dockerfile };
  } catch (e) {
    if (built) { try { await d.docker(['rmi', tag], { timeout: 60_000 }); } catch (_) {} }
    throw e;
  } finally {
    await rm(scratch, { recursive: true, force: true }).catch(() => {});
  }
}
