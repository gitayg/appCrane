// FIPS state of the Go binaries AppCrane ships for FIPS mode (docs/FIPS-GO.md):
// Caddy, built with GOFIPS140 by infra/fips/caddy, and the Trivy image from
// infra/fips/trivy. Read from the binary itself, without Go installed: a Go
// executable carries its build information (`go version -m`) in a block that
// starts with the 14-byte magic "\xff Go buildinf:". Go 1.18+ writes the Go
// version and the module info inline after a 32-byte header, each prefixed by
// an unsigned varint length; the module info is wrapped in 16-byte sentinels.
// That is the layout src/debug/buildinfo/buildinfo.go reads.

import { open, readlink, readFile } from 'fs/promises';
import { execFile } from 'child_process';
import { promisify } from 'util';

const execFileAsync = promisify(execFile);

const MAGIC = Buffer.from('\xff Go buildinf:', 'latin1');
const HEADER = 32;
const FLAG_INLINE = 0x2;
const CHUNK = 1 << 20;
// Each read overlaps the next by this much, so a block (Trivy's runs to tens
// of KB of module lines) is whole in the chunk its magic is found in.
const MAX_BLOCK = 1 << 20;

// Go Cryptographic Module versions with a CMVP certificate, and the first Go
// release of each line that links the validated copy. go.dev/doc/security/fips140:
// v1.0.0 "is available from Go 1.24.8, Go 1.25.2, and Go 1.26"; v1.26.0 "is
// available from Go 1.26.12, Go 1.27.5, and Go 1.28. Previous versions of Go 1.26
// and Go 1.27 include an earlier iteration".
export const VALIDATED_MODULES = Object.freeze({
  'v1.0.0': { cert: 'CMVP #5247', minGo: { 24: 8, 25: 2, 26: 0 }, from: 26 },
  'v1.26.0': { cert: 'CMVP #5581', minGo: { 26: 12, 27: 5, 28: 0 }, from: 28 },
});

function readUvarint(buf, off) {
  let x = 0;
  let s = 0;
  for (let i = 0; i < 10; i++) {
    if (off + i >= buf.length) return null;
    const b = buf[off + i];
    if (b < 0x80) return { value: x + b * 2 ** s, next: off + i + 1 };
    x += (b & 0x7f) * 2 ** s;
    s += 7;
  }
  return null;
}

/** Parse a buildinfo block that starts at offset 0 of `buf`. Null when not one. */
export function parseBuildInfoBlock(buf) {
  if (buf.length < HEADER || !buf.subarray(0, MAGIC.length).equals(MAGIC)) return null;
  const flags = buf[15];
  if (!(flags & FLAG_INLINE)) return { goVersion: null, modinfo: null, error: 'pre-Go 1.18 buildinfo layout (pointer-based) is not read' };
  const v = readUvarint(buf, HEADER);
  if (!v || v.next + v.value > buf.length) return null;
  const goVersion = buf.toString('utf8', v.next, v.next + v.value);
  const m = readUvarint(buf, v.next + v.value);
  if (!m || m.next + m.value > buf.length) return null;
  let modinfo = buf.toString('latin1', m.next, m.next + m.value);
  if (modinfo.length >= 33 && modinfo[modinfo.length - 17] === '\n') modinfo = modinfo.slice(16, -16);
  return { goVersion, modinfo: Buffer.from(modinfo, 'latin1').toString('utf8') };
}

/** Parse the text `go version -m` prints after the first line. */
export function parseModinfo(text) {
  const out = { path: null, main: null, deps: {}, settings: {} };
  for (const line of String(text || '').split('\n')) {
    const f = line.split('\t');
    if (f[0] === 'path') out.path = f[1] || null;
    else if (f[0] === 'mod') out.main = { path: f[1], version: f[2] || null };
    else if (f[0] === 'dep') out.deps[f[1]] = f[2] || null;
    else if (f[0] === 'build' && f[1]) {
      const eq = f[1].indexOf('=');
      if (eq > 0) out.settings[f[1].slice(0, eq)] = f[1].slice(eq + 1);
    }
  }
  return out;
}

/**
 * Read the Go build information of an executable on disk.
 * @returns {Promise<{goVersion: string, path: string|null, main: object|null, deps: object, settings: object}|null>}
 *   null when the file is not a Go binary (no buildinfo magic).
 */
export async function readGoBuildInfo(file) {
  const fh = await open(file, 'r');
  try {
    const { size } = await fh.stat();
    const buf = Buffer.alloc(CHUNK + MAX_BLOCK);
    for (let pos = 0; pos < size; pos += CHUNK) {
      const { bytesRead } = await fh.read(buf, 0, buf.length, pos);
      const view = buf.subarray(0, bytesRead);
      for (let i = view.indexOf(MAGIC); i !== -1 && i < CHUNK; i = view.indexOf(MAGIC, i + 1)) {
        const p = parseBuildInfoBlock(view.subarray(i));
        if (p) return finish(p);
      }
    }
    return null;
  } finally {
    await fh.close();
  }
}

function finish(p) {
  if (p.error) return { goVersion: p.goVersion, path: null, main: null, deps: {}, settings: {}, error: p.error };
  return { goVersion: p.goVersion, ...parseModinfo(p.modinfo) };
}

// A from-source build (infra/fips/caddy) has a "(devel)" main module; the
// Caddy release is then the version of the caddy/v2 dependency.
function mainVersion(info) {
  const v = info.main?.version;
  if (v && v !== '(devel)') return v;
  return info.deps?.['github.com/caddyserver/caddy/v2'] || v || null;
}

function goRelease(goVersion) {
  const m = /^go1\.(\d+)(?:\.(\d+))?/.exec(String(goVersion || ''));
  return m ? { minor: Number(m[1]), patch: Number(m[2] || 0) } : null;
}

function fipsFromGodebug(godebug) {
  let value = null;
  for (const part of String(godebug || '').split(',')) {
    const [k, v] = part.trim().split('=');
    if (k === 'fips140') value = v ?? null;
  }
  return value;
}

/**
 * What a binary's build information says about its cryptographic module.
 * `module` is the GOFIPS140 value the toolchain recorded; `validated` is true
 * only for a module version with a CMVP certificate built by a Go release that
 * links the validated copy of it.
 */
export function fipsFromBuildInfo(info) {
  if (!info) return { goBinary: false, module: null, validated: false, cert: null, defaultMode: 'off', reason: 'not a Go binary' };
  const s = info.settings || {};
  const raw = s.GOFIPS140 || null;
  const defaultMode = fipsFromGodebug(s.DefaultGODEBUG) || (raw && raw !== 'off' ? 'on' : 'off');
  const base = { goBinary: true, goVersion: info.goVersion, module: raw, defaultMode, version: mainVersion(info) };
  if (!raw || raw === 'off') return { ...base, validated: false, cert: null, reason: 'built without GOFIPS140: the standard library cryptography, not a frozen module' };
  const name = raw.replace(/-[0-9a-f]{8}$/, '');
  const entry = VALIDATED_MODULES[name];
  if (!entry) return { ...base, validated: false, cert: null, reason: `GOFIPS140=${raw} is not a module version with a CMVP certificate` };
  const rel = goRelease(info.goVersion);
  const min = rel ? entry.minGo[rel.minor] : undefined;
  const ok = rel && (min !== undefined ? rel.patch >= min : rel.minor >= entry.from);
  if (!ok) return { ...base, validated: false, cert: null, reason: `${info.goVersion} links an earlier iteration of module ${name}, not the copy covered by ${entry.cert}` };
  return { ...base, validated: true, cert: entry.cert, reason: null };
}

/** fips140 in effect for a process: GODEBUG from its environment overrides the binary's default. */
export function effectiveFipsMode(buildFips, environ) {
  const env = String(environ || '').split(/\0|\n/).find((e) => e.startsWith('GODEBUG=')) || '';
  const fromEnv = fipsFromGodebug(env.slice('GODEBUG='.length));
  return fromEnv || buildFips.defaultMode || 'off';
}

const defaultDeps = {
  mainPid: async () => {
    const { stdout } = await execFileAsync('systemctl', ['show', 'caddy', '-p', 'MainPID', '--value'], { timeout: 5000 });
    const pid = Number(stdout.trim());
    return pid > 0 ? pid : null;
  },
  exePath: (pid) => readlink(`/proc/${pid}/exe`),
  environ: (pid) => readFile(`/proc/${pid}/environ`, 'latin1'),
  whichCaddy: async () => (await execFileAsync('sh', ['-c', 'command -v caddy'], { timeout: 5000 })).stdout.trim(),
  readBuildInfo: readGoBuildInfo,
};

/**
 * FIPS state of Caddy for Settings -> Cryptography. Prefers the running
 * process (systemd MainPID, its /proc exe and environment); falls back to the
 * caddy on PATH with `running: false`. Never throws.
 */
export async function caddyFipsStatus(deps = {}) {
  const d = { ...defaultDeps, ...deps };
  let pid = null;
  let binary = null;
  let environ = null;
  let running = false;
  try { pid = await d.mainPid(); } catch { pid = null; }
  if (pid) {
    try {
      binary = (await d.exePath(pid)).replace(/ \(deleted\)$/, '');
      running = true;
    } catch { binary = null; }
    try { environ = await d.environ(pid); } catch { environ = null; }
  }
  if (!binary) {
    try { binary = await d.whichCaddy(); } catch { binary = null; }
  }
  if (!binary) return { id: 'caddy', found: false, running: false, binary: null, fips: 'unknown', ok: false, detail: 'no caddy binary found' };
  let info;
  try { info = await d.readBuildInfo(binary); } catch (e) {
    return { id: 'caddy', found: true, running, binary, fips: 'unknown', ok: false, detail: `could not read ${binary}: ${e.message}` };
  }
  const build = fipsFromBuildInfo(info);
  const mode = running && environ !== null ? effectiveFipsMode(build, environ) : null;
  const ok = build.validated && (mode === null ? build.defaultMode !== 'off' : mode !== 'off');
  let detail;
  if (!build.validated) detail = build.reason;
  else if (mode === 'off') detail = `built with ${build.cert} module ${build.module}, but the running process has GODEBUG fips140=off`;
  else if (!running) detail = `Caddy is not running; the binary is built with ${build.cert} module ${build.module} (default fips140=${build.defaultMode})`;
  else if (mode === null) detail = `built with ${build.cert} module ${build.module}; the running process environment was not readable`;
  else detail = `Go Cryptographic Module ${build.module} (${build.cert}), fips140=${mode}`;
  return {
    id: 'caddy', found: true, running, binary, goVersion: build.goVersion || null, version: build.version || null,
    module: build.module, cert: build.cert, validated: build.validated, fips: mode ?? build.defaultMode, ok, detail,
  };
}

export default { VALIDATED_MODULES, parseBuildInfoBlock, parseModinfo, readGoBuildInfo, fipsFromBuildInfo, effectiveFipsMode, caddyFipsStatus };
