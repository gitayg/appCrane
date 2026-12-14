// When was a Go module version, a crate version or a PyPI release published,
// and is it withdrawn? The same two questions registry.js answers for npm, so
// the policy's cooldown and the replacement pick (pickVersion.js) hold for
// every ecosystem auto-patch handles.
//
//   Go:        proxy.golang.org /@v/<v>.info { Time }, /@v/list. A version
//              the module's author retracted is reported as deprecated
//              ("retracted by its author ..."); see goRetractions below.
//   crates.io: /api/v1/crates/<name>/<v> { created_at, yanked }; a yanked
//              version is reported as deprecated (cargo will not lock it).
//   PyPI:      /pypi/<name>/<v>/json, the earliest file upload time, and
//              `yanked` (PEP 592) as deprecated.
//
// Versions are returned in the form OSV uses for the ecosystem: Go without
// the leading "v".
//
// An error with `notPublished: true` means the registry answered that the
// version does not exist, which is a person's problem; any other error is the
// registry being unreachable, which is retried.

const TIMEOUT_MS = 20_000;
const UA = 'AppCrane auto-patch';
const GO_PROXY = 'https://proxy.golang.org';
const CRATES = 'https://crates.io/api/v1/crates';
const PYPI = 'https://pypi.org/pypi';
const MAX_GO_INFO = 25;

const notPublished = (msg) => Object.assign(new Error(msg), { notPublished: true });

async function getJson(url, what) {
  const res = await fetch(url, { headers: { Accept: 'application/json', 'User-Agent': UA }, signal: AbortSignal.timeout(TIMEOUT_MS) });
  if (res.status === 404 || res.status === 410) return null;
  if (!res.ok) throw new Error(`${what} returned HTTP ${res.status}`);
  return res.json();
}

const date = (t) => { const d = typeof t === 'string' ? new Date(t) : null; return d && !Number.isNaN(d.getTime()) ? d : null; };

/** The proxy's case-encoding of a module path: each capital is "!" + lower case. */
export function escapeGoModule(path) {
  return path.replace(/[A-Z]/g, (c) => `!${c.toLowerCase()}`);
}
const goV = (v) => (v.startsWith('v') ? v : `v${v}`);
const bareV = (v) => v.replace(/^v/, '');

// Retractions. The Go modules reference (https://go.dev/ref/mod, "retract
// directive"), relied on here:
//   "To retract a version, a module author should add a retract directive to
//    go.mod, then publish a new version containing that directive. ... The go
//    command loads and applies retractions from the version shown by
//    `go list -m -retracted $modpath@latest`."
//   "retract directives may be written with either a single version ... or
//    with a closed interval of versions with an upper and lower bound,
//    delimited by [ and ] ... multiple retract directives may be grouped
//    together in a block"
//   "A rationale comment may be written immediately above a retract directive
//    (without a blank line in between) or afterward on the same line. If a
//    comment appears above a block, it applies to all retract directives
//    within the block that don't have their own comments."
// And from its GOPROXY protocol section: "When resolving the latest version of
// a module, the go command will request $base/$module/@v/list, then, if no
// suitable versions are found, $base/$module/@latest", preferring "the
// semantically highest release version, the semantically highest pre-release
// version". So the go.mod read is that of the highest release in @v/list (the
// highest pre-release when there is no release), and @latest only when the list
// has no version at all. Retractions are applied before @latest is used, which
// is why @latest alone is not the source: the proxy may answer with a lower,
// unretracted version whose go.mod does not carry the retraction.
//
// Failing closed: when that go.mod cannot be read (proxy unreachable, an HTTP
// error, a list naming a version whose .mod is gone) the lookup throws a plain
// error, like any other registry failure in this file, so the worker defers and
// retries. It never answers "not retracted" without having read the go.mod.

const SEMVER = /^v(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$/;

/** Semantic-version precedence of two Go versions ("v1.2.3", "v1.2.3-pre"); build metadata ignored. */
export function compareGoSemver(a, b) {
  const x = SEMVER.exec(goV(a));
  const y = SEMVER.exec(goV(b));
  if (!x || !y) throw new Error(`not a Go semantic version: ${!x ? a : b}`);
  for (let i = 1; i <= 3; i++) if (Number(x[i]) !== Number(y[i])) return Number(x[i]) < Number(y[i]) ? -1 : 1;
  if (!x[4] || !y[4]) return x[4] === y[4] || (!x[4] && !y[4]) ? 0 : x[4] ? -1 : 1;
  const p = x[4].split('.');
  const q = y[4].split('.');
  for (let i = 0; i < Math.max(p.length, q.length); i++) {
    if (p[i] === undefined) return -1;
    if (q[i] === undefined) return 1;
    const pn = /^\d+$/.test(p[i]);
    const qn = /^\d+$/.test(q[i]);
    if (pn && qn) { if (Number(p[i]) !== Number(q[i])) return Number(p[i]) < Number(q[i]) ? -1 : 1; continue; }
    if (pn !== qn) return pn ? -1 : 1;
    if (p[i] !== q[i]) return p[i] < q[i] ? -1 : 1;
  }
  return 0;
}

const commentText = (s) => s.replace(/^\/\/\s?/, '').trim();
const unquoteV = (s) => s.trim().replace(/^"(.*)"$/, '$1');

/**
 * The retract directives of a go.mod: [{ low, high, rationale }], versions as
 * written (with "v"). Rationale is the comment above (no blank line between)
 * and on the same line, joined by newlines; a block's own comment applies to
 * the entries that have none.
 */
export function parseGoRetractions(text) {
  const out = [];
  let pending = [];
  let block = null;
  const spec = (body, raw) => {
    const m = /^\[\s*([^,\s]+)\s*,\s*([^\]\s]+)\s*\]$/.exec(body) || /^([^\s[\]]+)$/.exec(body);
    if (!m) throw new Error(`go.mod: cannot read the retraction ${JSON.stringify(raw.trim())}`);
    const low = unquoteV(m[1]);
    const high = unquoteV(m[2] ?? m[1]);
    for (const v of [low, high]) if (!SEMVER.test(v)) throw new Error(`go.mod: the retraction ${JSON.stringify(raw.trim())} names ${JSON.stringify(v)}, which is not a version`);
    return { low, high };
  };
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) { pending = []; continue; }
    if (line.startsWith('//')) { pending.push(commentText(line)); continue; }
    const at = line.indexOf('//');
    const body = (at >= 0 ? line.slice(0, at) : line).trim();
    const suffix = at >= 0 ? [commentText(line.slice(at))] : [];
    const own = [...pending, ...suffix].filter(Boolean);
    pending = [];
    if (block) {
      if (body === ')') { block = null; continue; }
      const r = spec(body, raw);
      out.push({ ...r, rationale: (own.length ? own : block.rationale).join('\n') });
      continue;
    }
    const m = /^retract(?:\s+|(?=\())(.*)$/.exec(body);
    if (!m) continue;
    const rest = m[1].trim();
    if (rest === '(') { block = { rationale: own }; continue; }
    out.push({ ...spec(rest, raw), rationale: own.join('\n') });
  }
  if (block) throw new Error('go.mod: a retract block is not closed');
  return out;
}

/** The retraction covering `version`, or null. */
export function retractionFor(retractions, version) {
  const v = goV(version);
  return retractions.find((r) => compareGoSemver(r.low, v) <= 0 && compareGoSemver(v, r.high) <= 0) || null;
}

const describeRetraction = (r, module, source) => `retracted by its author in the go.mod of ${module}@${source}${r.rationale ? `: "${r.rationale.replace(/\s+/g, ' ').slice(0, 200)}"` : ''}`;

async function goText(url, what) {
  const res = await fetch(url, { headers: { 'User-Agent': UA }, signal: AbortSignal.timeout(TIMEOUT_MS) });
  if (!res.ok) throw new Error(`${what} returned HTTP ${res.status}`);
  return res.text();
}

const goListText = (module) => goText(`${GO_PROXY}/${escapeGoModule(module)}/@v/list`, `the Go module proxy (the version list of ${module})`);

/** The version whose go.mod carries the module's retractions (see above). */
async function goRetractionSource(module, listText) {
  const all = listText.split('\n').map((s) => s.trim()).filter((v) => SEMVER.test(v));
  // A +incompatible version (a pre-modules v2+ tag) is a fallback only: go's
  // latest skips them when the module has go.mod, and their go.mod is a stub
  // the proxy writes, which carries no retraction (github.com/mattn/go-sqlite3
  // lists v2.0.3+incompatible, while its v1 go.mod retracts the v2 tags).
  const compatible = all.filter((v) => !v.endsWith('+incompatible'));
  const tagged = compatible.length ? compatible : all;
  const releases = tagged.filter((v) => !SEMVER.exec(v)[4]);
  const pool = releases.length ? releases : tagged;
  if (pool.length) return pool.sort(compareGoSemver).at(-1);
  const latest = await getJson(`${GO_PROXY}/${escapeGoModule(module)}/@latest`, 'the Go module proxy');
  if (typeof latest?.Version !== 'string' || !latest.Version) throw new Error(`the Go module proxy names no latest version of ${module}, so its retractions cannot be read`);
  return latest.Version;
}

/** { source, retractions } of the module, read from the go.mod of its latest version. */
async function goRetractions(module, listText) {
  const source = await goRetractionSource(module, listText ?? await goListText(module));
  const mod = await goText(`${GO_PROXY}/${escapeGoModule(module)}/@v/${source}.mod`, `the Go module proxy (the go.mod of ${module}@${source})`);
  return { source, retractions: parseGoRetractions(mod) };
}

const goWithdrawn = (r, module, version) => {
  const hit = retractionFor(r.retractions, version);
  return hit ? describeRetraction(hit, module, r.source) : null;
};

async function goPublished(module, version) {
  const doc = await getJson(`${GO_PROXY}/${escapeGoModule(module)}/@v/${goV(version)}.info`, 'the Go module proxy');
  if (!doc) throw notPublished(`${module}@${goV(version)} is not on the Go module proxy`);
  const published = date(doc.Time);
  if (!published) throw new Error(`the Go module proxy has no time for ${module}@${goV(version)}`);
  return published;
}

async function goVersionInfo(module, version) {
  const published = await goPublished(module, version);
  return { published, deprecated: goWithdrawn(await goRetractions(module), module, version) };
}

async function goVersionList(module, { fixed } = {}) {
  const listText = await goListText(module);
  const { compareVersions } = await import('../appScan.js');
  const major = fixed ? bareV(fixed).split('.')[0] : null;
  const versions = listText.split('\n').map((s) => s.trim()).filter((v) => /^v\d+\.\d+\.\d+$/.test(v)).map(bareV)
    .filter((v) => !fixed || (v.split('.')[0] === major && compareVersions(v, bareV(fixed)) > 0))
    .sort(compareVersions).slice(0, MAX_GO_INFO);
  const r = await goRetractions(module, listText);
  const out = [];
  for (const v of versions) out.push({ version: v, published: await goPublished(module, v), deprecated: goWithdrawn(r, module, v) });
  return out;
}

const yanked = (y, where) => (y ? `yanked on ${where}` : null);

async function cratesVersionInfo(name, version) {
  const doc = await getJson(`${CRATES}/${encodeURIComponent(name)}/${encodeURIComponent(version)}`, 'crates.io');
  if (!doc?.version) throw notPublished(`${name}@${version} is not on crates.io`);
  const published = date(doc.version.created_at);
  if (!published) throw new Error(`crates.io has no publish time for ${name}@${version}`);
  return { published, deprecated: yanked(doc.version.yanked, 'crates.io') };
}

async function cratesVersionList(name) {
  const out = [];
  let url = `${CRATES}/${encodeURIComponent(name)}/versions?per_page=100`;
  for (let page = 0; url && page < 20; page++) {
    const doc = await getJson(url, 'crates.io');
    if (!doc) throw notPublished(`${name} is not on crates.io`);
    for (const v of doc.versions || []) out.push({ version: v.num, published: date(v.created_at), deprecated: yanked(v.yanked, 'crates.io') });
    const next = doc.meta?.next_page;
    url = next ? `${CRATES}/${encodeURIComponent(name)}/versions${next}` : null;
  }
  return out;
}

const firstUpload = (files) => (files || []).map((f) => date(f.upload_time_iso_8601)).filter(Boolean).sort((a, b) => a - b)[0] || null;
const pyYank = (files, info) => {
  if (info?.yanked) return `yanked on PyPI${info.yanked_reason ? ` ("${String(info.yanked_reason).slice(0, 200)}")` : ''}`;
  return files?.length && files.every((f) => f.yanked) ? 'yanked on PyPI' : null;
};

async function pypiVersionInfo(name, version) {
  const doc = await getJson(`${PYPI}/${encodeURIComponent(name)}/${encodeURIComponent(version)}/json`, 'PyPI');
  if (!doc) throw notPublished(`${name}==${version} is not on PyPI`);
  const published = firstUpload(doc.urls);
  if (!published) throw notPublished(`${name}==${version} has no files on PyPI`);
  return { published, deprecated: pyYank(doc.urls, doc.info) };
}

async function pypiVersionList(name) {
  const doc = await getJson(`${PYPI}/${encodeURIComponent(name)}/json`, 'PyPI');
  if (!doc) throw notPublished(`${name} is not on PyPI`);
  return Object.entries(doc.releases || {}).map(([version, files]) => ({ version, published: firstUpload(files), deprecated: pyYank(files) }));
}

const BY_ECOSYSTEM = {
  Go: { info: goVersionInfo, list: goVersionList },
  'crates.io': { info: cratesVersionInfo, list: cratesVersionList },
  PyPI: { info: pypiVersionInfo, list: pypiVersionList },
};

export async function versionInfoFor(ecosystem, name, version) {
  const r = BY_ECOSYSTEM[ecosystem];
  if (!r) throw new Error(`no registry for ${ecosystem}`);
  return r.info(name, version);
}

export async function versionListFor(ecosystem, name, opts) {
  const r = BY_ECOSYSTEM[ecosystem];
  if (!r) throw new Error(`no registry for ${ecosystem}`);
  return r.list(name, opts);
}
