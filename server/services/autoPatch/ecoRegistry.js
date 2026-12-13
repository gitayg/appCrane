// When was a Go module version, a crate version or a PyPI release published,
// and is it withdrawn? The same two questions registry.js answers for npm, so
// the policy's cooldown and the replacement pick (pickVersion.js) hold for
// every ecosystem auto-patch handles.
//
//   Go:        proxy.golang.org /@v/<v>.info { Time }, /@v/list. Go has no
//              per-version deprecation the proxy reports (retractions live in
//              the module's latest go.mod), so `deprecated` is always null.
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

async function goVersionInfo(module, version) {
  const doc = await getJson(`${GO_PROXY}/${escapeGoModule(module)}/@v/${goV(version)}.info`, 'the Go module proxy');
  if (!doc) throw notPublished(`${module}@${goV(version)} is not on the Go module proxy`);
  const published = date(doc.Time);
  if (!published) throw new Error(`the Go module proxy has no time for ${module}@${goV(version)}`);
  return { published, deprecated: null };
}

async function goVersionList(module, { fixed } = {}) {
  const res = await fetch(`${GO_PROXY}/${escapeGoModule(module)}/@v/list`, { headers: { 'User-Agent': UA }, signal: AbortSignal.timeout(TIMEOUT_MS) });
  if (!res.ok) throw new Error(`the Go module proxy returned HTTP ${res.status} for ${module}`);
  const { compareVersions } = await import('../appScan.js');
  const major = fixed ? bareV(fixed).split('.')[0] : null;
  const versions = (await res.text()).split('\n').map((s) => s.trim()).filter((v) => /^v\d+\.\d+\.\d+$/.test(v)).map(bareV)
    .filter((v) => !fixed || (v.split('.')[0] === major && compareVersions(v, bareV(fixed)) > 0))
    .sort(compareVersions).slice(0, MAX_GO_INFO);
  const out = [];
  for (const v of versions) {
    const { published } = await goVersionInfo(module, v);
    out.push({ version: v, published, deprecated: null });
  }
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
