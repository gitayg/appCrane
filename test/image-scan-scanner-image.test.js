import { test, beforeEach, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// APPCRANE_TRIVY_IMAGE (imageScan.js scannerImage): the route to a FIPS build
// of Trivy, which upstream does not publish. Every place the scanner image is
// named (presence check, pull, warm-up, vulnerability scan, SBOM) takes the
// override; an invalid or unpinned value is refused with a reason and never
// replaced by the upstream default. The presence check and pull go through the
// module's docker seam; the scan and the SBOM run a recording `docker` shim on
// PATH.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-scanner-image-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';
delete process.env.APPCRANE_TRIVY_IMAGE;

const SHIM_DIR = join(ROOT, 'bin');
const ARGV_DIR = join(ROOT, 'docker-calls');
mkdirSync(SHIM_DIR, { recursive: true });
mkdirSync(ARGV_DIR, { recursive: true });
writeFileSync(
  join(SHIM_DIR, 'docker'),
  '#!/usr/bin/env node\n'
  + 'const { writeFileSync, mkdtempSync, chmodSync } = require("fs");\n'
  + 'const { join } = require("path");\n'
  + 'const argv = process.argv.slice(2);\n'
  + 'writeFileSync(join(process.env.CRANE_TEST_DOCKER_DIR, "call." + process.pid + "." + Date.now() + "." + Math.random().toString(36).slice(2)), JSON.stringify(argv));\n'
  + 'const zero = "sha256:" + "0".repeat(64);\n'
  + 'if (argv[0] === "image" && argv[1] === "inspect") {\n'
  + '  const fmt = argv.join(" ");\n'
  + '  if (fmt.includes("{{.Size}}")) process.stdout.write(zero + "|1000\\n");\n'
  + '  else if (fmt.includes("RepoTags")) process.stdout.write("[\\"x:1\\"]|[]|amd64\\n");\n'
  + '  else process.stdout.write(zero + "\\n");\n'
  + '  process.exit(0);\n'
  + '}\n'
  + 'if (argv[0] === "network" && argv[1] === "inspect") { process.stdout.write("false|172.20.0.0/16\\n"); process.exit(0); }\n'
  + 'if (argv[0] === "save") {\n'
  + '  const out = argv[argv.indexOf("-o") + 1];\n'
  + '  const d = mkdtempSync(out + ".m-");\n'
  + '  writeFileSync(join(d, "manifest.json"), JSON.stringify([{ Config: "blobs/sha256/" + "0".repeat(64), Layers: [] }]));\n'
  + '  require("child_process").execFileSync("tar", ["-cf", out, "-C", d, "manifest.json"]);\n'
  + '  chmodSync(out, 0o600);\n'
  + '  process.exit(0);\n'
  + '}\n'
  + 'if (argv[0] === "info") { process.stdout.write(JSON.stringify([["Backing Filesystem", "extfs"]]) + "\\n"); process.exit(0); }\n'
  + 'if (argv[0] === "run") {\n'
  + '  if (argv.includes("cyclonedx")) process.stdout.write(JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.6", metadata: { component: { name: "/scan/image.tar", type: "container" } }, components: [] }));\n'
  + '  else process.stdout.write(JSON.stringify({ SchemaVersion: 2, Results: [] }));\n'
  + '  process.exit(0);\n'
  + '}\n'
  + 'process.stdout.write("0123456789abcdef\\n");\n',
  { mode: 0o755 },
);
process.env.CRANE_TEST_DOCKER_DIR = ARGV_DIR;
process.env.PATH = `${SHIM_DIR}:${process.env.PATH}`;
const shimRuns = () => readdirSync(ARGV_DIR).map((f) => JSON.parse(readFileSync(join(ARGV_DIR, f), 'utf8'))).filter((a) => a[0] === 'run');

const { initDb } = await import('../server/db.js');
initDb();
const scan = await import('../server/services/imageScan.js');
const { runSbomTool } = await import('../server/services/imageTrust/sbom.js');

const FIPS_IMAGE = 'registry.example.test/security/trivy-fips:0.74.0';
const DIGEST_IMAGE = `registry.example.test/trivy-fips@sha256:${'b'.repeat(64)}`;
const ID = `sha256:${'a'.repeat(64)}`;
let calls = [];
let present = false;
const fake = async (args) => {
  calls.push(args);
  if (args[0] === 'image' && args[1] === 'inspect') {
    if (!present) throw Object.assign(new Error('No such image'), { stderr: `No such image: ${args[2]}` });
    return { stdout: `${ID}\n`, stderr: '' };
  }
  if (args[0] === 'pull') { present = true; return { stdout: '', stderr: '' }; }
  throw new Error(`unexpected docker ${args.join(' ')}`);
};

beforeEach(() => {
  delete process.env.APPCRANE_TRIVY_IMAGE;
  calls = [];
  present = false;
  scan._setScannerDockerForTests(fake);
  for (const f of readdirSync(ARGV_DIR)) rmSync(join(ARGV_DIR, f));
});
after(() => {
  scan._setScannerDockerForTests(null);
  rmSync(ROOT, { recursive: true, force: true });
});

test('scannerImage: unset or blank is the pinned upstream default; a pinned tag or digest is taken as given', () => {
  assert.equal(scan.scannerImage({}), scan.SCANNER_IMAGE);
  assert.equal(scan.scannerImage({ APPCRANE_TRIVY_IMAGE: '  ' }), scan.SCANNER_IMAGE);
  assert.equal(scan.scannerImage({ APPCRANE_TRIVY_IMAGE: ` ${FIPS_IMAGE} ` }), FIPS_IMAGE);
  assert.equal(scan.scannerImage({ APPCRANE_TRIVY_IMAGE: DIGEST_IMAGE }), DIGEST_IMAGE);
  assert.deepEqual(scan.scannerImageStatus({}), { image: scan.SCANNER_IMAGE, isDefault: true, error: null });
  assert.deepEqual(scan.scannerImageStatus({ APPCRANE_TRIVY_IMAGE: FIPS_IMAGE }), { image: FIPS_IMAGE, isDefault: false, error: null });
});

test('scannerImage refuses an invalid or unpinned reference instead of falling back to the default', () => {
  for (const bad of ['trivy-fips', 'trivy-fips:latest', 'Bad Image:1', '--privileged', 'a@b@sha256:1', `x@sha256:${'z'.repeat(64)}`, 'UPPER/trivy:1']) {
    assert.throws(() => scan.scannerImage({ APPCRANE_TRIVY_IMAGE: bad }), (e) => e.code === 'SCANNER_IMAGE_INVALID' && /APPCRANE_TRIVY_IMAGE/.test(e.message), bad);
    const st = scan.scannerImageStatus({ APPCRANE_TRIVY_IMAGE: bad });
    assert.equal(st.image, null, bad);
    assert.match(st.error, /APPCRANE_TRIVY_IMAGE/);
  }
});

test('the presence check, pull and warm-up use the override image', async () => {
  process.env.APPCRANE_TRIVY_IMAGE = FIPS_IMAGE;
  assert.deepEqual(await scan.ensureScanner({ allowPull: true }), { ok: true });
  assert.deepEqual(calls.map((a) => a.slice(0, 3)), [['image', 'inspect', FIPS_IMAGE], ['pull', FIPS_IMAGE], ['image', 'inspect', FIPS_IMAGE]]);
  calls = [];
  present = false;
  assert.deepEqual(await scan.warmScannerImage(), { ok: true, pulled: true });
  assert.ok(calls.every((a) => a.includes(FIPS_IMAGE)), JSON.stringify(calls));
  assert.ok(!calls.some((a) => a.includes(scan.SCANNER_IMAGE)));
});

test('an invalid override makes the scanner unavailable with the reason, and docker is never called', async () => {
  process.env.APPCRANE_TRIVY_IMAGE = 'trivy-fips:latest';
  const r = await scan.ensureScanner({ allowPull: true });
  assert.equal(r.ok, false);
  assert.match(r.reason, /^container image scanner unavailable: APPCRANE_TRIVY_IMAGE "trivy-fips:latest" is not pinned/);
  const w = await scan.warmScannerImage();
  assert.equal(w.ok, false);
  assert.match(w.error, /not pinned/);
  assert.deepEqual(calls, []);
  const sbom = await runSbomTool(ID, { allowPull: true });
  assert.equal(sbom.skipped, true);
  assert.match(sbom.error, /APPCRANE_TRIVY_IMAGE/);
  assert.deepEqual(shimRuns(), []);
});

test('the vulnerability scan and the SBOM run the override image', async () => {
  process.env.APPCRANE_TRIVY_IMAGE = FIPS_IMAGE;
  present = true;
  const run = await scan.runScanner(`x@sha256:${'c'.repeat(64)}`);
  assert.equal(run.ok, true, JSON.stringify(run));
  const sbom = await runSbomTool(ID, { allowPull: true });
  const runs = shimRuns();
  assert.equal(runs.length, 2, JSON.stringify(runs));
  for (const argv of runs) {
    assert.equal(argv[argv.indexOf('image') - 1], FIPS_IMAGE, JSON.stringify(argv));
    assert.ok(!argv.includes(scan.SCANNER_IMAGE));
  }
  assert.ok(runs.some((a) => a.includes('cyclonedx')), `SBOM run missing; sbom result ${JSON.stringify(sbom)}`);
});
