import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, rmSync, statSync, utimesSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// The SBOM step reads the image from a `docker save` tar, not the docker socket.
// Trivy's tar-read SBOM names the image after the tar path, gives the root a
// random bom-ref and knows no tags; sbomIdentity.js puts back what the socket
// run said. The expected values below are the socket run's real output on
// aquasec/trivy:0.74.0 (an alpine:3 image tagged aaprobe:0, sbomprobe:1 and
// zz.example.test/team/probe:2 on the containerd store), trimmed.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-sbomtar-'));
process.env.LOG_LEVEL = 'error';
const DATA_DIR = process.env.DATA_DIR;

const IMAGE_ID = 'sha256:0bd252b5fa98ed2532c75cb423c185cd14e3aa4048262c5a6c6e7a6cb0d171ad';
const CONFIG = 'sha256:e74fb238e14a9d8407d68281955f0ef9fb0748416880445b5e126a70cc9c13b3';
const DIGEST = IMAGE_ID.slice(7);
const IDENTITY = {
  repoTags: ['aaprobe:0', 'sbomprobe:1', 'zz.example.test/team/probe:2'],
  repoDigests: [`aaprobe@sha256:${DIGEST}`, `sbomprobe@sha256:${DIGEST}`, `zz.example.test/team/probe@sha256:${DIGEST}`],
  arch: 'arm64',
};
const PURL = `pkg:oci/aaprobe@sha256:${DIGEST}?arch=arm64&repository_url=index.docker.io%2Flibrary%2Faaprobe`;
const ROOT_UUID = '0a3d40da-eb96-4dda-a58b-c4a4715699d7';
const OS_UUID = '8a78f1d8-2d82-41c2-9d84-797ae40be8f4';
const P = 'aquasecurity:trivy:';

function tarBom(imageIdProp = CONFIG) {
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.7',
    metadata: {
      component: {
        'bom-ref': ROOT_UUID,
        type: 'container',
        name: '/scan/image.tar',
        properties: [
          { name: `${P}DiffID`, value: 'sha256:3d971ddbca237031066ab6609a11ae2e9e5b109da24d5c5d94d2e584dd94bd54' },
          { name: `${P}DiffID`, value: 'sha256:8c237f58d427ac4262091d0f24e13ae17a56ec4cb16869a308773c8a59d09929' },
          { name: `${P}ImageID`, value: imageIdProp },
          { name: `${P}SchemaVersion`, value: '2' },
          { name: `${P}Size`, value: '8944128' },
        ],
      },
    },
    components: [{ 'bom-ref': 'pkg:apk/alpine/musl@1.2.6-r3?arch=aarch64&distro=3.24.4', type: 'library', name: 'musl' }],
    dependencies: [
      { ref: ROOT_UUID, dependsOn: [OS_UUID] },
      { ref: OS_UUID, dependsOn: ['pkg:apk/alpine/musl@1.2.6-r3?arch=aarch64&distro=3.24.4'] },
    ],
  };
}

const { imagePurl, restoreImageIdentity } = await import('../server/services/imageTrust/sbomIdentity.js');

test('the image purl is rebuilt the way Trivy builds it from the first repo digest', () => {
  assert.equal(imagePurl(IDENTITY.repoDigests[0], 'arm64'), PURL);
  assert.equal(
    imagePurl(`python@sha256:${DIGEST}`, 'arm64'),
    `pkg:oci/python@sha256:${DIGEST}?arch=arm64&repository_url=index.docker.io%2Flibrary%2Fpython`,
  );
  // Measured on a ghcr.io image: the registry host is kept, the name is the last path part.
  assert.equal(
    imagePurl(`ghcr.io/example/team/link-agent@sha256:${DIGEST}`, 'arm64'),
    `pkg:oci/link-agent@sha256:${DIGEST}?arch=arm64&repository_url=ghcr.io%2Fexample%2Fteam%2Flink-agent`,
  );
  assert.equal(imagePurl(null, 'arm64'), null);
});

test('a tar-read SBOM gets back the identity the socket run gave it', () => {
  const { bom, error } = restoreImageIdentity(tarBom(), { imageId: IMAGE_ID, configDigest: CONFIG, tarName: '/scan/image.tar', identity: IDENTITY });
  assert.equal(error, undefined);
  const comp = bom.metadata.component;
  assert.deepEqual(Object.keys(comp), ['bom-ref', 'type', 'name', 'purl', 'properties']);
  assert.equal(comp['bom-ref'], PURL);
  assert.equal(comp.purl, PURL);
  assert.equal(comp.name, IMAGE_ID);
  assert.deepEqual(comp.properties.map((p) => `${p.name.slice(P.length)}=${p.value}`), [
    'DiffID=sha256:3d971ddbca237031066ab6609a11ae2e9e5b109da24d5c5d94d2e584dd94bd54',
    'DiffID=sha256:8c237f58d427ac4262091d0f24e13ae17a56ec4cb16869a308773c8a59d09929',
    `ImageID=${IMAGE_ID}`,
    'Reference=aaprobe:0',
    ...IDENTITY.repoDigests.map((d) => `RepoDigest=${d}`),
    ...IDENTITY.repoTags.map((t) => `RepoTag=${t}`),
    'SchemaVersion=2',
    'Size=8944128',
  ]);
  // The root's dependency entry follows its new bom-ref, and the list stays sorted by ref as Trivy writes it.
  assert.deepEqual(bom.dependencies.map((d) => d.ref), [OS_UUID, PURL]);
  assert.deepEqual(bom.dependencies[1].dependsOn, [OS_UUID]);
});

test('an SBOM that did not describe the exported tar is refused, not relabelled', () => {
  const other = `sha256:${'9'.repeat(64)}`;
  const r = restoreImageIdentity(tarBom(other), { imageId: IMAGE_ID, configDigest: CONFIG, tarName: '/scan/image.tar', identity: IDENTITY });
  assert.equal(r.bom, undefined);
  assert.match(r.error, /described sha256:9{64}, not the exported image sha256:e74f/);
});

// ---------------------------------------------------------------------------
// runSbomTool against a recording docker shim
// ---------------------------------------------------------------------------

const SHIM_DIR = join(DATA_DIR, 'bin');
const ARGV_DIR = join(DATA_DIR, 'docker-calls');
const BOM_FILE = join(DATA_DIR, 'bom.json');
mkdirSync(SHIM_DIR, { recursive: true });
mkdirSync(ARGV_DIR, { recursive: true });
writeFileSync(
  join(SHIM_DIR, 'docker'),
  '#!/usr/bin/env node\n'
  + 'const { writeFileSync, readFileSync, existsSync, mkdtempSync } = require("fs");\n'
  + 'const { execFileSync } = require("child_process");\n'
  + 'const { join, dirname } = require("path");\n'
  + 'const argv = process.argv.slice(2);\n'
  + 'const f = join(process.env.CRANE_TEST_DOCKER_DIR, "call." + process.pid + "." + Date.now() + "." + Math.random().toString(36).slice(2));\n'
  + 'writeFileSync(f, JSON.stringify(argv));\n'
  + 'if (argv[0] === "image" && argv[1] === "inspect") {\n'
  + '  if (argv.join(" ").includes("RepoTags")) { process.stdout.write(process.env.CRANE_TEST_IDENTITY + "\\n"); process.exit(0); }\n'
  + '  if (argv.join(" ").includes("{{.Size}}")) { process.stdout.write(process.env.CRANE_TEST_IMAGE_ID + "|" + (process.env.CRANE_TEST_IMAGE_SIZE || "1000") + "\\n"); process.exit(0); }\n'
  + '  process.stdout.write("sha256:" + "0".repeat(64) + "\\n"); process.exit(0);\n'
  + '}\n'
  + 'if (argv[0] === "info") {\n'
  + '  process.stdout.write(process.env.CRANE_TEST_STORE === "classic" ? \'[["Backing Filesystem","extfs"],["Supports d_type","true"]]\\n\' : \'[["driver-type","io.containerd.snapshotter.v1"]]\\n\');\n'
  + '  process.exit(0);\n'
  + '}\n'
  + 'if (argv[0] === "save") {\n'
  + '  const out = argv[argv.indexOf("-o") + 1];\n'
  + '  const d = mkdtempSync(join(dirname(out), "m-"));\n'
  + '  writeFileSync(join(d, "manifest.json"), JSON.stringify([{ Config: "blobs/sha256/" + process.env.CRANE_TEST_CONFIG.slice(7), RepoTags: null, Layers: [] }]));\n'
  + '  execFileSync("tar", ["-cf", out, "-C", d, "manifest.json"]);\n'
  // docker save writes its tar 0600 whatever the umask (measured, Docker 29.9 and 29.10.1).
  + '  require("fs").chmodSync(out, 0o600);\n'
  + '  process.exit(0);\n'
  + '}\n'
  + 'if (argv[0] === "run") {\n'
  + '  const bind = argv.find((a) => a.endsWith(":/scan/image.tar:ro"));\n'
  + '  const tar = bind && bind.split(":")[0];\n'
  + '  const mode = (p) => (require("fs").statSync(p).mode & 0o777).toString(8);\n'
  + '  writeFileSync(f + ".tar", JSON.stringify({ bind, exists: !!tar && existsSync(tar), modes: tar && existsSync(tar) ? [mode(dirname(dirname(tar))), mode(dirname(tar)), mode(tar)] : null }));\n'
  + '  if (process.env.CRANE_TEST_SCAN_FATAL) { process.stderr.write(process.env.CRANE_TEST_SCAN_FATAL + "\\n"); process.exit(1); }\n'
  + '  process.stdout.write(readFileSync(process.env.CRANE_TEST_BOM_FILE, "utf8")); process.exit(0);\n'
  + '}\n'
  + 'process.stdout.write("\\n");\n',
  { mode: 0o755 },
);
process.env.CRANE_TEST_DOCKER_DIR = ARGV_DIR;
process.env.CRANE_TEST_BOM_FILE = BOM_FILE;
process.env.CRANE_TEST_CONFIG = CONFIG;
process.env.CRANE_TEST_IMAGE_ID = IMAGE_ID;
process.env.CRANE_TEST_IDENTITY = `${JSON.stringify(IDENTITY.repoTags)}|${JSON.stringify(IDENTITY.repoDigests)}|arm64`;
process.env.PATH = `${SHIM_DIR}:${process.env.PATH}`;

const { runSbomTool } = await import('../server/services/imageTrust/sbom.js');
const { _setStatfsForTests, requiredFreeBytes, MIN_FREE_BYTES } = await import('../server/services/trivyImageTar.js');
const ROOMY = async () => ({ bsize: 4096, blocks: 2 ** 30, bavail: 2 ** 29 });
const { SCANNER_IMAGE } = await import('../server/services/imageScan.js');
const TAR_ROOT = join(DATA_DIR, 'trivy-scan');

function calls(suffix) {
  return readdirSync(ARGV_DIR).filter((f) => (suffix ? f.endsWith(suffix) : !f.endsWith('.tar'))).map((f) => JSON.parse(readFileSync(join(ARGV_DIR, f), 'utf8')));
}
function reset() {
  for (const f of readdirSync(ARGV_DIR)) rmSync(join(ARGV_DIR, f));
  delete process.env.CRANE_TEST_SCAN_FATAL;
  delete process.env.CRANE_TEST_STORE;
  delete process.env.CRANE_TEST_IMAGE_SIZE;
  process.env.CRANE_TEST_CONFIG = CONFIG;
  _setStatfsForTests(ROOMY);
  writeFileSync(BOM_FILE, JSON.stringify(tarBom()));
}

test('the SBOM tool reads an exported tar with no docker socket, on the app network, and the tar is removed', async () => {
  reset();
  const r = await runSbomTool(IMAGE_ID, { allowPull: false });
  assert.equal(r.ok, true, r.error);
  assert.equal(r.bom.metadata.component.name, IMAGE_ID);
  assert.equal(r.bom.metadata.component['bom-ref'], PURL);

  const save = calls().filter((c) => c[0] === 'save');
  assert.equal(save.length, 1);
  assert.equal(save[0][save[0].length - 1], IMAGE_ID);
  const run = calls().filter((c) => c[0] === 'run');
  assert.equal(run.length, 1);
  const args = run[0];
  assert.ok(!args.some((a) => a.includes('docker.sock')), JSON.stringify(args));
  assert.equal(args[args.indexOf('--network') + 1], 'appcrane-apps');
  assert.ok(args.includes('--cap-drop=ALL') && args.includes('--read-only'), JSON.stringify(args));
  assert.equal(args[args.indexOf('--security-opt') + 1], 'no-new-privileges');
  assert.equal(args[args.indexOf('--tmpfs') + 1], '/tmp');
  assert.ok(args.some((a) => a.endsWith(':/root/.cache/trivy')), 'the shared Trivy cache is still mounted');
  assert.deepEqual(args.slice(args.indexOf(SCANNER_IMAGE) + 1), ['image', '--quiet', '--format', 'cyclonedx', '--timeout', '290s', '--input', '/scan/image.tar']);

  const seen = calls('.tar');
  assert.equal(seen.length, 1);
  assert.equal(seen[0].exists, true, 'the tar was not there while Trivy ran');
  assert.deepEqual(readdirSync(TAR_ROOT), [], 'a tar directory was left behind');
  assert.equal(statSync(TAR_ROOT).mode & 0o777, 0o700);
});

// Trivy runs as root with --cap-drop=ALL: no CAP_DAC_OVERRIDE, so on a non-root
// install it needs others' read bit on the tar (docker save writes it 0600).
// The directories stay 0700: dockerd resolves the bind source as root, and the
// tar path is visible to every local user in `ps`.
test('a Trivy without capabilities can read the tar on a non-root install; other users cannot reach it: dirs 0700, tar 0644', async () => {
  reset();
  rmSync(TAR_ROOT, { recursive: true, force: true });
  mkdirSync(TAR_ROOT, { mode: 0o700 });
  const old = process.umask(0o077);
  let r;
  try { r = await runSbomTool(IMAGE_ID, { allowPull: false }); } finally { process.umask(old); }
  assert.equal(r.ok, true, r.error);
  const seen = calls('.tar');
  assert.equal(seen.length, 1);
  assert.deepEqual(seen[0].modes, ['700', '700', '644'], 'root, tar directory, tar');
  assert.match(seen[0].bind, /\/trivy-scan\/[0-9a-f]{32}\/image\.tar:/, 'the tar directory name is the 128-bit random one');
  assert.equal(statSync(TAR_ROOT).mode & 0o777, 0o700);
  assert.deepEqual(readdirSync(TAR_ROOT), []);
});

test('the free-space margin is a fixed 1 GiB on top of the image, whatever the disk size', () => {
  assert.equal(MIN_FREE_BYTES, 1024 ** 3);
  assert.equal(requiredFreeBytes(500), 500 + 1024 ** 3);
});

test('an image that would leave less than the margin free is refused before docker save, and one that just fits is saved', async () => {
  const bsize = 1;
  const blocks = 2000 * 1024 ** 3; // a 2 TB disk that is mostly full
  const size = 3 * 1024 ** 3;
  const needBlocks = requiredFreeBytes(size) / bsize;
  assert.ok(Number.isInteger(needBlocks));

  reset();
  process.env.CRANE_TEST_IMAGE_SIZE = String(size);
  _setStatfsForTests(async () => ({ bsize, blocks, bavail: needBlocks - 1 }));
  const refused = await runSbomTool(IMAGE_ID, { allowPull: false });
  assert.equal(refused.ok, false);
  assert.match(refused.error, new RegExp(`not enough free space to export ${IMAGE_ID} for scanning: ${(needBlocks - 1) * bsize} bytes free on ${TAR_ROOT}, ${needBlocks * bsize} needed`));
  assert.deepEqual(calls().filter((c) => c[0] === 'save' || c[0] === 'run'), [], 'a save or a Trivy run started');
  assert.deepEqual(readdirSync(TAR_ROOT), []);

  reset();
  process.env.CRANE_TEST_IMAGE_SIZE = String(size);
  _setStatfsForTests(async () => ({ bsize, blocks, bavail: needBlocks }));
  const fits = await runSbomTool(IMAGE_ID, { allowPull: false });
  assert.equal(fits.ok, true, fits.error);
  assert.equal(calls().filter((c) => c[0] === 'save').length, 1);
});

test('the free-space check reads the real filesystem the tar is written to', async () => {
  reset();
  _setStatfsForTests(null);
  process.env.CRANE_TEST_IMAGE_SIZE = String(2 ** 60);
  const r = await runSbomTool(IMAGE_ID, { allowPull: false });
  assert.equal(r.ok, false);
  assert.match(r.error, new RegExp(`not enough free space to export .* bytes free on ${TAR_ROOT}, \\d+ needed`));
  assert.deepEqual(calls().filter((c) => c[0] === 'save'), []);
});

test('on the classic image store a tar whose config is not the inspected image id is refused before Trivy runs', async () => {
  reset();
  process.env.CRANE_TEST_STORE = 'classic';
  const r = await runSbomTool(IMAGE_ID, { allowPull: false });
  assert.equal(r.ok, false);
  assert.match(r.error, new RegExp(`the exported tar of ${IMAGE_ID} holds ${CONFIG}, not the inspected image ${IMAGE_ID}`));
  assert.deepEqual(calls().filter((c) => c[0] === 'run'), [], 'Trivy ran on a tar that is not the image');
  assert.deepEqual(readdirSync(TAR_ROOT), []);
});

test('on the classic image store a tar whose config is the image id is scanned', async () => {
  reset();
  process.env.CRANE_TEST_STORE = 'classic';
  process.env.CRANE_TEST_CONFIG = IMAGE_ID;
  writeFileSync(BOM_FILE, JSON.stringify(tarBom(IMAGE_ID)));
  const r = await runSbomTool(IMAGE_ID, { allowPull: false });
  assert.equal(r.ok, true, r.error);
  assert.equal(calls().filter((c) => c[0] === 'run').length, 1);
});

test('a failed SBOM run still removes the tar and says why', async () => {
  reset();
  process.env.CRANE_TEST_SCAN_FATAL = 'FATAL boom';
  const r = await runSbomTool(IMAGE_ID, { allowPull: false });
  assert.equal(r.ok, false);
  assert.match(r.error, /^SBOM generation failed for sha256:0bd2.*FATAL boom/);
  assert.deepEqual(readdirSync(TAR_ROOT), []);
});

test('an SBOM whose ImageID is not the tar\'s config digest is an error, not an SBOM', async () => {
  reset();
  writeFileSync(BOM_FILE, JSON.stringify(tarBom(`sha256:${'9'.repeat(64)}`)));
  const r = await runSbomTool(IMAGE_ID, { allowPull: false });
  assert.equal(r.ok, false);
  assert.match(r.error, /not the exported image/);
});

test('a tar left by a process that died mid-scan is swept once it is older than any scan, a current one is kept', async () => {
  reset();
  const stale = join(TAR_ROOT, 'a'.repeat(32));
  const current = join(TAR_ROOT, 'b'.repeat(32));
  mkdirSync(stale, { mode: 0o700 });
  mkdirSync(current, { mode: 0o700 });
  writeFileSync(join(stale, 'image.tar'), 'tar');
  const twoHoursAgo = new Date(Date.now() - 2 * 60 * 60 * 1000);
  utimesSync(stale, twoHoursAgo, twoHoursAgo);
  const r = await runSbomTool(IMAGE_ID, { allowPull: false });
  assert.equal(r.ok, true, r.error);
  assert.deepEqual(readdirSync(TAR_ROOT), ['b'.repeat(32)]);
  rmSync(current, { recursive: true });
});
