// Trivy describing a `docker save` tar names the image after the tar path, gives
// the root component a random bom-ref, and knows no tags or repo digests: they
// live in the daemon, not the tar. Its ImageID is the config digest it read,
// which is the daemon's image id on the classic store but not on the containerd
// store (there the id is the manifest digest). These are put back from the
// daemon so the SBOM reads as the socket run's did. Measured against that run on
// aquasec/trivy:0.74.0: name = the scanned argument, Reference = the first repo
// tag, one RepoTag/RepoDigest property per entry in daemon order, purl from the
// first repo digest (docker.io becomes index.docker.io, a one-part name gains
// library/), properties and dependencies sorted; the rest of the document was
// identical.

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const P = 'aquasecurity:trivy:';

/** { repoTags, repoDigests, arch } of a local image, from the daemon. Throws on failure. */
export async function daemonImageIdentity(imageId) {
  const { stdout } = await execFileAsync('docker', ['image', 'inspect', String(imageId), '--format', '{{json .RepoTags}}|{{json .RepoDigests}}|{{.Architecture}}'], { timeout: 15000 });
  const [tags, digests, arch] = String(stdout).trim().split('|');
  return { repoTags: JSON.parse(tags || 'null') || [], repoDigests: JSON.parse(digests || 'null') || [], arch: arch || '' };
}

/** The purl Trivy gives an image from its first repo digest, or null. */
export function imagePurl(repoDigest, arch) {
  const at = String(repoDigest || '').indexOf('@');
  if (at < 0) return null;
  const repo = repoDigest.slice(0, at);
  const digest = repoDigest.slice(at + 1);
  const parts = repo.split('/');
  let registry = 'index.docker.io';
  if (parts.length > 1 && (parts[0].includes('.') || parts[0].includes(':') || parts[0] === 'localhost')) registry = parts.shift();
  if (registry === 'docker.io') registry = 'index.docker.io';
  if (registry === 'index.docker.io' && parts.length === 1) parts.unshift('library');
  const path = parts.join('/');
  const qualifiers = [...(arch ? [`arch=${encodeURIComponent(arch)}`] : []), `repository_url=${encodeURIComponent(`${registry}/${path}`)}`];
  return `pkg:oci/${parts[parts.length - 1].toLowerCase()}@${digest}?${qualifiers.join('&')}`;
}

/**
 * Put the daemon's identity of `imageId` back on a tar-read SBOM. Refuses (returns
 * { error }) when Trivy's ImageID is not the tar's own config digest, i.e. when it
 * did not describe the exported image.
 */
export function restoreImageIdentity(bom, { imageId, configDigest, tarName, identity }) {
  const comp = bom?.metadata?.component;
  if (!comp) return { error: 'SBOM tool returned no metadata.component' };
  const props = Array.isArray(comp.properties) ? comp.properties : [];
  const described = props.find((p) => p.name === `${P}ImageID`)?.value || null;
  if (described && described !== configDigest) return { error: `the SBOM tool described ${described}, not the exported image ${configDigest}` };

  const { repoTags, repoDigests, arch } = identity;
  const keep = props.filter((p) => ![`${P}ImageID`, `${P}Reference`, `${P}RepoTag`, `${P}RepoDigest`].includes(p.name));
  const added = [
    ...(described ? [{ name: `${P}ImageID`, value: imageId }] : []),
    ...(repoTags[0] ? [{ name: `${P}Reference`, value: repoTags[0] }] : []),
    ...repoDigests.map((value) => ({ name: `${P}RepoDigest`, value })),
    ...repoTags.map((value) => ({ name: `${P}RepoTag`, value })),
  ];
  comp.properties = [...keep, ...added].map((p, i) => [p, i]).sort((a, b) => (a[0].name < b[0].name ? -1 : a[0].name > b[0].name ? 1 : a[1] - b[1])).map(([p]) => p);
  if (comp.name === tarName) comp.name = imageId;

  const purl = imagePurl(repoDigests[0], arch);
  if (purl) {
    const { 'bom-ref': oldRef, purl: _purl, type, name, ...rest } = comp;
    bom.metadata.component = { 'bom-ref': purl, type, name, purl, ...rest };
    for (const d of Array.isArray(bom.dependencies) ? bom.dependencies : []) {
      if (d.ref === oldRef) d.ref = purl;
      if (Array.isArray(d.dependsOn)) d.dependsOn = d.dependsOn.map((r) => (r === oldRef ? purl : r));
    }
    if (Array.isArray(bom.dependencies)) bom.dependencies.sort((a, b) => (a.ref < b.ref ? -1 : a.ref > b.ref ? 1 : 0));
  }
  return { bom };
}
