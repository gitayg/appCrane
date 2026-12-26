import { execFile, execFileSync, spawn } from 'child_process';
import { pipeline } from 'stream/promises';
import { createHmac, randomBytes } from 'crypto';
import { promisify } from 'util';
import { basename, dirname, isAbsolute, join } from 'path';
import { mkdirSync, lstatSync, readFileSync } from 'fs';
import { getDb } from '../db.js';
import {
  publicPortForApp, dataPlanePortForApp, effectiveDataPlaneProtocol, releasePendingPortAfterRecreate, CONTROL_PLANE_PORT,
} from './tcpIngress.js';
import { assertRunnableCommand, assertNoSymlinkBelow } from './containerRuntimeSpec.js';
import {
  volumeHelperArgs, parseVolumeHelperOutput, sharedVolumesRoot, subpathOf, HELPER_CAPS,
  volumesVolumeName, volumeSubpathMountArg, apiSupportsVolumeSubpath,
  HELPER_IMAGE, createTarGuard,
} from './volumeHelper.js';
import log from '../utils/logger.js';
import { deriveSecret } from './encryption.js';
import { runEnvArgs } from './runEnv.js';
import { dockerfileImages, onbuildReason } from './imageRefGuard.js';
import { admitContainer, reserveMemory, guaranteedMb } from './memoryAdmission.js';
import { startGuaranteeMb } from './memoryGuarantee.js';
import { markAwakeBySlug } from './envSleepState.js';
import { appMemorySwapMb } from './hostSwap.js';
import { OOM_APP_FLAG } from './oomPriority.js';
import { CPU_APP_FLAG, buildResourceArgs } from './cpuPriority.js';
import { assertNoRestoreInProgress } from './managedDbRestoreGuard.js';
import { prepareBuildBase, buildWithPullFallback, freshBaseTag, BASE_IMAGE_LABEL, BASE_DIGEST_LABEL } from './autoPatch/runtimeImages.js';
import { withBuild, withPrune } from './buildGate.js';

const execFileAsync = promisify(execFile);
// Imported rather than re-declared as 3000. v2.45.0's data-plane guard is
// "data_plane_port must not be the control-plane port", and tcpIngress.js is
// where that comparison happens — if the two constants ever drifted, the guard
// would compare against a number this file no longer publishes and the control
// plane could be exposed raw with every check still passing.
const CONTAINER_PORT = CONTROL_PLANE_PORT;
const APPCRANE_LABEL = 'appcrane=true';
export const IMAGE_REF_LABEL = 'appcrane.image.ref';
export const IMAGE_REF_FORMAT = `{{index .Config.Labels "${IMAGE_REF_LABEL}"}}|{{.Config.Image}}`;

/**
 * The environment every image build is spawned with (v2.78.2).
 *
 * Until now AppCrane set nothing, so the builder was whatever the host's docker
 * CLI happened to default to: BuildKit on a modern Docker Desktop, the classic
 * builder on an older Linux daemon. Two operators running the same AppCrane
 * release got two different builders, two different build-log formats and two
 * different build times, and neither of them chose it. That is an inherited
 * default masquerading as a decision.
 *
 * The decision is BuildKit ON. Measured on Docker 29.6.1 / buildx v0.35.0
 * (macOS, Apple silicon) against a ~126 MB Node image — Vite + React + express,
 * `npm ci` over a 9-dependency lockfile, then `vite build` — three runs each:
 *
 *              cold (no build cache)              warm (unchanged context)
 *   BUILDKIT=1 13.95 / 22.31 / 19.66s  (~18.6s)   0.35 / 0.37 / 0.31s
 *   BUILDKIT=0 28.13 / 33.34 / 25.41s  (~29.0s)   0.20 / 0.38 / 0.18s
 *
 *   image size 126,402,975 vs 126,402,527 bytes — the same image either way.
 *
 * So: ~36% off a cold build, no size cost, and a warm rebuild is sub-second on
 * both (the ~0.1s the classic builder wins there is below this measurement's
 * own noise). The tiebreaker is not the stopwatch anyway — Docker 29.6.1 prints
 * "DEPRECATED: The legacy builder is deprecated and will be removed in a future
 * release" on every DOCKER_BUILDKIT=0 build. Pinning AppCrane to a builder
 * Docker has announced the removal of would be choosing the option with an
 * expiry date.
 *
 * Safe to switch because nothing reads build output for meaning: docker.js
 * streams stdout and stderr into the deploy log verbatim and keeps the tail
 * only for the failure message. BuildKit's `#3 [internal] load .dockerignore`
 * progress lines are cosmetically different from the classic builder's
 * `Step 3/20 : WORKDIR /app`, and that is the whole of the difference.
 * test/deploy-critical-path.test.js pins that no parsing creeps back in.
 *
 * APPCRANE_DOCKER_BUILDKIT on the AppCrane host overrides the value verbatim —
 * set it to '0' to go back to the classic builder while it still exists, for a
 * daemon where BuildKit misbehaves.
 *
 * NOT done here: `--mount=type=cache` on the `npm ci` layer, which is where the
 * rest of the cold-build time is. It would persist ~/.npm across builds so a
 * dependency change re-downloads only the diff instead of the whole tree —
 * worth several seconds of the ~18.6s above on every deploy whose lockfile
 * moved. It needs BuildKit (which is now guaranteed) AND a
 * `# syntax=docker/dockerfile:1` line plus the mount flag in the generated
 * Dockerfile, i.e. a change in services/dockerfileGen.js and its PHP twin, so
 * it is a separate piece of work.
 */
/**
 * Whether `docker buildx` is actually installed, cached for the process.
 *
 * BuildKit needs the buildx CLI plugin, and it is NOT part of every Docker
 * install: Ubuntu's `docker.io` package ships the daemon without it (buildx is
 * the separate `docker-buildx` package). Forcing DOCKER_BUILDKIT=1 there makes
 * EVERY deploy fail at the build step, measured on Ubuntu 26.04 with Docker
 * 29.1.3:
 *
 *     ERROR: BuildKit is enabled but the buildx component is missing or broken.
 *     DEPLOY FAILED: docker build failed
 *
 * and the message points at Docker's install docs, never at the one-line
 * override that fixes it — so a self-hoster on a stock Ubuntu box had a
 * platform that could not deploy anything, with no path out of it in the error.
 * Falling back to the classic builder is strictly better than that: it is what
 * AppCrane used before v2.79.0, it still works, and the only cost is the ~36%
 * cold-build speedup measured above.
 */
let buildxProbe = null;
export function hasBuildx() {
  if (buildxProbe !== null) return buildxProbe;
  try {
    execFileSync('docker', ['buildx', 'version'], { stdio: 'pipe', timeout: 10000 });
    buildxProbe = true;
  } catch (_) {
    buildxProbe = false;
  }
  return buildxProbe;
}

/** Test seam: forget the cached probe. */
export function resetBuildxProbe() { buildxProbe = null; }

export function dockerBuildEnv() {
  const override = process.env.APPCRANE_DOCKER_BUILDKIT;
  // An explicit override always wins, in either direction — an operator who
  // sets '1' on a box without buildx gets the failure they asked for.
  if (override !== undefined) return { ...process.env, DOCKER_BUILDKIT: override };
  if (hasBuildx()) return { ...process.env, DOCKER_BUILDKIT: '1' };
  log.warn(
    '[docker] BuildKit wanted but `docker buildx` is not installed — falling back to the classic builder. '
    + 'Install the buildx plugin (on Debian/Ubuntu: the docker-buildx package) for faster cold builds, '
    + 'or set APPCRANE_DOCKER_BUILDKIT to pin the choice.'
  );
  return { ...process.env, DOCKER_BUILDKIT: '0' };
}

// v2.42.1 SECURITY. Every app container used to be started with no --network at
// all, which put all of them on Docker's default `bridge`. Containers there can
// route to each other freely, so any one app could open
// http://<other-app-ip>:3000 directly and reach a sibling's origin — behind
// Caddy's back, with no forward_auth, no identity headers, no audit entry and no
// rate limit. One compromised app owned every app on the box.
//
// The obvious fix — a network per app — does not survive this platform's size.
// A user-defined network isolates its members from OTHER networks, but members
// of the same network still reach each other, so isolation would mean ~one
// network per app; and Docker's DEFAULT address pools only subnet into roughly
// 16-31 bridge networks before `docker network create` starts failing with "all
// predefined address pools have been fully subnetted". At ~57 apps that design
// dies partway through, at deploy time, with an error about subnets that reads
// like nothing to do with the app being deployed.
//
// So: ONE shared network, with the bridge driver's own inter-container
// connectivity switch turned off. `enable_icc=false` makes the daemon drop
// container-to-container traffic across that bridge. Measured on Docker 29.6.1,
// each against a control container on an otherwise identical network with the
// option left at its default, where every one of these SUCCEEDS:
//   - sibling -> victim's container IP:3000        blocked (times out)
//   - sibling -> victim by container DNS name      blocked (name still resolves
//     via 127.0.0.11, the connection does not complete)
//   - sibling -> bridge gateway:<published port>   blocked. This is the one
//     worth naming: a tcp-ingress app also publishes on 0.0.0.0, and the
//     hairpin back in through the gateway looks like it should re-open the door
//     for a sibling container. It does not.
// while everything that must keep working does, all four verified against the
// exact argv below:
//   - the 127.0.0.1:<hostPort> publish Caddy proxies to
//   - v2.42.0's second 0.0.0.0:<public_port> publish for tcp-ingress apps
//   - --add-host host.docker.internal:host-gateway, i.e. container -> AppCrane
//   - outbound DNS and internet egress
// One network also means nothing to tear down when an app is deleted: a per-app
// design leaks a subnet per deleted app until the pool is exhausted, which is a
// second way the same design breaks.
//
// SCALING LIMIT, stated plainly: capacity is now one subnet for the whole
// platform — every app container, production and sandbox, takes one address in
// it. Docker's default pools hand this network a /16 or a /20 (thousands of
// addresses) so there is no practical ceiling, but an operator who has narrowed
// `default-address-pools` in daemon.json to small blocks can create a network
// too small to hold the fleet. ensureAppNetwork() measures the allocated subnet
// and warns while there is still room to widen it.
const APP_NETWORK = 'appcrane-apps';
const ICC_OPTION = 'com.docker.network.bridge.enable_icc';
const MIN_NETWORK_ADDRESSES = 256;

// Cap on processes/threads per container, so a fork bomb in one app cannot
// exhaust the host's pid space and take the other 56 down with it. Deliberately
// generous: a node:20 http server measured 11 threads (V8 plus the libuv pool)
// and nginx runs one worker per core, so 512 is far above anything legitimate
// here. Enforced by the kernel, not advisory — cgroup pids.max reads 512 inside
// the container, against "max" without the flag.
const PIDS_LIMIT = 512;

async function dockerExec(args, opts = {}) {
  try {
    const { stdout } = await execFileAsync('docker', args, {
      timeout: 60000,
      ...opts,
    });
    return stdout.trim();
  } catch (e) {
    // stderr FIRST. `docker run -d` writes the new container id to stdout even
    // when the run fails, so a stdout-first pick returned a bare 64-char hex
    // string and threw away the reason on stderr — "Bind for 0.0.0.0:31000
    // failed: port is already allocated" became an unreadable id in the deploy
    // log. v2.42.0's public publish is the first routine way to hit a host-port
    // collision (loopback ports are slot-derived and effectively never clash),
    // which is what surfaced it. Matches index.js, spaBuilder.js and
    // appstudio/worker.js, which all already read stderr first.
    const output = e.stderr?.toString().trim() || e.stdout?.toString().trim() || e.message;
    log.debug(`docker ${args[0]} failed: ${output}`);
    throw new Error(output);
  }
}

function containerName(slug, env) {
  return `appcrane-${slug}-${env}`;
}

async function inspectAppNetwork() {
  try {
    const out = await dockerExec(
      ['network', 'inspect', APP_NETWORK, '--format',
        `{{index .Options "${ICC_OPTION}"}}|{{range .IPAM.Config}}{{.Subnet}} {{end}}`],
      { timeout: 10000 }
    );
    const [icc = '', subnets = ''] = out.split('|');
    return { icc: icc.trim(), subnet: subnets.trim().split(/\s+/)[0] || '' };
  } catch (_) {
    return null;
  }
}

/**
 * Create the shared, inter-container-isolated app network if it is not there,
 * and verify an existing one is actually isolating. Idempotent, and re-checked
 * on every container start rather than cached: this is a deploy-path call, one
 * `docker network inspect` next to a docker build, and a cached "it was fine
 * once" would go on asserting isolation after someone removed or replaced the
 * network by hand.
 *
 * Throws if the network cannot be created. That is deliberate: AppCrane cannot
 * configure the Docker daemon from here, so the alternative is falling back to
 * the default bridge, which would leave every app reachable from every other
 * app while the deploy still reported success — the security fix silently inert,
 * which is worse than a deploy that stops and says what to fix.
 */
export async function ensureAppNetwork() {
  let net = await inspectAppNetwork();

  if (!net) {
    try {
      await dockerExec(
        ['network', 'create', '--label', APPCRANE_LABEL, '--opt', `${ICC_OPTION}=false`, APP_NETWORK],
        { timeout: 20000 }
      );
      log.info(`docker network ${APP_NETWORK} created with inter-container connectivity disabled`);
    } catch (e) {
      // Two deploys racing: whoever loses the create still wants the network.
      if (!/already exists/i.test(e.message)) {
        throw new Error(
          `Cannot create the isolated app network '${APP_NETWORK}': ${e.message}. ` +
          `AppCrane will not start app containers on Docker's default bridge, where every app ` +
          `can reach every other app's port ${CONTAINER_PORT} directly and bypass Caddy's ` +
          `forward_auth. Free a daemon address pool ('docker network prune' to drop unused ` +
          `networks) or widen "default-address-pools" in /etc/docker/daemon.json, then deploy again.`
        );
      }
    }
    net = await inspectAppNetwork();
  }

  if (net && net.icc !== 'false') {
    // Docker has no `network update`, so this cannot be repaired in place while
    // containers are attached — warn on every start until an operator acts,
    // rather than pretending the platform is isolated when it is not.
    log.warn(
      `SECURITY: docker network ${APP_NETWORK} exists with inter-container connectivity ENABLED. ` +
      `App containers on it can reach each other's port ${CONTAINER_PORT} directly, bypassing Caddy ` +
      `auth. Docker cannot change this on a live network: stop the app containers, run ` +
      `'docker network rm ${APP_NETWORK}', then redeploy — AppCrane recreates it isolated.`
    );
  }

  // Usable hosts in a /N, minus network, broadcast and the bridge gateway.
  const prefix = Number(net?.subnet?.split('/')[1]);
  if (prefix > 0) {
    const usable = 2 ** (32 - prefix) - 3;
    if (usable < MIN_NETWORK_ADDRESSES) {
      log.warn(
        `docker network ${APP_NETWORK} has subnet ${net.subnet} — only ${usable} container ` +
        `addresses for the whole platform, and each app uses one per environment. Widen ` +
        `"default-address-pools" in /etc/docker/daemon.json, then remove and let AppCrane ` +
        `recreate the network, before container starts begin failing for lack of an address.`
      );
    }
  }

  return APP_NETWORK;
}

function imageTag(slug, env, commitHash) {
  const raw = commitHash && commitHash !== 'unknown' ? commitHash : `t${Date.now()}`;
  const safe = raw.replace(/[^a-zA-Z0-9._-]/g, '-');
  // Must be env-scoped: Vite/other bundlers bake APP_BASE_PATH into the artifact
  // at build time, so sandbox (/<slug>-sandbox/) and production (/<slug>/) MUST
  // have different images even when built from the same commit.
  // The last part is keyed to this server, so no app can name another's image.
  const key = createHmac('sha256', deriveSecret('image-tag')).update(`${slug}\0${env}\0${safe}`).digest('hex').slice(0, 24);
  return `${legacyImageTag(slug, env, safe.slice(0, 96))}-${key}`;
}

// The tag of an image built before v2.197.0: still found, never written.
function legacyImageTag(slug, env, safeCommit) { return `appcrane-${slug}-${env}:${safeCommit}`; }

/** Both tags a commit's image can carry, the one written today first. */
export function imageTagsFor(slug, env, commitHash) {
  return [imageTag(slug, env, commitHash), legacyImageTag(slug, env, commitHash.replace(/[^a-zA-Z0-9._-]/g, '-'))];
}

/** The tag of the image already built for this commit, or null. */
export async function builtImageTag(slug, env, commitHash) {
  if (!commitHash || commitHash === 'unknown') return null;
  for (const tag of imageTagsFor(slug, env, commitHash)) {
    if (await imageExists(tag)) return tag;
  }
  return null;
}

// v2.21.10: exposed so the Nixpacks path can tag its image identically.
export function imageTagFor(slug, env, commitHash) { return imageTag(slug, env, commitHash); }

export async function buildImageIfNeeded({ slug, env, contextDir, commitHash, appBasePath, onLog, freshBase = false, appDockerfile = false }) {
  const tag = imageTag(slug, env, commitHash);
  if (freshBase) {
    return buildImage({ slug, env, contextDir, commitHash, appBasePath, onLog, appDockerfile, tag: freshBaseTag(tag) });
  }
  const cached = await builtImageTag(slug, env, commitHash);
  if (cached) {
    onLog?.(`Using cached image: ${cached} (skipping rebuild)`);
    return cached;
  }
  return buildImage({ slug, env, contextDir, commitHash, appBasePath, onLog, appDockerfile });
}

/** { image, digest } of the base an AppCrane-built image was built on (its labels), or null. */
export async function imageBaseInfo(ref) {
  try {
    const labels = JSON.parse(await dockerExec(['image', 'inspect', ref, '--format', '{{json .Config.Labels}}'], { timeout: 10000 }) || 'null') || {};
    const image = labels[BASE_IMAGE_LABEL];
    return image ? { image, digest: labels[BASE_DIGEST_LABEL] || null } : null;
  } catch (_) {
    return null;
  }
}

/** Whether an image with this ref is on the host. */
export async function imageExists(ref) {
  try {
    await dockerExec(['image', 'inspect', ref, '--format', '{{.Id}}'], { timeout: 5000 });
    return true;
  } catch (_) {
    return false;
  }
}

/**
 * Remove one image a failed deploy built. No -f on purpose: docker refuses to
 * remove an image any container (running or stopped) still uses, so this can
 * never take out what is serving.
 */
export async function discardImage(ref) {
  try {
    await dockerExec(['rmi', ref]);
    return true;
  } catch (_) {
    return false;
  }
}

/** The image reference a container was started from: the tag, also when it was started by verified id. */
export async function getContainerImage(slug, env) {
  const name = containerName(slug, env);
  const [ref, image] = (await dockerExec(['inspect', name, '--format', IMAGE_REF_FORMAT], { timeout: 5000 })).split('|');
  return ref || image;
}

// One hold from the first look at the base image to the last build step: a prune
// in between can take the image, or the lease a pull holds (services/buildGate.js).
export function buildImage(opts) { return withBuild(() => buildImageHeld(opts)); }

async function buildImageHeld({ slug, env, contextDir, commitHash, appBasePath, onLog, appDockerfile = false, tag: tagOverride = null }) {
  const tag = tagOverride || imageTag(slug, env, commitHash);
  const prep = await prepareBuildBase({ contextDir, appDockerfile, db: safeDb(), run: dockerExec, onLog });
  if (appDockerfile) await assertBaseImages(contextDir);
  const network = await buildNetworkArgs();
  // --force-rm: the classic builder otherwise keeps a failed RUN step's
  // container, and its layers, forever (services/buildLeftovers.js).
  const args = ['build', '--force-rm', '-t', tag, '--label', APPCRANE_LABEL, '--label', `slug=${slug}`, '--label', `env=${env}`, ...prep.labelArgs, ...buildResourceArgs(), ...network];
  // Build-time only: bundlers (Vite, CRA, Next) need APP_BASE_PATH to emit
  // correct asset URLs. Caddy strips this prefix at runtime, so it must NOT
  // appear in the runtime container env — see bugs/2026-04-26-appcrane-app-base-path-resolution.md
  if (appBasePath) {
    args.push('--build-arg', `APP_BASE_PATH=${appBasePath}`);
    args.push('--build-arg', `PUBLIC_URL=${appBasePath}`);
    args.push('--build-arg', `VITE_BASE_PATH=${appBasePath}`);
  }
  args.push(contextDir);

  return buildWithPullFallback({ args, buildPull: prep.buildPull, onLog, runBuild: (a) => runDockerBuild(a, tag, onLog) });
}

// A base image's ONBUILD steps run in this build, so they are held to the same
// rule as the Dockerfile's own lines (imageRefGuard.js). And whatever name got
// here, an image on this host that carries AppCrane's label is an app's.
async function assertBaseImages(contextDir) {
  const { external, copied } = dockerfileImages(readFileSync(join(contextDir, 'Dockerfile'), 'utf8'));
  const refuse = (msg) => { throw Object.assign(new Error(`Dockerfile validation failed:\n  • ${msg}`), { refused: true }); };
  const read = async (ref) => {
    const out = await dockerExec(['image', 'inspect', ref, '--format', '{{json .Config.OnBuild}}|{{json .Config.Labels}}'], { timeout: 30000 });
    const cut = String(out || '').indexOf('|');
    const parse = (t) => { try { return JSON.parse(t || 'null'); } catch (_) { return null; } };
    const [key, value] = APPCRANE_LABEL.split('=');
    if (cut !== -1 && parse(out.slice(cut + 1))?.[key] === value) refuse(`${ref} is an image AppCrane built for an app; an app cannot build on it or copy from it`);
    return parse(cut === -1 ? out : out.slice(0, cut));
  };
  for (const ref of external) {
    let list;
    try { list = await read(ref); } catch (e) {
      if (e.refused) throw e;
      // A base named through an ARG has not been pulled yet.
      try { await dockerExec(['pull', '--quiet', ref], { timeout: 5 * 60 * 1000 }); list = await read(ref); } catch (e2) { if (e2.refused) throw e2; refuse(`cannot read the base image ${ref}: ${e2.message.split('\n')[0]}`); }
    }
    const why = onbuildReason(list);
    if (why) refuse(`the base image ${ref} has an ONBUILD step AppCrane does not run: ${why}`);
  }
  // One that is not here comes from its registry, not from another app.
  for (const ref of copied) if (await imageExists(ref)) await read(ref);
}

// Build steps are the app's code, and on Docker's default bridge they would sit
// beside the managed database containers. BuildKit takes no custom network, so
// this applies to the classic builder, which is what production hosts run.
const BUILD_NETWORK = 'appcrane-build';
async function buildNetworkArgs() {
  const { buildKitEnabled } = await import('./buildkitMode.js');
  if (buildKitEnabled()) return [];
  try {
    await dockerExec(['network', 'inspect', BUILD_NETWORK, '--format', '{{.Id}}'], { timeout: 10000 });
    return ['--network', BUILD_NETWORK];
  } catch (_) { /* not there yet */ }
  try {
    await dockerExec(['network', 'create', '--label', APPCRANE_LABEL, '--opt', `${ICC_OPTION}=false`, BUILD_NETWORK], { timeout: 20000 });
  } catch (e) {
    if (!/already exists/i.test(e.message)) {
      log.warn(`SECURITY: could not create the docker network ${BUILD_NETWORK} (${e.message}); this build runs on Docker's default bridge`);
      return [];
    }
  }
  return ['--network', BUILD_NETWORK];
}

function safeDb() {
  try { return getDb(); } catch (_) { return null; }
}

function runDockerBuild(args, tag, onLog) {
  // Never beside an image prune: services/buildGate.js.
  return withBuild(() => new Promise((resolve, reject) => {
    // Explicitly chosen, never inherited — see dockerBuildEnv().
    const child = spawn('docker', args, { stdio: 'pipe', env: dockerBuildEnv() });
    let outputBuf = '';

    const emit = (line) => { if (line.trim()) onLog?.(line); };
    child.stdout.on('data', (c) => {
      const s = c.toString();
      outputBuf += s;
      s.split('\n').forEach(emit);
    });
    child.stderr.on('data', (c) => {
      const s = c.toString();
      outputBuf += s;
      s.split('\n').forEach(emit);
    });

    const timer = setTimeout(() => {
      child.kill();
      reject(new Error('docker build timed out after 10 minutes'));
    }, 600000);

    child.on('error', (err) => { clearTimeout(timer); reject(err); });
    child.on('close', (code) => {
      clearTimeout(timer);
      if (code !== 0) return reject(new Error(`docker build failed: ${outputBuf.slice(-3000)}`));
      resolve(tag);
    });
  }));
}

// --------------------------------------------------------------------------
// Reading content OUT of an image, without running it
// --------------------------------------------------------------------------

// Label on the throwaway containers below, so an operator (or a future sweeper)
// can tell one that leaked from an app container.
const SEED_CONTAINER_LABEL = 'appcrane-seed=true';

// The daemon's way of saying "the image has nothing at that path", which is NOT
// an error here — an image that ships no /config simply has nothing to seed.
// Measured against Docker 29.6.1 rather than guessed, because the whole failure
// policy hinges on telling this apart from a real failure:
//
//   docker cp c:/nope/.         -> Error response from daemon: Could not find
//                                  the file /nope/. in container <name>
//   docker cp c:/etc/hostname/. -> Error response from daemon: lstat
//                                  /etc/hostname/.: not a directory
//
// Everything else the command can fail with names the DESTINATION, not the
// source ("invalid output path: directory ... does not exist", "cannot copy
// directory"), so none of it can be mistaken for an empty image path and
// silently turned into "nothing to seed".
const IMAGE_PATH_ABSENT = /Could not find the file .* in container|No such container:path|lstat .*: not a directory/i;

/**
 * Copy directories out of an IMAGE onto the host, without starting it.
 *
 * `docker create` materialises the image's filesystem as a container that never
 * runs; `docker cp` reads out of it; `docker rm -fv` disposes of it. No
 * `docker run` and no `docker pull` is issued — `--pull never` makes the second
 * of those a guarantee rather than a hope, so a caller that has already pulled
 * and pinned a digest cannot be surprised by a second registry round-trip
 * resolving to different bytes.
 *
 * The `-v` on the rm is load-bearing and was measured: an image that declares
 * VOLUME gets an ANONYMOUS volume at `docker create` time, and `docker rm -f`
 * leaves it behind. Volume count on this box across create + `rm -f` went
 * 103 -> 104 -> 104; across create + `rm -fv` it went 104 -> 105 -> 104. Without
 * the flag every seeded app leaks one dangling volume per deploy.
 *
 * One container serves every copy, because `docker create` is the expensive part
 * (~55 ms measured) and an app with four declared mounts should not pay it four
 * times.
 *
 * @param {{image: string, copies: {containerPath: string, destDir: string}[]}} args
 * @returns {Promise<{containerPath: string, destDir: string, found: boolean, reason?: string}[]>}
 *   found=false means the image has nothing at that path. Anything else throws.
 */
export async function copyFromImage({ image, copies = [] }) {
  if (!copies.length) return [];

  // The same argv-build boundary the -v loop in startApp applies, for the same
  // reason: `docker cp` takes `CONTAINER:PATH`, so a colon on either side does
  // not break the argument, it re-splits it into a different valid one — a
  // destination carrying a colon would be read as a CONTAINER reference and the
  // copy would go somewhere nobody chose.
  for (const c of copies) {
    if (typeof c?.containerPath !== 'string' || typeof c?.destDir !== 'string' || !c.containerPath || !c.destDir) {
      throw new Error('copyFromImage entries must be { containerPath, destDir } with non-empty string paths');
    }
    if (c.containerPath.includes(':') || c.destDir.includes(':')) {
      throw new Error(
        `copy '${c.containerPath}' -> '${c.destDir}' contains ':' in a path — that is the field ` +
        'separator in a docker cp argument and would silently change which side is read or written',
      );
    }
  }

  const name = `appcrane-seed-${randomBytes(9).toString('hex')}`;
  await dockerExec(['create', '--pull', 'never', '--name', name, '--label', SEED_CONTAINER_LABEL, image]);
  try {
    const out = [];
    for (const c of copies) {
      // The trailing '/.' copies the CONTENTS of the directory into destDir
      // rather than the directory itself — without it '/config' would land as
      // '<dest>/config' and every seeded file would be one level too deep.
      try {
        await dockerExec(['cp', `${name}:${c.containerPath}/.`, c.destDir], { timeout: 600000 });
        out.push({ containerPath: c.containerPath, destDir: c.destDir, found: true });
      } catch (e) {
        const msg = String(e?.message || '');
        if (IMAGE_PATH_ABSENT.test(msg)) {
          out.push({ containerPath: c.containerPath, destDir: c.destDir, found: false, reason: msg });
          continue;
        }
        throw e;
      }
    }
    return out;
  } finally {
    await dockerExec(['rm', '-fv', name]).catch((e) => {
      log.warn(`could not remove image-extract container ${name}: ${e.message}`);
    });
  }
}

// --------------------------------------------------------------------------
// Acting on a bind-mounted tree that a CONTAINER owns
// --------------------------------------------------------------------------

// v2.71.1. Both callers below exist because of one platform difference that hid
// three bugs until the first real Linux runner: Docker Desktop's file sharing
// remaps bind-mount ownership to the invoking user, and native Linux does not.
// On Linux a directory a container has written to is owned by the CONTAINER's
// uid -- 999 for redis, 1000 for a non-root app image -- and the AppCrane
// process, which is not root on a CI runner or on any non-root install, then
// cannot chown it, and cannot remove what is inside it.
//
// A throwaway container is root in its own user namespace, so it can chown and
// unlink on that bind mount whichever host user AppCrane happens to be. That is
// the ONLY mechanism available to a non-root AppCrane; the alternatives were
// considered and rejected:
//
//   * `docker cp --archive` cannot help: the CLI extracts the tar client-side,
//     as the invoking user, and setting another uid needs CAP_CHOWN.
//   * `chmod -R a+rwX` needs no root and would make the app able to write, but
//     it makes an app's data volume world-writable on the host to buy it.
//   * doing nothing is the shipped bug.
//
// Both callers try the plain host syscall FIRST, so a root install -- which is
// how AppCrane is deployed (systemd, /root/appCrane) -- issues no extra
// container at all and this path is dead code there.
const ROOT_HELPER_LABEL = 'appcrane-roothelper=true';

/** Refuse a path that would re-split a `-v` argument or escape the tree the
 *  caller thinks it named. Both callers build these from identifiers this
 *  codebase derived, never from request input, so a failure here is a
 *  programming error and is meant to be loud. */
function assertMountablePath(p, what) {
  if (typeof p !== 'string' || !p || !isAbsolute(p)) {
    throw new Error(`${what} must be an absolute path, got ${JSON.stringify(p)}`);
  }
  if (p.includes(':')) {
    throw new Error(`${what} contains ':', which is the field separator in a docker -v argument: ${p}`);
  }
}

/**
 * Run one command as root against a host directory, inside a throwaway
 * container, and return its stdout.
 *
 * `--pull never` is a guarantee, not a hope: this box (and CI) hit Docker Hub's
 * 100/hour anonymous limit repeatedly, and a helper that pulled would turn a
 * rate-limit into an unrelated-looking deploy failure. Callers therefore pass
 * an image they KNOW is on the host -- the one they just seeded from, or the
 * one the instance they are destroying was running.
 *
 * `--entrypoint` rather than a trailing command, because most images have one
 * and it would swallow or reinterpret the arguments.
 */
async function runRootHelper({ image, hostDir, mountAt = '/target', entrypoint, args, timeout = 120000 }) {
  assertMountablePath(hostDir, 'the bind-mounted host directory');
  if (typeof image !== 'string' || !image) throw new Error('runRootHelper needs an image already on this host');
  return dockerExec([
    'run', '--rm',
    OOM_APP_FLAG,
    CPU_APP_FLAG,
    '--pull', 'never',
    '--user', '0:0',
    '--network', 'none',
    '--label', ROOT_HELPER_LABEL,
    '--security-opt', 'no-new-privileges',
    '--cap-drop', 'ALL',
    ...HELPER_CAPS.flatMap((c) => ['--cap-add', c]),
    '--read-only',
    '--pids-limit', '64',
    '--entrypoint', entrypoint,
    '-v', `${hostDir}:${mountAt}`,
    image,
    ...args,
  ], { timeout });
}

/**
 * `chown -R <owner> <hostDir>`, whether or not AppCrane is root.
 *
 * Returns how it succeeded so the caller can say so in the deploy log, or
 * throws with BOTH failures attached -- the host errno alone reads as "you are
 * not root" and hides the reason the container attempt did not save it.
 */
export async function chownTreeAsRoot({ hostDir, owner, image, ensureImage = null }) {
  assertMountablePath(hostDir, 'the directory to chown');
  try {
    await execFileAsync('chown', ['-R', owner, hostDir], { timeout: 30000 });
    return 'host';
  } catch (hostErr) {
    const hostMsg = (hostErr?.stderr?.toString() || hostErr.message).trim();
    try {
      if (ensureImage) await ensureImage();
      await runRootHelper({ image, hostDir, entrypoint: 'chown', args: ['-R', owner, '/target'] });
      return 'container';
    } catch (e) {
      const err = new Error(
        `chown -R ${owner} failed on the host (${hostMsg}) and in a throwaway ${image} container ` +
        `(${e.message})`,
      );
      err.hostMessage = hostMsg;
      throw err;
    }
  }
}

/**
 * Delete one directory tree, whether or not AppCrane owns what is inside it.
 *
 * The PARENT is what gets bind-mounted, never the tree itself: a mount point
 * cannot be unlinked from inside the container, so mounting the target would
 * empty it and leave the directory standing -- which reads as success and is
 * exactly the failure this replaces.
 */
export async function removeTreeAsRoot({ hostPath, image }) {
  assertMountablePath(hostPath, 'the directory to remove');
  const parent = dirname(hostPath);
  const leaf = basename(hostPath);
  if (!leaf || leaf === '.' || leaf === '..' || parent === hostPath) {
    throw new Error(`refusing to remove ${hostPath}: it has no name to delete inside its parent`);
  }
  await runRootHelper({ image, hostDir: parent, entrypoint: 'rm', args: ['-rf', `/target/${leaf}`] });
}

/**
 * `rm -rf` a path INSIDE an app's data directory, resolved inside a throwaway
 * container that mounts only that directory (security review of v2.97.2).
 *
 * The data tree is app-writable, so a host-side delete can be redirected by a
 * symbolic link the app swaps in between any check and the unlink. Here the
 * path is resolved in the helper's own mount namespace: a link can only lead
 * to the helper's (throwaway) filesystem, never another app's files.
 * `relPath` is validated, and passed after "--" so it is never an option.
 *
 * The helper is the pinned utility image, not the app's own: that image is the
 * app author's code, and its `rm` could keep the data and report success.
 */
export async function removeInsideAppData({ dataRoot, relPath }) {
  const segs = String(relPath).split('/');
  if (!relPath || segs.some(s => !s || s === '.' || s === '..' || s.startsWith('-'))) {
    throw new Error(`refusing to remove ${JSON.stringify(relPath)}: not a clean relative path`);
  }
  await ensureHelperImage();
  await runRootHelper({ image: HELPER_IMAGE, hostDir: dataRoot, entrypoint: 'rm', args: ['-rf', '--', `/target/${relPath}`] });
}

// --------------------------------------------------------------------------
// Declared volumes: prepared and mounted without a host path walk
// --------------------------------------------------------------------------
// volumeHelper.js holds the reasoning; these are the parts that talk to the
// daemon.

/** <shared>/volumes itself: created on the host, because every component of it
 *  is a directory AppCrane made and no container mounts. Refused if it is
 *  anything but a plain directory. */
function ensureVolumesRoot(root) {
  mkdirSync(root, { recursive: true });
  const st = lstatSync(root);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`Security: ${root} is not a plain directory`);
  }
}

/** The helper image, on this host. Pulled BY DIGEST when absent: the bytes
 *  are fixed, so the one registry round-trip cannot change what runs. */
let helperImageReady = false;
export async function ensureHelperImage() {
  if (helperImageReady) return;
  try { await dockerExec(['image', 'inspect', '--format', '{{.Id}}', HELPER_IMAGE], { timeout: 30000 }); } catch {
    await dockerExec(['pull', HELPER_IMAGE], { timeout: 300000 });
  }
  helperImageReady = true;
}

/** Run a helper mode and return its per-path report. */
async function runVolumeHelper(root, mode, paths, owner) {
  return parseVolumeHelperOutput(await dockerExec(volumeHelperArgs({ root, mode, paths, owner }), { timeout: 600000 }), paths);
}

/**
 * Stream `<path>/.` out of a created (never started) container of the app's
 * image, through the tar guard, into the helper's `extract`. Nothing is
 * executed from the app's image, and the archive is extracted only inside the
 * helper. Returns 'seeded' | 'absent' | 'occupied'; throws on failure.
 */
async function streamSeed({ root, cid, path }) {
  const cp = spawn('docker', ['cp', `${cid}:${path}/.`, '-'], { stdio: ['ignore', 'pipe', 'pipe'] });
  let cpErr = '';
  cp.stderr.on('data', (d) => { cpErr += d; });
  const cpDone = new Promise((res) => cp.on('close', (code) => res(code)));

  // Wait for the first byte, or the end. An image with nothing at the path
  // produces no archive at all, and tar given an empty stdin fails ("short
  // read"), so that case must never reach the helper.
  const first = await new Promise((res) => {
    const onData = (d) => { cp.stdout.pause(); cp.stdout.off('end', onEnd); res(d); };
    const onEnd = () => { cp.stdout.off('data', onData); res(null); };
    cp.stdout.once('data', onData);
    cp.stdout.once('end', onEnd);
  });
  if (!first) {
    const code = await cpDone;
    if (code !== 0 && !IMAGE_PATH_ABSENT.test(cpErr)) throw new Error(`docker cp ${path}: ${cpErr.trim() || `exit ${code}`}`);
    return 'absent';
  }

  cp.stdout.unshift(first);
  let state;
  try {
    state = await extractTarIntoVolume({ root, path, tar: cp.stdout });
  } catch (e) {
    cp.kill('SIGKILL');
    await cpDone;
    throw e;
  }
  const cpCode = await cpDone;
  if (cpCode !== 0) {
    await runVolumeHelper(root, 'clear', [path]).catch(() => {});
    throw new Error(`seeding ${path} failed: ${cpErr.trim() || `docker cp exit ${cpCode}`}`);
  }
  return state;
}

/**
 * Untar a stream into ONE declared path, inside the helper, after the tar
 * guard (volumeHelper.js) has checked every header. Any failure — a refused
 * entry, a broken stream, tar itself — clears the path back to empty.
 * Returns 'seeded' | 'absent' | 'occupied'.
 */
export async function extractTarIntoVolume({ root, path, tar }) {
  await ensureHelperImage();
  const helper = spawn('docker', volumeHelperArgs({ root, mode: 'extract', paths: [path], stdin: true }), { stdio: ['pipe', 'pipe', 'pipe'] });
  let out = '';
  let herr = '';
  helper.stdout.on('data', (d) => { out += d; });
  helper.stderr.on('data', (d) => { herr += d; });
  const helperDone = new Promise((res) => helper.on('close', (code) => res(code)));
  let streamErr = null;
  try {
    await pipeline(tar, createTarGuard(), helper.stdin);
  } catch (e) {
    streamErr = e;
  }
  const helperCode = await helperDone;
  const state = parseVolumeHelperOutput(out, [path])[0].state;
  if (streamErr || helperCode !== 0 || !['seeded', 'absent', 'occupied'].includes(state)) {
    // Whatever tar wrote before the stream broke is not a seed: put it back to
    // empty so the next deploy retries rather than reading wreckage as state.
    await runVolumeHelper(root, 'clear', [path]).catch(() => {});
    throw new Error(`seeding ${path} failed: ${streamErr?.message || herr.trim() || `helper exit ${helperCode}`}`);
  }
  return state;
}

/**
 * mkdir -p, seed-once and chown -R every declared mount, in throwaway
 * containers of HELPER_IMAGE that mount only <shared>/volumes. The seed
 * content is read out of the app's image without running it. Runs while the
 * old container may still be up; that is safe because nothing here resolves a
 * path on the host below <shared>/volumes.
 *
 * @returns {Promise<{path: string, state: string, chownOk: boolean}[]>}
 */
export async function prepareVolumesInHelper({ image, mounts, owner }) {
  if (!mounts.length) return [];
  const root = sharedVolumesRoot(mounts);
  ensureVolumesRoot(root);
  const paths = mounts.map((m) => m.container);
  const report = new Map();
  try {
    await ensureHelperImage();
    for (const r of await runVolumeHelper(root, 'prep', paths)) {
      if (r.state !== 'empty' && r.state !== 'occupied') throw new Error(`the helper did not prepare ${r.path}`);
      report.set(r.path, r.state);
    }
    const empty = paths.filter((p) => report.get(p) === 'empty');
    if (empty.length) {
      // `true` only satisfies an image with no CMD; a created container never runs.
      const cid = await dockerExec(['create', '--pull', 'never', '--network', 'none', '--label', SEED_CONTAINER_LABEL, image, 'true']);
      try {
        for (const p of empty) report.set(p, await streamSeed({ root, cid, path: p }));
      } finally {
        await dockerExec(['rm', '-fv', cid]).catch((e) => log.warn(`could not remove seed container ${cid}: ${e.message}`));
      }
    }
    const chowned = await runVolumeHelper(root, 'chown', paths, owner);
    return paths.map((p) => ({ path: p, state: report.get(p), chownOk: chowned.find((c) => c.path === p)?.state === 'chown-ok' }));
  } catch (e) {
    throw new Error(`VOLUME_PREP_FAILED: could not prepare ${paths.join(', ')} (${e.message})`);
  }
}

/** Remove the per-env volumes an app's declared paths were mounted through.
 *  The daemon's record only: the directory and its data stay on disk. */
export async function removeAppVolumes(slug) {
  for (const env of ['production', 'sandbox']) {
    await dockerExec(['volume', 'rm', '-f', volumesVolumeName(slug, env)]).catch((e) => {
      log.warn(`could not remove volume ${volumesVolumeName(slug, env)}: ${e.message}`);
    });
  }
}

let volumeSubpathProbe = null;
/** Whether this daemon understands `volume-subpath` (API 1.45+). Only a
 *  successful answer is cached, so a daemon that was briefly unreachable is
 *  asked again rather than pinned to the fallback. */
export async function volumeSubpathSupported() {
  if (volumeSubpathProbe !== null) return volumeSubpathProbe;
  let api;
  try { api = await dockerExec(['version', '--format', '{{.Server.APIVersion}}'], { timeout: 15000 }); } catch { return false; }
  if (!/^\d+\.\d+$/.test(api)) return false;
  volumeSubpathProbe = apiSupportsVolumeSubpath(api);
  return volumeSubpathProbe;
}
export function resetVolumeSubpathProbe() { volumeSubpathProbe = null; }

/**
 * Recreate this app/env's volume bound to <shared>/volumes. Recreated rather
 * than reused so its device is always the root this start computed (a moved
 * DATA_DIR cannot leave it pointing at the old tree). Called after stopApp, so
 * nothing uses it; `docker volume rm` of a bind-backed local volume removes the
 * daemon's record only, never the directory's contents (measured).
 */
async function recreateVolumesVolume(slug, env, root) {
  const name = volumesVolumeName(slug, env);
  await dockerExec(['volume', 'rm', '-f', name]);
  await dockerExec([
    'volume', 'create',
    '--driver', 'local',
    '--opt', 'type=none',
    '--opt', 'o=bind',
    '--opt', `device=${root}`,
    '--label', APPCRANE_LABEL,
    '--label', `slug=${slug}`,
    '--label', `env=${env}`,
    name,
  ]);
  return name;
}

let warnedNoSubpath = false;

/**
 * BOTH ends of this app's 0.0.0.0 publish — `{ host, container }` — or null when
 * it publishes nothing. Resolved from the database here rather than taken as a
 * parameter: every container recreation — deploy, rollback, the env-var restart
 * in routes/deploy.js — funnels through startApp(), and a caller that forgot to
 * pass it would silently bring a tcp app back loopback-only, taking it off the
 * network its clients are pinned to with no error anywhere.
 *
 * v2.45.0: the container side is no longer assumed to be CONTAINER_PORT. A
 * 'dual' app's data plane listens on its OWN port inside the container, and
 * publishing CONTAINER_PORT for it would put the HTTP control plane — the origin
 * Caddy fronts — on a public port with no TLS, forward_auth, identity headers or
 * audit. tcpIngress owns that decision for both types: it answers CONTAINER_PORT
 * for a pure-tcp app (whose whole container IS the data plane, since PORT=3000 is
 * all it is told), and null for any row it considers unsafe or half-specified.
 * data_plane_port must therefore be in the SELECT — omitting it would make every
 * dual app read as unconfigured and silently stop publishing.
 *
 * The two calls are one decision, not two: tcpIngress derives both ends from the
 * same check, so a row it refuses reports null for BOTH. Measured, not assumed —
 * a 'dual' row hand-edited to data_plane_port=3000, and one with no data-plane
 * port at all, each return a null HOST port here and so publish nothing, which is
 * why the host being non-null is the only condition this function needs.
 *
 * Production only. There is one public_port per app but two containers, so
 * publishing it for both would make the second `docker run` fail with "port is
 * already allocated" — and the loser could be production. Sandbox stays
 * loopback-only and therefore cannot take the port production's clients use.
 */
function publicPublishTargets(slug, env, containerPort) {
  // v2.46.0: sandbox can publish too, on its OWN port. The old rule was
  // `env !== 'production' -> null`, justified by "one public_port, two
  // containers, so the second docker run dies with 'port is already
  // allocated'". That argued against one port on two containers, never against
  // two different ports — sandbox was excluded because there was only one
  // number to go round. There are now two, and the registry in migration 076
  // makes it impossible for them to be equal.
  //
  // Still null for anything that is not a publishable environment, so a future
  // third env cannot start publishing by accident.
  if (env !== 'production' && env !== 'sandbox') return null;
  const app = getDb()
    .prepare('SELECT ingress_type, public_port, sandbox_public_port, data_plane_port, data_plane_protocol FROM apps WHERE slug = ?')
    .get(slug);
  const host = publicPortForApp(app, env);
  if (host === null) return null;
  const container = dataPlanePortForApp(app, env);
  // 'udp' only ever comes back for a dual app, whose data plane is never the
  // control plane — so the rewrite below (pure-tcp only) never sees it.
  const protocol = effectiveDataPlaneProtocol(app);
  // tcpIngress answers CONTROL_PLANE_PORT for a pure-tcp app because "the whole
  // container is the data plane, and it is told PORT=3000". That premise is a
  // property of an image AppCrane built. A pulled image listens where its
  // author put it (postgres on 5432, odoo on 8069) and does not read $PORT, so
  // for a source_type='image' tcp app the publish would target a port nothing
  // is bound to and every raw-TCP client would get connection-refused.
  //
  // Only the pure-tcp answer is rewritten: a 'dual' app's container side is its
  // own data_plane_port, which validateDataPlanePort() refuses to let equal
  // CONTROL_PLANE_PORT — so `container === CONTAINER_PORT` identifies the
  // pure-tcp case exactly, and a dual app's data plane is left where the
  // operator configured it. With the default containerPort this is a no-op, so
  // no existing app's argv moves.
  if (container === CONTAINER_PORT && containerPort !== CONTAINER_PORT) {
    return { host, container: containerPort, protocol };
  }
  return { host, container, protocol };
}

// v2.59.0: the port inside the container is a parameter, not a constant.
//
// It was `-p 127.0.0.1:<hostPort>:3000` with `PORT=3000` in the environment,
// which is a contract only an image AppCrane built can keep: the generated
// Dockerfile and the Node apps behind it listen on $PORT and default to 3000.
// A pulled third-party image obeys neither half — odoo listens on 8069 and
// ignores $PORT entirely — so every image-source deploy published a port with
// nothing behind it and died at the health probe with no hint as to why.
//
// Optional, defaulting to CONTAINER_PORT, so every existing caller (deployer.js,
// routes/deploy.js, healthChecker.js) is byte-for-byte unchanged.
//
// v2.70.0: the command is a parameter too, for the same reason and with the
// same shape of failure. There was no way to say what a container should be
// STARTED with, so an image whose ENTRYPOINT needs a subcommand ran its usage
// banner and exited 0 — a deploy that reports success and never serves.
// Measured: `docker run --rm quay.io/keycloak/keycloak:26.0` with no argv exits
// 0 having printed help; with `start-dev` it reaches state=running and answers
// on 8080. Optional and null by default, so every existing caller's argv is
// unchanged to the byte.
// Memory admission (memoryAdmission.js) runs first, before anything is torn
// down, so a refused start leaves the running container serving. `admission`
// carries who asked ({ appId, userId, automatic, what, onWarn }); false skips
// the check, for a caller that already admitted this exact start (a restart
// checked before its stop, a health-check revert to the image that was running).
export async function startApp(opts) {
  const { slug, env, memoryMb = 512, cpus = 0.5, admission } = opts;
  // A container recreated mid-restore would write into the half-restored data.
  assertNoRestoreInProgress(slug, env);
  // A malformed command is refused before anything touches Docker, measuring included.
  assertRunnableCommand(opts.command ?? null);
  // Verify-before-run (services/imageTrust/verify.js): this instance's
  // signature over the image's exact id, before anything is torn down.
  const trust = await (await import('./imageTrust/verify.js')).enforceImageTrust({ slug, env, image: opts.image, onLog: opts.onLog, what: 'start' });
  // The guarantee (memoryGuarantee.js) is computed once: admission counts the
  // same figure the container is started with.
  const reservationMb = startGuaranteeMb({ kind: 'app', appId: admission?.appId ?? null, slug, env, memoryMb });
  let release = null;
  if (admission !== false) {
    const name = containerName(slug, env);
    await admitContainer({ name, memoryMb, cpus, kind: 'app', slug, env, what: 'deploy', ...(admission || {}), reservationMb });
    release = reserveMemory(name, reservationMb * 1024 * 1024);
  }
  try {
    const id = await runAppContainer({ ...opts, imageId: trust?.imageId || null, reservationMb });
    markAwakeBySlug(slug, env, 'container started');
    return id;
  } finally {
    release?.();
  }
}

async function runAppContainer({ slug, env, image, imageId = null, hostPort, envVars = {}, volumes = [], memoryMb = 512, cpus = 0.5, addHostGateway = false, containerPort = CONTAINER_PORT, command = null, dbScope = null, reservationMb = null }) {
  const guaranteeMb = reservationMb ?? guaranteedMb(memoryMb);
  const name = containerName(slug, env);

  // The argv-build boundary for the command (services/containerRuntimeSpec.js
  // holds the rules and the reasoning). Validated BEFORE the old container is
  // torn down, so a malformed command leaves the running app alone instead of
  // stopping it for a start that was never going to happen — the same ordering
  // ensureAppNetwork() below is placed for.
  //
  // Throws rather than dropping the command: starting the container without it
  // reproduces exactly the silent exit-0 this parameter exists to fix.
  const runCommand = assertRunnableCommand(command);

  // apps.container_port is nullable and NULL MEANS the 3000 default (migration
  // 083). A default parameter only fires on `undefined`, so a caller reading the
  // column straight out of the row and passing it through would otherwise emit
  // `-p 127.0.0.1:<hostPort>:null` and `PORT=null` — a container that starts,
  // publishes nothing reachable, and fails the health probe as if the app were
  // broken. Normalised here so every caller can pass the column as-is.
  const port = Number.isInteger(containerPort) ? containerPort : CONTAINER_PORT;

  // Before the old container goes away, so a host that cannot provide the
  // isolated network fails with that explained and the app still running,
  // instead of being torn down for a start that was never going to happen.
  const network = await ensureAppNetwork();
  // Egress allow-list (services/egress/container.js): null unless enforced for
  // this app, and set up before the stop for the same reason as the network.
  const egressMod = await import('./egress/container.js');
  const egress = await egressMod.egressPlan({ slug, env });
  // gVisor (services/containerRuntime.js): [] for runc, ['--runtime=runsc']
  // plus the upstream resolv.conf mount when policy requires it, or a throw
  // when the host lacks runsc or a reachable nameserver — before the stop, so
  // a refused start leaves the running container serving. An egress-enforced
  // app gets no resolver of its own: it shares the anchor's, which points
  // nowhere on purpose, and reaches the internet only through the proxy.
  const runtimeArgs = await (await import('./containerRuntime.js')).runtimeRunArgs(slug, undefined, { dns: !egress });

  await stopApp(slug, env).catch(() => {});
  // Now that nothing of this app is running, a declared volume's path is
  // checked again (see resolveVolumeMounts) — the check made earlier in the
  // deploy left the old container minutes to plant a link before this mount.
  for (const v of volumes) if (v.base) assertNoSymlinkBelow(v.base, v.host, v.container);

  // That re-check alone is still check-then-use: `-v <host path>` is resolved
  // by the daemon when the container starts, and a component swapped for a
  // link after the lstat is followed. So a declared mount goes through a
  // volume bound to <shared>/volumes with `volume-subpath`, which the daemon
  // resolves itself and refuses when it leads outside the volume. Only a
  // daemon older than API 1.45 still gets the bind, and says so.
  const declared = volumes.filter((v) => v.base);
  let volumesVolume = null;
  if (declared.length) {
    if (await volumeSubpathSupported()) {
      volumesVolume = await recreateVolumesVolume(slug, env, sharedVolumesRoot(declared));
    } else if (!warnedNoSubpath) {
      warnedNoSubpath = true;
      log.warn('docker daemon is older than API 1.45 (no volume-subpath): declared volumes are bind-mounted ' +
        'by host path, which a link planted between the check and the mount can redirect. Upgrade Docker Engine to 26+.');
    }
  }

  const args = [
    'run', '-d',
    '--name', name,
    '--label', APPCRANE_LABEL,
    '--label', `slug=${slug}`,
    '--label', `env=${env}`,
    ...(dbScope !== null ? ['--label', `appcrane.db-scope=${dbScope}`] : []),
    ...(imageId ? ['--label', `${IMAGE_REF_LABEL}=${image}`] : []),
    // v2.48.0: on-failure:2, down from 5. The direction was right and the count
    // was not. A process that OOMs under load OOMs again on the way back up, so
    // five attempts re-pressure a host that has no memory left to give, five
    // times, at the exact moment the fleet is already over-committed (~25 GB of
    // per-container limits against 7.6 GB of RAM). Two tries covers the restart
    // that actually helps — a transient crash — and stops before the loop turns
    // one app's OOM into the host's.
    '--restart=on-failure:2',
    ...runtimeArgs,
    '--network', network,
    OOM_APP_FLAG,
    CPU_APP_FLAG,
    `--memory=${memoryMb}m`,
    // Equal to --memory, which is Docker's spelling for "no swap at all": the
    // flag is the combined memory+swap ceiling, so swap budget = memory-swap -
    // memory = 0. Omitting it does NOT mean no swap — Docker then defaults to
    // 2x memory, silently doubling the real ceiling on any host that has swap.
    //
    // Measured against a real daemon, not read off the docs: `--memory=512m`
    // alone inspects as MemorySwap=1073741824 and gives the container
    // memory.swap.max=536870912 in its cgroup — half a gigabyte of swap nobody
    // asked for. With `--memory-swap=512m` the same container gets
    // memory.swap.max=0. See test/docker-resource-flags.test.js, which runs both.
    //
    // The August 2026 OOM review: a container ran --memory=512m --memory-swap=1g
    // and so read as having 512 MB of swap to fall back on. The host had zero
    // swap configured, so the kernel enforced 512 MB of RAM and nothing else,
    // and the extra 512 MB was a contract nothing could deliver. Pinning the two
    // together removes the question — the configured number IS the ceiling, on a
    // host with swap and on a host without, and it means the same thing on both.
    //
    // Since 2.132.0 AppCrane gives the host a swapfile sized to the fleet's
    // burst room (services/hostSwap.js). Where host swap exists, the part above
    // the guarantee may be swapped out instead of OOM-killed: max + (max -
    // guaranteed). Where it does not, the two stay equal, as above.
    `--memory-swap=${appMemorySwapMb(memoryMb, undefined, guaranteeMb)}m`,
    // The guaranteed half (cgroup memory.low): the kernel reclaims from this
    // container last while it is under it. --memory above stays the hard max,
    // and the space between the two is burst room shared with every other app,
    // not promised. Memory admission counts this figure, not the max. It is
    // the app env's own use (memoryGuarantee.js: p95 of 7 days x 1.25) once it
    // has 3 days of samples, else half the max, and always clamped to at most
    // half the max: Docker accepts a reservation larger than --memory
    // (measured), so the clamp is the only thing keeping it below.
    `--memory-reservation=${guaranteeMb}m`,
    `--cpus=${cpus}`,
    `--pids-limit=${PIDS_LIMIT}`,
    // Blocks the setuid/setgid escalation path: a process in the container can
    // no longer gain privileges by exec'ing a setuid binary. Verified not to
    // disturb the usual root -> app-user drop in an entrypoint (su-exec/gosu
    // keep working, since dropping privileges is not gaining them); what it does
    // break is an entrypoint that calls `sudo`, which is the escalation this is
    // here to stop.
    '--security-opt', 'no-new-privileges',
    // Removes AF_PACKET and SOCK_RAW (measured: both fail EPERM with this flag
    // and both open without it). enable_icc=false drops ROUTED traffic between
    // containers, but they still share one bridge's L2 broadcast domain, so
    // without this an app could craft raw frames and ARP-spoof its way around
    // an L3-only block. Cost is smaller than it looks: `ping` still works
    // (measured), because busybox/iputils use ICMP *datagram* sockets under
    // net.ipv4.ping_group_range, which do not need CAP_NET_RAW. Verified
    // harmless to node:20 and nginx:alpine; --cap-drop=ALL was measured and
    // rejected below.
    '--cap-drop', 'NET_RAW',
    '-p', `127.0.0.1:${hostPort}:${port}`,
    '--log-opt', 'max-size=10m',
    '--log-opt', 'max-file=3',
  ];

  // Deliberately NOT added, both measured against real base images rather than
  // assumed:
  //   --read-only    breaks apps that write anywhere outside their volume, and
  //                  adding a tmpfs for /tmp is not enough: WITH --tmpfs /tmp,
  //                  nginx:alpine still dies at boot on mkdir("/var/cache/nginx/
  //                  client_temp") EROFS, and a Node app creating a cache dir
  //                  outside /tmp throws the same way. Covering that needs a
  //                  per-image list of writable paths nobody has. Too broad to
  //                  enable for 57 existing apps.
  //   --cap-drop=ALL breaks nginx:alpine at startup: chown("/var/cache/nginx/
  //                  client_temp") fails with EPERM, which takes out every
  //                  static-serve app. NET_RAW alone is the part that buys
  //                  isolation here anyway.

  // v2.42.0: a tcp app publishes a SECOND binding on 0.0.0.0 so raw TCP
  // clients (a CONNECT proxy's tunnel, say) reach the container directly —
  // Caddy is an HTTP reverse proxy and cannot express a tunnel. The loopback
  // publish above is deliberately kept: it is what the health probe, the
  // Caddy vhost and every internal caller still use, so nothing about an
  // http app's argv changes and a tcp app keeps its private door.
  //
  // v2.45.0 widens that to a 'dual' app, where the loopback publish is not just
  // kept but load-bearing: 127.0.0.1:<hostPort>:3000 carries the CONTROL plane
  // through Caddy untouched, while this publish carries the DATA plane to a
  // different port inside the same container. Only the container side moved —
  // for an http app there is still no second -p at all, and for a pure-tcp app
  // the container side is still CONTAINER_PORT, so both argvs are unchanged.
  //
  // SECURITY: this bypasses Caddy entirely, so the published port has no
  // forward_auth, no identity headers, no request audit, no rate limiting, no
  // security headers and no TLS from AppCrane — the app owns authentication.
  // AppCrane publishes the port; it does NOT open the host firewall. That is
  // deliberately a separate operator step so a mis-click in the dashboard
  // cannot put an app on the internet.
  const publish = publicPublishTargets(slug, env, port);
  if (publish) {
    // No suffix for tcp, so every existing argv is unchanged byte for byte.
    args.push('-p', `0.0.0.0:${publish.host}:${publish.container}${publish.protocol === 'udp' ? '/udp' : ''}`);
  }

  // v2.8.0: only email-enabled apps need to reach AppCrane from inside the
  // container (for the email service). host.docker.internal is mapped to the
  // host so CRANE_INTERNAL_URL resolves: on Linux to the default bridge's
  // gateway, not Docker's host-gateway value, which a daemon reload can leave
  // empty (services/hostGateway.js). Off by default.
  if (addHostGateway) {
    args.push('--add-host', await (await import('./hostGateway.js')).resolveHostGatewayAddHost());
  }

  // v2.70.0: the second argv-build boundary. `-v` takes a COLON-SEPARATED
  // triple (host:container:options), so a colon inside either half does not
  // produce a broken mount — it produces a DIFFERENT, valid one. A container
  // path of '/config:ro' silently mounts read-only; a host path carrying a
  // colon re-splits the whole argument and can name a source AppCrane never
  // chose. containerRuntimeSpec.validateVolumePaths refuses colons where the
  // paths are stored; this refuses them where the argument is assembled, so a
  // caller that built its own list gets the same answer.
  for (const vol of volumes) {
    if (typeof vol?.host !== 'string' || typeof vol?.container !== 'string' || !vol.host || !vol.container) {
      throw new Error('volume entries must be { host, container } with non-empty string paths');
    }
    if (vol.host.includes(':') || vol.container.includes(':')) {
      throw new Error(
        `volume '${vol.host}:${vol.container}' contains ':' in a path — that is the field ` +
        'separator in a docker -v argument and would silently change which mount is created',
      );
    }
    // `readOnly` is AppCrane's own mounts only (a managed database client
    // certificate, services/dbCerts.js): the third field is a fixed literal,
    // never a caller-supplied string, so the colon check above still holds.
    if (volumesVolume && vol.base) {
      args.push('--mount', volumeSubpathMountArg({ volume: volumesVolume, subpath: subpathOf(vol), container: vol.container }));
      continue;
    }
    args.push('-v', vol.readOnly === true ? `${vol.host}:${vol.container}:ro` : `${vol.host}:${vol.container}`);
  }

  const platformEnv = {
    // Tracks the published port rather than staying pinned at 3000. An image
    // that DOES honour $PORT (most buildpack output, and AppCrane's own builds)
    // must be told the same number the -p above targets; telling it 3000 while
    // publishing 8069 is the exact failure this change exists to remove, just
    // inverted. An image that ignores $PORT — odoo, postgres, nginx — is
    // unaffected either way.
    PORT: String(port),
    NODE_ENV: env === 'production' ? 'production' : 'development',
    DATA_DIR: '/data',  // platform guarantee — every app container has /data mounted
  };
  // The app's own values stay out of the command line (services/runEnv.js).
  // docker applies -e over an env file, so the platform's names win either way.
  const appEnv = Object.fromEntries(Object.entries({ ...envVars, ...(egress?.env || {}) }).filter(([k]) => !(k in platformEnv)));
  const passed = runEnvArgs(appEnv);
  let id;
  args.push(...passed.args);
  for (const [k, v] of Object.entries(platformEnv)) args.push('-e', `${k}=${v}`);
  try {

  if (egress) {
    const { appArgs, publish } = egressMod.applyEgressPlan(args, egress);
    await egressMod.startAnchor(egress, publish, { slug, env });
    args.splice(0, args.length, ...appArgs);
  }

  // The image id image trust verified, not the tag it was read through: a tag
  // moved between the verify and this run would otherwise start other bytes.
  // The tag stays on the container as IMAGE_REF_LABEL for every reader of it.
  args.push(imageId || image);

  // Everything from here on is the CONTAINER's argv, not docker's.
  //
  // `docker run` stops parsing its own options at the first non-option argument
  // — the image — so no element appended after this point can turn into a
  // docker flag no matter how it is spelled. Measured against the daemon rather
  // than read off the docs: a command of ['--privileged'] is delivered to the
  // container's entrypoint as the literal string and the container inspects
  // with Privileged=false. test/container-command.test.js runs that case.
  //
  // That is the property which makes a stored, operator-supplied command safe
  // here: it can influence what the app runs INSIDE its own container (which is
  // the point) and cannot influence how the container is created.
  if (runCommand) args.push(...runCommand);

  // APPCRANE-DB (services/hostFirewall/dbChain.js): Docker gives the container
  // its address only when it starts, so its database ports are held open
  // across the run and closed to everyone else once its address is read.
  // Never fails or blocks the start.
  const { withDbAccessDuringStart } = await import('./hostFirewall/dbChain.js');
  id = await withDbAccessDuringStart(name, () => dockerExec(args, passed.childEnv ? { env: { ...process.env, ...passed.childEnv } } : {}));
  } finally {
    passed.dispose();
  }
  invalidatePublishedPortsCache();   // the bindings just changed
  invalidateResourcesCache();        // and so did the applied limits
  log.info(
    `docker started: ${name} (${id.slice(0, 12)}) from ${image}` +
    // JSON, not a space-joined string. The elements are the argv as given, and
    // joining them with spaces would render ['-c', 'a b'] identically to
    // ['-c', 'a', 'b'] — a log line that cannot be read back as what ran.
    (runCommand ? ` command=${JSON.stringify(runCommand)}` : '') +
    (volumes.length > 1 ? ` mounts=${volumes.map((v) => v.container).join(',')}` : ''),
  );
  if (publish) {
    // The container port is in the line because it is the one fact that says
    // WHICH plane got exposed. `-> 3000` is the control plane and is only ever
    // correct for a pure-tcp app; on a dual app it would mean the guard failed.
    log.info(`[tcp-ingress] ${name} also published on 0.0.0.0:${publish.host} -> container port ${publish.container}/${publish.protocol} — NOT behind AppCrane auth; restricting it is still the operator's firewall job. On Linux this publish is a DNAT rule evaluated in FORWARD and never in INPUT, so a plain 'ufw deny' does NOT block it — filter in DOCKER-USER or in an upstream security group.`);
  }

  // v2.42.0: this is where a tcp -> http flip actually takes effect, and so
  // where the port it left reserved goes back in the pool. The flip cannot
  // close a port on its own — the publish is an argv flag — so it keeps the
  // reservation instead of handing a still-bound port to the next app that
  // asks. The container just created is the proof the old one is gone.
  //
  // v2.47.0: both environments, and both reasons. A re-pin leaves the OLD port
  // draining — still reserved so nobody else can be given it while the previous
  // container answers on it — and this is the moment that container is proven
  // gone. Without the sandbox half, a sandbox re-pin would hold its old number
  // reserved forever.
  const released = releasePendingPortAfterRecreate(getDb(), slug, env);
  if (released) {
    log.info(`[tcp-ingress] ${name} was recreated without ${released.join(', ')} — ` +
      `${released.length > 1 ? 'those ports are' : 'that port is'} now closed and back in the allocation pool.`);
  }
  return id;
}

export async function stopApp(slug, env) {
  const name = containerName(slug, env);
  try { await dockerExec(['stop', name], { timeout: 15000 }); } catch (e) {}
  try { await dockerExec(['rm', '-f', name]); } catch (e) {}
  await (await import('./egress/container.js')).removeAnchor(slug, env);
  invalidatePublishedPortsCache();
  invalidateResourcesCache();
  log.debug(`docker stopped: ${name}`);
}

export async function restartApp(slug, env) {
  const name = containerName(slug, env);
  // The health checker's restart and the restart after a database restore: an
  // env on a disk image restarts only with it mounted (services/appDisk).
  const app = getDb().prepare('SELECT * FROM apps WHERE slug = ?').get(slug);
  if (app) await (await import('./appDisk/index.js')).assertDiskReadyForStart(app, env);
  const running = await (await import('./imageTrust/dockerImage.js')).containerImageId(name);
  if (!running.error) {
    await (await import('./imageTrust/verify.js')).enforceImageTrust({ slug, env, image: running.ref, imageId: running.id, what: 'restart' });
  }
  try {
    await dockerExec(['restart', name], { timeout: 20000 });
    markAwakeBySlug(slug, env, 'restart');
    log.info(`docker restarted: ${name}`);
  } catch (e) {
    log.warn(`docker restart ${name} failed: ${e.message}`);
    throw e;
  }
}

export async function getProcessMetrics(slug, env) {
  const name = containerName(slug, env);
  try {
    const inspectOut = await dockerExec(['inspect', name, '--format', '{{.State.Status}}|{{.State.Pid}}|{{.State.StartedAt}}|{{.RestartCount}}']);
    const [status, pid, startedAt, restarts] = inspectOut.split('|');
    if (status !== 'running') return { status, cpu: 0, memory: 0, pid: Number(pid) || 0, uptime: 0, restarts: Number(restarts) || 0 };
    const statsOut = await dockerExec(['stats', '--no-stream', '--format', '{{.CPUPerc}}|{{.MemUsage}}', name]);
    const [cpuPerc, memUsage] = statsOut.split('|');
    const cpu = parseFloat(cpuPerc.replace('%', '')) || 0;
    const memory = parseMemoryUsage(memUsage);
    const uptime = startedAt ? Date.now() - new Date(startedAt).getTime() : 0;
    return { status: 'online', cpu, memory, pid: Number(pid) || 0, uptime, restarts: Number(restarts) || 0 };
  } catch (e) {
    return { status: 'stopped', cpu: 0, memory: 0 };
  }
}

function parseMemoryUsage(s) {
  if (!s) return 0;
  const m = s.trim().split('/')[0].trim().match(/([\d.]+)\s*(B|KiB|MiB|GiB|KB|MB|GB)/i);
  if (!m) return 0;
  const n = parseFloat(m[1]);
  const unit = m[2].toLowerCase();
  const mul = { b: 1, kib: 1024, mib: 1024 ** 2, gib: 1024 ** 3, kb: 1000, mb: 1000 ** 2, gb: 1000 ** 3 }[unit] || 1;
  return Math.round(n * mul);
}

export async function getAppLogs(slug, env, lines = 100, search = '') {
  // The container name is `appcrane-<slug>-<env>`, so an env of 'b-production'
  // under slug 'a' names app 'a-b's container. Only the two real environments.
  if (env !== 'production' && env !== 'sandbox') throw new Error(`invalid env: ${env}`);
  const name = containerName(slug, env);
  try {
    const output = await dockerExec(['logs', '--tail', String(lines), name]);
    const allLines = output.split('\n');
    if (!search) return allLines;
    const q = search.toLowerCase();
    return allLines.filter(l => l.toLowerCase().includes(q));
  } catch (e) {
    return [];
  }
}

export async function listAll() {
  try {
    const format = '{{.Names}}|{{.Label "slug"}}|{{.Label "env"}}|{{.Status}}|{{.ID}}';
    const output = await dockerExec(['ps', '-a', '--filter', `label=${APPCRANE_LABEL}`, '--format', format]);
    if (!output) return [];
    return output.split('\n').map(line => {
      const [name, slug, env, status, id] = line.split('|');
      return { name, slug, env, status, id };
    });
  } catch (e) {
    return [];
  }
}

/**
 * Every NON-LOOPBACK port binding, per app slug, in ONE `docker ps` call.
 *
 * Feeds ingressDrift(), which answers "is the configured publish actually
 * live". Deliberately a single invocation rather than an inspect per app: the
 * catalog endpoint lists every app on the platform, and a subprocess spawn per
 * app there is exactly the shape of cost that made Settings slow.
 *
 * Only RUNNING containers, and only production — a stopped container publishes
 * nothing, and the public port is production's alone (see publicPublishTargets).
 *
 * Returns a Map<slug, { publishes: [{hostIp, hostPort, containerPort}] }>, with
 * an entry for every running production container INCLUDING those that publish
 * nothing (an empty array is the meaningful answer "it is up and binds no public
 * port"). A slug absent from the map has no running production container, which
 * the caller must report as unknown rather than as unpublished.
 *
 * Null on failure — never an empty map, which would read as "nothing is
 * published anywhere" and turn a Docker outage into a wall of false drift.
 */
// /api/apps is one of the hottest endpoints on the platform, so this cannot
// spawn a subprocess on every call. Bindings only change when a container is
// created or destroyed, and both of those paths invalidate below — the TTL is
// just a backstop for a container changed by something other than AppCrane.
const PUBLISHED_PORTS_TTL_MS = 5000;
let publishedPortsCache = null;   // { at, map }

export function invalidatePublishedPortsCache() { publishedPortsCache = null; }

export async function publishedPortsBySlug() {
  if (publishedPortsCache && Date.now() - publishedPortsCache.at < PUBLISHED_PORTS_TTL_MS) {
    return publishedPortsCache.map;
  }
  try {
    const out = await dockerExec([
      'ps', '--filter', `label=${APPCRANE_LABEL}`,
      '--format', '{{.Label "slug"}}|{{.Label "env"}}|{{.Ports}}',
    ]);
    const map = new Map();
    if (!out) return map;
    for (const line of out.split('\n')) {
      const [slug, env, ports] = line.split('|');
      if (!slug || !env) continue;
      // Keyed by slug AND env now that both containers can publish. Reporting
      // only production would leave a sandbox publish invisible to drift — the
      // same blind spot, one environment over.
      map.set(`${slug}:${env}`, { publishes: parsePublishedPorts(ports) });
    }
    publishedPortsCache = { at: Date.now(), map };
    return map;
  } catch (e) {
    log.warn(`[ingress] could not read published ports: ${e.message}`);
    return null;   // never cached — a Docker blip must not pin "unknown" for the TTL
  }
}

/**
 * Parse the `{{.Ports}}` column, e.g.
 *   "127.0.0.1:4013->3000/tcp, 0.0.0.0:8080->10800/tcp, 9229/tcp"
 *
 * Loopback bindings are dropped: 127.0.0.1:<slot>->3000 is the control-plane
 * publish every app has and is not reachable off the host, so reporting it as a
 * public port would make every app look like it drifted. Entries with no host
 * side at all (an EXPOSE with no publish) are not bindings and are dropped too.
 */
export function parsePublishedPorts(ports) {
  if (!ports) return [];
  const out = [];
  for (const part of ports.split(',')) {
    const m = part.trim().match(/^(\[[^\]]+\]|[^:]+):(\d+)->(\d+)\/(\w+)$/);
    if (!m) continue;
    const hostIp = m[1];
    if (hostIp === '127.0.0.1' || hostIp === '[::1]') continue;
    out.push({ hostIp, hostPort: Number(m[2]), containerPort: Number(m[3]), protocol: m[4] });
  }
  return out;
}

/**
 * The resource limits ACTUALLY applied to every AppCrane container, in two
 * `docker` calls for the whole fleet.
 *
 * `--memory` and `--cpus` are `docker run` arguments, exactly like a port
 * publish: changing max_ram_mb on a running app rewrites the row and nothing
 * else until the container is RECREATED. Every AppCrane surface reported the
 * configured number, so a container running with no memory limit at all looked
 * identical to one running with 512 MB.
 *
 * That is not hypothetical. An August 2026 incident had clamd OOM-killed at
 * 992 MB anonymous RSS on an app configured for 512 MB — figures that cannot
 * both be true, because a 512 MB cgroup limit kills the process at 512 MB. The
 * limit was not in force, and no surface could have said so.
 *
 * Two calls rather than one inspect per app: `docker inspect` takes many
 * containers at once but needs their ids, and `docker ps` cannot report
 * HostConfig. Cached and invalidated on the same events as the port reader.
 *
 * Returns Map<"slug:env", { memoryBytes, nanoCpus, restartPolicy, running }>,
 * or null when Docker could not be read — never an empty map, which would read
 * as "no app has limits" and turn an outage into a wall of false findings.
 */
const RESOURCES_TTL_MS = 5000;
let resourcesCache = null;

export function invalidateResourcesCache() { resourcesCache = null; }

export async function containerResourcesBySlug() {
  if (resourcesCache && Date.now() - resourcesCache.at < RESOURCES_TTL_MS) return resourcesCache.map;
  try {
    const listed = await dockerExec([
      'ps', '-a', '--filter', `label=${APPCRANE_LABEL}`,
      '--format', '{{.ID}}|{{.Label "slug"}}|{{.Label "env"}}',
    ]);
    const map = new Map();
    if (!listed) { resourcesCache = { at: Date.now(), map }; return map; }

    const rows = listed.split('\n').map(l => l.split('|')).filter(r => r[0] && r[1] && r[2]);
    if (!rows.length) { resourcesCache = { at: Date.now(), map }; return map; }

    const inspected = await dockerExec([
      'inspect', ...rows.map(r => r[0]),
      '--format', '{{.Id}}|{{.HostConfig.Memory}}|{{.HostConfig.NanoCpus}}|{{.HostConfig.RestartPolicy.Name}}|{{.State.Running}}',
    ]);
    const byId = new Map();
    for (const line of (inspected || '').split('\n')) {
      const [id, mem, cpus, restart, running] = line.split('|');
      if (!id) continue;
      byId.set(id, {
        memoryBytes: Number(mem) || 0,
        nanoCpus: Number(cpus) || 0,
        restartPolicy: restart || '',
        running: running === 'true',
      });
    }
    for (const [id, slug, env] of rows) {
      // `docker ps` truncates ids; inspect echoes them in full.
      const full = [...byId.keys()].find(k => k.startsWith(id));
      if (full) map.set(`${slug}:${env}`, byId.get(full));
    }
    resourcesCache = { at: Date.now(), map };
    return map;
  } catch (e) {
    log.warn(`[resources] could not read container limits: ${e.message}`);
    return null;
  }
}

export async function pruneOldImages(slug, env, keep = 2) {
  // Two independent passes, and the second must run even when the first finds
  // nothing. It used to `return` on an empty listing from inside this try — with
  // the pulled-image pass bolted on after it, that early return would skip it
  // for exactly the apps that need it, since an image app's label filter always
  // matches zero rows.
  await withPrune(`old-images:${slug}:${env}`, () => pruneOldBuiltImages(slug, env, keep)).catch(() => {});

  // v2.59.0: the pass above reclaims nothing for a source_type='image' app, so
  // every redeploy of a moving tag ('odoo:19' picking up a patch release) left
  // the previous image on disk forever. `label=slug=` is written by
  // buildImage()'s `docker build --label`; a PULLED image carries whatever labels its
  // author baked in and never ours, so the filter matches zero rows and the
  // loop has nothing to do.
  //
  // Two ways out, and the labelling one does not work here. `docker run --label`
  // labels the CONTAINER, and the container is not what fills the disk — the
  // image outlives it. Labelling the IMAGE means building a derived one
  // (`FROM <ref>` + LABEL), which (a) produces a new image id, so
  // deployments.image_ref would record a digest that is not the digest the
  // registry serves and provenance stops meaning anything, and (b) reintroduces
  // a build step to the one source type whose entire purpose is not having one.
  //
  // So the prune is extended instead: for an image app, scope by REPOSITORY —
  // the thing every tag and digest of that image shares — and apply the same
  // keep-N-newest rule.
  await withPrune(`old-pulled:${slug}`, () => pruneOldPulledImages(slug, keep)).catch(() => {});
}

/** Keep-N-newest over the images buildImage() tagged and labelled for this app. */
//
// Scoped by the repository name buildImage() tags with as well as the labels:
// a label is whatever an image's author wrote, so a pulled image can carry
// `slug=<another app>` and be swept by that app's prune. The repository name
// `appcrane-<slug>-<env>` is only ever written by imageTag().
async function pruneOldBuiltImages(slug, env, keep) {
  for (const e of env ? [env] : ['production', 'sandbox']) {
    const filters = ['--filter', `label=slug=${slug}`, '--filter', `label=env=${e}`, '--filter', `reference=appcrane-${slug}-${e}`];
    const out = await dockerExec(['images', ...filters, '--format', '{{.ID}} {{.CreatedAt}}']);
    if (!out) continue;
    const rows = out.split('\n').map(l => {
      const sp = l.indexOf(' ');
      return { id: l.slice(0, sp), created: l.slice(sp + 1) };
    });
    rows.sort((a, b) => b.created.localeCompare(a.created));
    for (const row of rows.slice(keep)) {
      try { await dockerExec(['rmi', '-f', row.id]); } catch (_) {}
    }
  }
}

/**
 * Keep-N-newest over the images pulled for an image-source app's repository.
 *
 * Repository scope is wider than one app: two apps on 'odoo:19' share a
 * repository and its image ids. What makes `rmi -f` safe anyway is the in-use
 * exclusion below — any image referenced by a container, running or stopped,
 * for any app, is skipped outright. The worst remaining case is removing an
 * image a second image-app has configured but has no container for, and that
 * app re-pulls on its next deploy.
 *
 * --no-trunc throughout: `docker images` prints 12-char ids by default while
 * `docker ps` prints 'sha256:<64hex>', and comparing the two forms is how a
 * still-in-use image gets deleted anyway.
 */
async function pruneOldPulledImages(slug, keep) {
  const app = getDb()
    .prepare('SELECT source_type, image_ref FROM apps WHERE slug = ?')
    .get(slug);
  if (!app || app.source_type !== 'image' || !app.image_ref) return;

  const { parseImageRef } = await import('./imageSource.js');
  const { registry, name } = parseImageRef(app.image_ref);
  const repo = registry ? `${registry}/${name}` : name;

  const listed = await dockerExec(['images', repo, '--no-trunc', '--format', '{{.ID}} {{.CreatedAt}}']);
  if (!listed) return;

  const psOut = await dockerExec(['ps', '-a', '--no-trunc', '--format', '{{.ImageID}}']).catch(() => '');
  const inUse = new Set(psOut.split('\n').map(l => l.trim()).filter(Boolean));

  const rows = [];
  const seen = new Set();
  for (const line of listed.split('\n')) {
    const sp = line.indexOf(' ');
    if (sp < 1) continue;
    const id = line.slice(0, sp);
    // One row per TAG, so a multi-tagged image appears several times. Counting
    // it twice would make `keep` retain fewer distinct images than asked.
    if (seen.has(id)) continue;
    seen.add(id);
    rows.push({ id, created: line.slice(sp + 1) });
  }
  rows.sort((a, b) => b.created.localeCompare(a.created));

  for (const row of rows.slice(keep)) {
    if (inUse.has(row.id)) continue;
    try { await dockerExec(['rmi', '-f', row.id]); } catch (e) {}
  }
}

/**
 * Remove the images of an app being deleted: only images it provably owns.
 *
 * Built images: the `appcrane-<slug>-<env>` repositories (pruneOldBuiltImages).
 * Pulled images live in repositories other apps may share ('odoo:19'), so the
 * repository-wide pass is NOT used: with keep = 0 it deletes another app's
 * retained rollback image. Each digest ref this app's deployments recorded is
 * removed only if its image ID is not the ID of any ref another app deployed
 * or names. IDs, not strings: 'odoo@sha256:x' and
 * 'docker.io/library/odoo@sha256:x' are one image to Docker, and a text
 * comparison let one app's delete remove another's image. No -f, so an image
 * any container uses stays.
 */
export async function removeAppImages(appId, slug) {
  await pruneOldBuiltImages(slug, null, 0).catch(() => {});
  const db = getDb();
  await removePackageLayerImages(db, appId, slug);
  const own = db.prepare("SELECT DISTINCT image_ref AS ref FROM deployments WHERE app_id = ? AND image_ref IS NOT NULL AND image_ref != ''")
    .all(appId).map(r => r.ref);
  if (!own.length) return;
  const others = db.prepare(`
    SELECT image_ref AS ref FROM deployments WHERE app_id != ? AND image_ref IS NOT NULL AND image_ref != ''
    UNION SELECT image_ref FROM apps WHERE id != ? AND image_ref IS NOT NULL AND image_ref != ''
  `).all(appId, appId).map(r => r.ref);
  const idOf = async (ref) => {
    try { return await dockerExec(['image', 'inspect', ref, '--format', '{{.Id}}'], { timeout: 5000 }); } catch (_) { return null; }
  };
  const taken = new Set();
  for (const ref of others) {
    const id = await idOf(ref);
    if (id) taken.add(id);
  }
  for (const ref of own) {
    const id = await idOf(ref);
    if (!id || taken.has(id)) continue;
    try { await dockerExec(['rmi', ref]); } catch (_) {}
  }
}

// OS-package layers (autoPatch/packageLayerStore.js) are built per app and
// tagged appcrane-pkglayer-<slug>:<key>. They go before the base images: a base
// with a layer built on it cannot be removed. The rows cascade with the app, so
// this reads them first, and also lists the app's tag so a build that never
// recorded its layer_ref is removed too.
async function removePackageLayerImages(db, appId, slug) {
  const refs = new Set();
  try {
    for (const r of db.prepare("SELECT layer_ref FROM image_package_layers WHERE app_id = ? AND layer_ref IS NOT NULL AND layer_ref != ''").all(appId)) refs.add(r.layer_ref);
  } catch (_) {}
  const repo = `appcrane-pkglayer-${String(slug).toLowerCase().replace(/[^a-z0-9-]/g, '-')}`;
  try {
    const out = await dockerExec(['images', '--filter', `reference=${repo}:*`, '--format', '{{.Repository}}:{{.Tag}}'], { timeout: 10000 });
    for (const line of String(out || '').split('\n').map((l) => l.trim()).filter(Boolean)) refs.add(line);
  } catch (_) {}
  for (const ref of refs) {
    if (!ref.startsWith('appcrane-pkglayer-')) continue;
    try { await dockerExec(['rmi', ref]); } catch (_) {}
  }
}

// Reclaim dangling/untagged images left behind by failed or interrupted builds.
// Safe by default — `docker image prune -f` only removes images with no tags
// AND no descendant tagged images, never touches anything in use by a container.
export async function pruneDanglingImages() {
  try { await withPrune('dangling-images', () => dockerExec(['image', 'prune', '-f'])); } catch (e) {}
}

export async function dockerAvailable() {
  try {
    await execFileAsync('docker', ['version', '--format', '{{.Server.Version}}'], { timeout: 5000 });
    return true;
  } catch (e) {
    return false;
  }
}

// ── Offline image archive primitives (v2.72.0) ─────────────────────────
//
// `docker save` / `docker load` for disaster recovery, so a restore does not
// depend on the original registry still serving the bytes. That dependency is
// not theoretical: every bitnami/* image 404s after their registry change, and
// medusajs/medusa, vendureio/vendure and crater/crater 404 today. A restore
// that re-pulls by digest simply fails for those.
//
// Policy (which deployments, sizing, pairing) lives in imageArchive.js. This
// file keeps its usual job: being the one place that shells out to Docker.

// A save of the whole fleet is 5-30 GB and is legitimately slow. Finite anyway,
// so a wedged daemon surfaces as an error instead of a job that never ends.
const SAVE_TIMEOUT_MS = 6 * 60 * 60 * 1000;
const LOAD_TIMEOUT_MS = 6 * 60 * 60 * 1000;

/**
 * `docker save <refs...> -o <destPath>`.
 *
 * -o rather than piping the stream through Node ON PURPOSE. The bytes are
 * 5-30 GB for a real box; the existing config backup builds its zip in memory
 * and hands it back as a Buffer, and that is exactly what must not happen here.
 * With -o the CLI writes the file itself and no image byte is ever resident in
 * this process.
 *
 * Progress is not reported through a callback because there is nothing to
 * report from: watch the destination file's size instead — it is the real
 * measurement, and it works from another process.
 */
export async function saveImagesTo(refs, destPath, opts = {}) {
  if (!Array.isArray(refs) || refs.length === 0) throw new Error('saveImagesTo: no image references given');
  if (!isAbsolute(destPath)) throw new Error('saveImagesTo: destPath must be absolute');
  return new Promise((resolve, reject) => {
    const child = spawn('docker', ['save', ...refs, '-o', destPath], { stdio: ['ignore', 'ignore', 'pipe'] });
    let stderr = '';
    child.stderr.on('data', (d) => { stderr += d.toString(); if (stderr.length > 65536) stderr = stderr.slice(-65536); });
    const timer = setTimeout(() => { child.kill('SIGKILL'); }, opts.timeout || SAVE_TIMEOUT_MS);
    child.on('error', (e) => { clearTimeout(timer); reject(e); });
    child.on('close', (code) => {
      clearTimeout(timer);
      if (code === 0) return resolve({ path: destPath });
      reject(new Error(`docker save failed (exit ${code}): ${stderr.trim() || 'no output'}`));
    });
  });
}

/**
 * `docker load -i <path>`, returning the references Docker says it loaded.
 *
 * Docker prints one 'Loaded image: <ref>' per named image, and
 * 'Loaded image ID: sha256:...' for an image the archive carries with no
 * repository name. The second form is reported separately because it is a
 * defect signal, not a success: an image loaded by id alone cannot be started
 * by any name, which is what a save-by-digest produces.
 */
export async function loadImagesFrom(path, opts = {}) {
  if (!isAbsolute(path)) throw new Error('loadImagesFrom: path must be absolute');
  const out = await dockerExec(['load', '-i', path], { timeout: opts.timeout || LOAD_TIMEOUT_MS, maxBuffer: 8 * 1024 * 1024 });
  const loaded = [];
  const unnamed = [];
  for (const line of out.split('\n')) {
    const named = line.match(/^Loaded image:\s*(\S+)/);
    if (named) { loaded.push(named[1]); continue; }
    const byId = line.match(/^Loaded image ID:\s*(\S+)/);
    if (byId) unnamed.push(byId[1]);
  }
  return { loaded, unnamed, raw: out };
}

/** `docker tag`. Idempotent — retagging the same image to the same name is a no-op. */
export async function tagImage(from, to) {
  await dockerExec(['tag', from, to], { timeout: 30000 });
}

/**
 * Per-reference `docker image inspect`, tolerating absence.
 *
 * Returns a Map ref -> { present, id, size, layers } where `layers` is
 * RootFS.Layers — the diff-ids. Sizing needs them: two images that share a base
 * share those layers, and `docker save` writes each layer once, so summing
 * .Size across images overstates the archive by the shared part.
 */
export async function inspectImages(refs) {
  const out = new Map();
  for (const ref of refs) {
    try {
      // Three fields on one line rather than a JSON object: Go's text/template
      // has no `dict` and Docker does not add one (verified against 29.6.1 and
      // 27.5.1 -- both answer 'function "dict" not defined'), so a JSON object
      // has to be assembled by hand and a pipe-joined line is the honest way.
      const line = await dockerExec(
        ['image', 'inspect', ref, '--format', '{{.Id}}|{{.Size}}|{{json .RootFS.Layers}}'],
        { timeout: 30000 },
      );
      const [id, size, layersJson] = line.split('|');
      out.set(ref, {
        present: true,
        id,
        size: Number(size) || 0,
        layers: JSON.parse(layersJson || '[]') || [],
      });
    } catch (_) {
      out.set(ref, { present: false, id: null, size: 0, layers: [] });
    }
  }
  return out;
}
