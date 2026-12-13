// Bring a host's Node runtime up to AppCrane's floor during self-update.
//
// install.sh has always done this — it installs NODE_MAJOR.x when the host is
// missing Node or below the floor. The self-updater never did: it runs
// `git reset --hard`, `npm install --omit=dev`, rebuild, restart, and nothing
// else. So a box provisioned when the floor was 20 stayed on 20 through every
// update, forever, and the only signal was a warning in the boot log.
//
// That gap stopped being cosmetic when dependencies started declaring
// `engines.node >= 22`: `npm install --omit=dev` will happily install packages
// the runtime cannot run, and the failure surfaces later, at whatever code path
// first touches a Node-22-only feature, on a platform hosting dozens of apps.
//
// DECIDING, NOT DOING. This module only decides — it returns the action to take
// and why. The caller runs the commands. That keeps the policy (when is it safe
// to touch system packages on a live host?) testable without apt, which is the
// part worth getting right.

import { nodeDistArch } from './bundledNode.js';
import { nodeSecurityStatus } from './nodeSecurity.js';

/** Every reason the upgrade is skipped, so a caller can log the specific one. */
export const SKIP = {
  AT_FLOOR:     'at_or_above_floor',
  DISABLED:     'disabled_by_env',
  NOT_LINUX:    'not_linux',
  NOT_ROOT:     'not_root',
  NO_APT:       'no_apt',
  NOT_SYSTEM:   'node_not_from_system_package_manager',
  UNSUPPORTED_LINE: 'release_line_gets_no_security_fix',
};

/**
 * What should self-update do about the runtime before installing dependencies?
 *
 * @param {object} env
 *   currentMajor {number}  process.versions.node major
 *   floor        {number}  NODE_FLOOR
 *   platform     {string}  process.platform
 *   isRoot       {boolean} euid === 0
 *   hasApt       {boolean} apt-get resolvable on PATH
 *   nodePath     {string}  the resolved `node` binary path
 *   skipEnv      {string=} APPCRANE_SKIP_NODE_UPGRADE
 *   arch         {string=} process.arch
 *   underSafeBoot {boolean=} started by scripts/safe-boot.sh (APPCRANE_SAFE_BOOT=1)
 *   currentVersion {string=} process.versions.node; when given, a runtime at or
 *     above the floor is also checked against services/nodeSecurity.js
 *   securityRelease {string=} nodeSecurity.js latestSecurityRelease() for this major
 *   hasSudo {boolean=} not root, but `sudo -n` works: a security upgrade may use apt
 * @returns {{ upgrade: boolean, blocking: boolean, reason: string, message: string, commands?: string[][] }}
 *   `blocking` means: do NOT continue the update. Installing dependencies that
 *   declare a newer engine onto this runtime is how a working platform becomes
 *   a broken one, and a host that stays on the previous AppCrane release is in
 *   better shape than one that half-updated.
 */
export function planNodeUpgrade({
  currentMajor, floor, platform, isRoot, hasApt, nodePath = '', skipEnv,
  arch = null, underSafeBoot = false, currentVersion = null, securityRelease = null, hasSudo = false,
}) {
  if (currentMajor >= floor) {
    if (currentVersion) {
      const sec = planSecurityUpgrade({ currentVersion, platform, isRoot, hasApt, nodePath, skipEnv, arch, underSafeBoot, securityRelease, hasSudo });
      if (sec) return sec;
    }
    return { upgrade: false, blocking: false, reason: SKIP.AT_FLOOR,
      message: `Node ${currentMajor} is at or above the floor (${floor}).` };
  }

  // An explicit opt-out for operators who manage the runtime themselves — nvm,
  // asdf, a container image, a configuration-management tool. Their host is
  // still below the floor, so this stays BLOCKING: opting out of the automatic
  // upgrade is not the same as declaring the runtime supported.
  if (skipEnv === '1') {
    return { upgrade: false, blocking: true, reason: SKIP.DISABLED,
      message: `Node ${currentMajor} is below the floor (${floor}) and APPCRANE_SKIP_NODE_UPGRADE=1 ` +
        'is set, so the runtime was left alone. Upgrade it yourself, then update again.' };
  }

  if (platform !== 'linux') {
    return { upgrade: false, blocking: true, reason: SKIP.NOT_LINUX,
      message: `Node ${currentMajor} is below the floor (${floor}) and this host is ${platform}, ` +
        'where AppCrane does not manage system packages. Upgrade the runtime yourself.' };
  }
  // v2.92.0: where the system package manager is out of reach — not root, no
  // apt, or a Node that apt would not replace — AppCrane downloads the
  // official build into its own directory (services/bundledNode.js) instead of
  // refusing. It needs safe-boot.sh to put that runtime on PATH at the next
  // start, so a host whose service runs `node server/index.js` directly still
  // blocks, with the reason.
  const bundled = (reason, why) => {
    if (underSafeBoot && nodeDistArch(arch)) {
      return {
        upgrade: true, blocking: false, reason: 'bundling', method: 'bundled',
        message: `Node ${currentMajor} is below the floor (${floor}) and ${why}, so AppCrane is ` +
          `downloading the official Node ${floor} build into its own directory instead.`,
      };
    }
    const cannot = !nodeDistArch(arch)
      ? `no official Node build is used for this CPU (${arch || 'unknown'})`
      : 'the service does not start through scripts/safe-boot.sh, which is what would put it on PATH';
    return { upgrade: false, blocking: true, reason,
      message: `Node ${currentMajor} is below the floor (${floor}) and ${why}, and AppCrane cannot ` +
        `bring its own Node either: ${cannot}. Upgrade the runtime, or run the updater as root.` };
  };

  if (!isRoot) return bundled(SKIP.NOT_ROOT, 'this process is not root, so it cannot install packages');
  if (!hasApt) return bundled(SKIP.NO_APT, 'apt-get is unavailable');

  // Node from nvm/asdf/a tarball lives outside the system prefixes, and
  // apt-get would install a SECOND node that PATH may never reach — the
  // upgrade would report success while this process kept running the old one.
  // Refuse rather than create two runtimes and a confusing outcome.
  if (nodePath && !/^\/usr\/(bin|local\/bin)\/node$/.test(nodePath)) {
    const p = bundled(SKIP.NOT_SYSTEM, `its binary is at ${nodePath}, which is not a system package path ` +
      '(nvm, asdf or a manual install), and apt-get would add a second Node that PATH may not prefer');
    return p;
  }

  return {
    upgrade: true, blocking: false, reason: 'upgrading',
    message: `Node ${currentMajor} is below the floor (${floor}) — installing Node ${floor}.x before ` +
      'dependencies, because npm would otherwise install packages this runtime cannot run.',
    // Same source install.sh uses, so a self-updated host ends up identical to
    // a freshly provisioned one.
    // `set -o pipefail` is load-bearing, not decoration. Measured in a Debian
    // container: `curl -fsSL <404> | bash -` exits **0**, because a pipeline
    // reports the LAST command's status and bash exits 0 on empty stdin. Without
    // pipefail an unreachable nodesource looks like a successful setup, and the
    // apt-get that follows then installs whatever the base repos happen to
    // carry — a different Node than the one asked for, or none. verifyUpgrade()
    // still catches the outcome, but it should fail where it breaks.
    commands: [
      ['bash', ['-c', `set -o pipefail; curl -fsSL https://deb.nodesource.com/setup_${floor}.x | bash -`]],
      ['apt-get', ['install', '-y', 'nodejs']],
    ],
  };
}

/**
 * A runtime at or above the floor that is missing a security fix: move it to the
 * fixed release of the SAME major, through the same two channels as the floor
 * upgrade (nodesource apt, or the signed official build under safe-boot).
 * Never blocking: the host is already running this runtime, and refusing the
 * AppCrane update would not make it any safer. Null when there is nothing to do.
 */
export function planSecurityUpgrade({ currentVersion, platform, isRoot, hasApt, nodePath = '', skipEnv, arch = null, underSafeBoot = false, securityRelease = null, hasSudo = false }) {
  const sec = nodeSecurityStatus(currentVersion, undefined, securityRelease);
  if (sec.status === 'unsupported') {
    return { upgrade: false, blocking: false, security: true, reason: SKIP.UNSUPPORTED_LINE, message: sec.message };
  }
  if (sec.status !== 'vulnerable') return null;
  const base = { blocking: false, security: true, targetMajor: sec.major, minimum: sec.minimum };
  const leave = (reason, why) => ({ ...base, upgrade: false, reason, message: `${sec.message} ${why}` });
  if (skipEnv === '1') return leave(SKIP.DISABLED, 'APPCRANE_SKIP_NODE_UPGRADE=1 is set, so the runtime was left alone: upgrade it yourself.');
  if (platform !== 'linux') return leave(SKIP.NOT_LINUX, `This host is ${platform}, where AppCrane does not manage the runtime: upgrade it yourself.`);
  const bundled = (reason, why) => {
    if (underSafeBoot && nodeDistArch(arch)) {
      return { ...base, upgrade: true, reason: 'bundling', method: 'bundled',
        message: `${sec.message} ${why}, so AppCrane is downloading the official Node ${sec.major} build into its own directory.` };
    }
    return leave(reason, `${why}, and AppCrane cannot bring its own Node here: upgrade the runtime yourself.`);
  };
  if (!isRoot && !hasSudo) return bundled(SKIP.NOT_ROOT, 'This process is not root');
  if (!hasApt) return bundled(SKIP.NO_APT, 'apt-get is unavailable');
  if (nodePath && !/^\/usr\/(bin|local\/bin)\/node$/.test(nodePath)) {
    return bundled(SKIP.NOT_SYSTEM, `Its binary is at ${nodePath}, not a system package path`);
  }
  return {
    ...base, upgrade: true, reason: 'upgrading',
    message: `${sec.message} Installing the latest Node ${sec.major}.x before dependencies.`,
    commands: isRoot ? [
      ['bash', ['-c', `set -o pipefail; curl -fsSL https://deb.nodesource.com/setup_${sec.major}.x | bash -`]],
      ['apt-get', ['install', '-y', 'nodejs']],
    ] : [
      ['bash', ['-c', `set -o pipefail; curl -fsSL https://deb.nodesource.com/setup_${sec.major}.x | sudo -n bash -`]],
      ['sudo', ['-n', 'env', 'DEBIAN_FRONTEND=noninteractive', 'NEEDRESTART_MODE=l', 'apt-get', 'install', '-y', 'nodejs']],
    ],
  };
}

/** Did a security upgrade take? Asked with the version the `node` now on PATH reports. */
export function verifySecurityUpgrade(installedVersion, securityRelease = null) {
  const sec = nodeSecurityStatus(installedVersion, undefined, securityRelease);
  return sec.status === 'ok'
    ? { ok: true, message: `Node ${installedVersion} is now installed and has the security fixes; the restart will pick it up.` }
    : { ok: false, message: `After the upgrade the runtime on PATH is still ${installedVersion || 'unreadable'}: ${sec.message}` };
}

/**
 * Did the upgrade actually take? Called with the major reported by the `node`
 * now on PATH — not by this process, which keeps running the binary it started
 * with and would report the old version no matter what.
 */
export function verifyUpgrade(installedMajor, floor) {
  if (Number.isFinite(installedMajor) && installedMajor >= floor) {
    return { ok: true, message: `Node ${installedMajor} is now installed; the restart will pick it up.` };
  }
  return {
    ok: false,
    message: `The Node upgrade reported success but the runtime on PATH is still ${installedMajor || 'unreadable'} ` +
      `(floor ${floor}). Not installing dependencies against it.`,
  };
}
