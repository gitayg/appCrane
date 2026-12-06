import { execFileSync } from 'child_process';

// `crane update` runs as the checkout's owner, not root: running it under sudo
// leaves root-owned files in the checkout. Only the restart needs root, so a
// non-root operator's refused systemctl is retried once with `sudo -n` (never
// prompts; fails at once when sudo needs a password).
export function restartService(unit, { log, version, env = process.env, isRoot = process.getuid?.() === 0 } = {}) {
  const opts = { stdio: 'pipe', env };
  try {
    execFileSync('systemctl', ['restart', unit], opts);
    log.ok(`AppCrane v${version} restarted!`);
    return true;
  } catch (e) {
    log.warn('systemctl restart failed: ' + e.message);
    if (isRoot) {
      log.dim(`Try manually: systemctl restart ${unit}`);
      return false;
    }
  }
  try {
    execFileSync('sudo', ['-n', 'systemctl', 'restart', unit], opts);
    log.ok(`AppCrane v${version} restarted (sudo -n systemctl restart ${unit})`);
    return true;
  } catch (e) {
    log.warn('sudo -n systemctl restart failed: ' + e.message);
    log.dim(`AppCrane was updated but not restarted. Run it yourself: sudo systemctl restart ${unit}`);
    return false;
  }
}
