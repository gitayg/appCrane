// Copying an app's production data into its sandbox.
//
// Both trees belong to running containers that can swap a file or a directory
// for a link at any moment, so nothing on the host walks them: the copy runs in
// a throwaway container that mounts only the two directories, production
// read-only. A link can then only lead inside that container. The sandbox side
// is emptied first, which is what `rsync --delete` did.

import { execFile } from 'child_process';
import { promisify } from 'util';
import { randomBytes } from 'crypto';
import { resolve } from 'path';
import { HELPER_IMAGE, HELPER_CAPS, HELPER_LABEL } from './volumeHelper.js';
import { OOM_APP_FLAG } from './oomPriority.js';
import { CPU_APP_FLAG } from './cpuPriority.js';

const execFileAsync = promisify(execFile);
const COPY_TIMEOUT_MS = 10 * 60 * 1000;

export const COPY_SCRIPT = 'find /to -mindepth 1 -maxdepth 1 -exec rm -rf {} + && cp -a /from/. /to/';

// Restoring an archive into data a running app is still writing (a restore with
// keep_running): the same helper, so a link the app plants leads nowhere.
export const EXTRACT_SCRIPT = 'tar -xzf /from -C /to';

export function copyHelperArgs({ from, to, name, image = HELPER_IMAGE, script = COPY_SCRIPT }) {
  for (const p of [from, to]) {
    if (typeof p !== 'string' || !p.startsWith('/') || /[,\n"]/.test(p)) throw new Error(`cannot mount ${JSON.stringify(p)} for the copy`);
  }
  return [
    'run', '--rm', '--name', name,
    OOM_APP_FLAG,
    CPU_APP_FLAG,
    '--pull', 'never',
    '--user', '0:0',
    '--network', 'none',
    '--label', HELPER_LABEL,
    '--security-opt', 'no-new-privileges',
    '--cap-drop', 'ALL',
    ...HELPER_CAPS.flatMap((c) => ['--cap-add', c]),
    '--read-only',
    '--pids-limit', '64',
    '--mount', `type=bind,source=${from},target=/from,readonly`,
    '--mount', `type=bind,source=${to},target=/to`,
    '--entrypoint', 'sh',
    image,
    '-c', script,
  ];
}

export const extractIntoLiveData = ({ archive, to }, opts) => runCopyHelper({ from: archive, to, script: EXTRACT_SCRIPT }, opts);
export const copyAppData = ({ from, to }, opts) => runCopyHelper({ from, to, script: COPY_SCRIPT }, opts);

async function runCopyHelper({ from, to, script }, { exec = execFileAsync } = {}) {
  const name = `appcrane-copy-${randomBytes(6).toString('hex')}`;
  const args = copyHelperArgs({ from: resolve(from), to: resolve(to), name, script });
  try {
    await exec('docker', ['image', 'inspect', '--format', '{{.Id}}', HELPER_IMAGE], { timeout: 30000 });
  } catch (_) {
    await exec('docker', ['pull', HELPER_IMAGE], { timeout: 300000 });
  }
  try {
    await exec('docker', args, { timeout: COPY_TIMEOUT_MS });
  } catch (e) {
    // A timeout ends the docker client, not the container.
    await exec('docker', ['rm', '-f', name], { timeout: 30000 }).catch(() => {});
    throw e;
  }
}
