// How an app's variables reach `docker run`.
//
// `docker run -e KEY=value` puts the value in the command line, which every
// local user can read in `ps` while the container starts. The values go in a
// 0600 --env-file instead, removed as soon as docker has read it. That file is
// one KEY=value per line, so a value it cannot carry (a line break, or longer
// than docker's line buffer) is handed over in the docker CLI's own environment
// and named with `-e KEY`, unless the name would change how the CLI itself
// runs; only then does it stay in the command line, as before.
import { mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

const MAX_LINE = 60_000;
const CLI_NAMES = /^(?:LD_|DYLD_|DOCKER_|BUILDKIT|COMPOSE_|OTEL_|GO|SSL_|SSH_|XDG_|LC_|MALLOC|GLIBC|GCONV|TMP|TEMP|RES_|(?:HTTPS?|NO|ALL|FTP)_PROXY$|(?:HOME|PATH|USER|LANG|PWD|SHELL|TERM|HOSTALIASES|LOCPATH|NLSPATH)$)/i;

const fitsFile = (k, v) => /^[^\s=#][^\s=]*$/.test(k) && !/[\r\n\0]/.test(v) && Buffer.byteLength(k) + Buffer.byteLength(v) < MAX_LINE;

/** { args, childEnv, dispose } for these variables. dispose() removes the file. */
export function runEnvArgs(vars) {
  const args = [];
  const lines = [];
  const childEnv = {};
  for (const [k, raw] of Object.entries(vars || {})) {
    const v = `${raw}`;
    if (fitsFile(k, v)) lines.push(`${k}=${v}`);
    else if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(k) && !CLI_NAMES.test(k) && !v.includes('\0')) { childEnv[k] = v; args.push('-e', k); }
    else args.push('-e', `${k}=${v}`);
  }
  let dir = null;
  if (lines.length) {
    dir = mkdtempSync(join(tmpdir(), 'appcrane-env-'));
    const file = join(dir, 'env');
    writeFileSync(file, `${lines.join('\n')}\n`, { mode: 0o600 });
    args.unshift('--env-file', file);
  }
  return {
    args,
    childEnv: Object.keys(childEnv).length ? childEnv : null,
    dispose() { if (dir) rmSync(dir, { recursive: true, force: true }); },
  };
}
