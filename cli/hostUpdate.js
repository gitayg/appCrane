import { existsSync, readFileSync } from 'fs';
import { join } from 'path';
import * as out from './output.js';
import { runHostUpdate, reportHostUpdate } from '../server/services/hostUpdate.js';

// The server reads .env, a shell does not: honour the same opt-outs here.
function optOuts(projectDir) {
  const env = { ...process.env };
  const file = join(projectDir, '.env');
  if (!existsSync(file)) return env;
  for (const line of readFileSync(file, 'utf8').split('\n')) {
    const m = /^\s*(APPCRANE_SKIP_CADDY_UPGRADE|APPCRANE_SKIP_HOST_REBOOT)\s*=\s*["']?(\w*)/.exec(line);
    if (m && env[m[1]] === undefined) env[m[1]] = m[2];
  }
  return env;
}

// With AppCrane not answering, a reboot would hide the failed update.
async function appcraneAnswers(tries = 45) {
  for (let i = 0; i < tries; i++) {
    try { if ((await fetch(`http://127.0.0.1:${process.env.PORT || 5001}/api/info`, { signal: AbortSignal.timeout(3000) })).ok) return true; } catch (_) {}
    await new Promise((r) => setTimeout(r, 2000));
  }
  return false;
}

export async function updateHost({ projectDir, allowReboot }) {
  out.info('Checking the web server (Caddy) and pending reboots...');
  const result = await runHostUpdate({
    allowReboot, log: out, env: optOuts(projectDir),
    beforeReboot: async () => ((await appcraneAnswers()) ? null : 'AppCrane is not answering, so it was not rebooted'),
  });
  reportHostUpdate(result, out);
  return result;
}
