// Delete one environment variable of an app. The dashboard's route and the MCP
// tool both come here, so the production-write permission holds for a delete as
// it does for a set. The caller has checked who may touch the app's secrets.
// There is no history: a deleted value is gone. The running container keeps it
// until it is next restarted or deployed.

import { getDb } from '../db.js';
import { AppError } from '../utils/errors.js';
import { decrypt } from './encryption.js';
import { userHasAppPermission } from './permissions.js';
import { retainedSecretName } from './secretRefs.js';

/** Returns the name of the AWS secret that stays behind, or null. Throws 403 or 404. */
export function deleteEnvVar({ user, app, env, key }, db = getDb()) {
  if (env === 'production' && !userHasAppPermission(user, app, 'env.write.production')) {
    throw new AppError('Forbidden: deleting production env vars requires the env.write.production permission for this app.', 403, 'FORBIDDEN');
  }
  const row = db.prepare('SELECT value_encrypted FROM env_vars WHERE app_id = ? AND env = ? AND key = ?').get(app.id, env, key);
  if (!row) throw new AppError(`Env var '${key}' not found in ${env}`, 404, 'NOT_FOUND');
  let retained = null;
  try { retained = retainedSecretName(app, env, decrypt(row.value_encrypted)); } catch { /* an undecryptable row can still be deleted */ }
  db.prepare('DELETE FROM env_vars WHERE app_id = ? AND env = ? AND key = ?').run(app.id, env, key);
  return retained;
}
