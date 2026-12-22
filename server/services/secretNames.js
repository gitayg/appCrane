// The audit log records which secrets were set, deleted or revealed, by name.
// Names are part of an app's secrets, so whoever may read the log but not the
// secrets sees that it happened, by whom and when, and not which one.
import { canAccessAppSecrets } from './permissions.js';

export const SECRET_NAME_HIDDEN = '[secret name hidden]';
const SECRET_ACTION_RE = /(^|[-_.])(env|secrets?)([-_.]|$)/i;
const NAME_FIELD_RE = /^(reference|references|connection|key|keys|vars|name|names|path|paths|variable|variables|error|message|reason)$|env_?(keys|vars|names)|(imported|kept|invalid)_keys|secret_?names?/i;

const hide = (v) => (Array.isArray(v) ? v.map(() => SECRET_NAME_HIDDEN)
  : v && typeof v === 'object' ? { hidden: SECRET_NAME_HIDDEN } : SECRET_NAME_HIDDEN);

function mask(value, onSecretAction) {
  if (Array.isArray(value)) return value.map((v) => mask(v, onSecretAction));
  if (!value || typeof value !== 'object') return value;
  return Object.fromEntries(Object.entries(value).map(([k, v]) => {
    const named = onSecretAction ? NAME_FIELD_RE.test(k) : /env_?(keys|vars|names)|(imported|kept|invalid)_keys|secret_?names?/i.test(k);
    return [k, named && v != null ? hide(v) : mask(v, onSecretAction)];
  }));
}

/** An audit row's `detail` (JSON text or a value) as `user` may read it. */
export function auditDetailFor(user, app, action, detail) {
  if (detail == null || canAccessAppSecrets(user, app)) return detail;
  // The health check is the owner's too: its path can carry a token.
  const secretAction = SECRET_ACTION_RE.test(String(action || ''));
  if (/^health-config/.test(String(action || ''))) return typeof detail === 'string' ? JSON.stringify({ hidden: 'health check settings' }) : { hidden: 'health check settings' };
  if (typeof detail !== 'string') return mask(detail, secretAction);
  try { return JSON.stringify(mask(JSON.parse(detail), secretAction)); } catch (_) { return secretAction ? SECRET_NAME_HIDDEN : detail; }
}
