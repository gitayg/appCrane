// The "Get started" card a platform admin sees on a new server: what is done,
// read from the server each time, never ticked by hand. Hidden for good when
// dismissed, and never shown on a server that already ran apps (migration 363).
import { demoAppState } from './demoApp.js';
import { mailReady } from './guests.js';
import { onSharedDomain } from '../utils/sharedDomain.js';

export const SETUP_CARD_SETTING = 'setup_card';

const setting = (db, key) => db.prepare('SELECT value FROM settings WHERE key = ?').get(key)?.value || '';
const some = (db, sql) => !!db.prepare(sql).get();

/** True for the installer's trial address: it works, but it is not the customer's. */
export function trialAddress(env = process.env) {
  return onSharedDomain(env.CRANE_DOMAIN) || env.CRANE_TLS === 'internal';
}

export function setupStatus(db, env = process.env) {
  const demo = demoAppState(db);
  const steps = {
    app: some(db, "SELECT 1 FROM deployments WHERE status = 'live' LIMIT 1"),
    agent: some(db, 'SELECT 1 FROM user_mcp_keys WHERE last_used_at IS NOT NULL LIMIT 1') || some(db, 'SELECT 1 FROM oauth_tokens LIMIT 1'),
    domain: !!env.CRANE_DOMAIN && !trialAddress(env),
    mail: mailReady(),
    backup: setting(db, 'backup_s3_enabled') === '1',
    people: some(db, "SELECT 1 FROM users WHERE COALESCE(kind, 'human') = 'human' AND active = 1 LIMIT 1 OFFSET 1"),
  };
  return {
    show: setting(db, SETUP_CARD_SETTING) !== 'hidden' && Object.values(steps).some((done) => !done),
    address: env.CRANE_DOMAIN || null,
    trial_address: trialAddress(env),
    self_signed: env.CRANE_TLS === 'internal',
    steps,
    demo,
  };
}

export function hideSetupCard(db, hidden, actorId) {
  db.prepare(`INSERT INTO settings (key, value, updated_by, updated_at) VALUES (?, ?, ?, datetime('now'))
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at`)
    .run(SETUP_CARD_SETTING, hidden ? 'hidden' : 'shown', actorId);
}
