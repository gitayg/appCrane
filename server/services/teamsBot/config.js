// The Microsoft Teams bot this server answers as (v2.208.0): its Azure app id,
// tenant and secret, set by a platform admin in Settings > Mail & Teams.
// Single tenant only: Microsoft stopped the creation of multi-tenant bots, and
// one tenant is also what lets a Teams account stand for a person here.

import { getDb } from '../../db.js';
import { encrypt, decrypt } from '../encryption.js';
import { ChatError } from '../chatNotify.js';

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const guid = (v, what) => {
  const s = String(v || '').trim().toLowerCase();
  if (!GUID.test(s)) throw new ChatError(`${what} must look like 00000000-0000-0000-0000-000000000000`);
  return s;
};

export const botRow = (db = getDb()) => db.prepare('SELECT * FROM teams_bot WHERE id = 1').get() || null;

export function botCredentials(db = getDb()) {
  const row = botRow(db);
  if (!row) throw new ChatError('No Teams bot is set up', 409, 'NO_TEAMS_BOT');
  return { appId: row.app_id, tenantId: row.tenant_id, secret: decrypt(row.secret_enc) };
}

export function botView(db = getDb()) {
  const row = botRow(db);
  return row && {
    app_id: row.app_id, tenant_id: row.tenant_id, direct_release: row.direct_release === 1,
    updated_at: row.updated_at, last_heard_at: row.last_heard_at,
  };
}

/** The values to save, checked. An empty secret keeps the stored one, for the same app and tenant only. */
export function readBotInput({ app_id: appId, tenant_id: tenantId, secret } = {}, db = getDb()) {
  const out = { appId: guid(appId, 'The application (client) id'), tenantId: guid(tenantId, 'The directory (tenant) id'), secret: String(secret || '').trim() };
  if (!out.secret) {
    const row = botRow(db);
    if (!row || row.app_id !== out.appId || row.tenant_id !== out.tenantId) throw new ChatError('The client secret is required');
    out.secret = decrypt(row.secret_enc);
  }
  if (out.secret.length > 500) throw new ChatError('The client secret is too long');
  return out;
}

export function saveBot({ appId, tenantId, secret, userId }, db = getDb()) {
  const before = botRow(db);
  db.transaction(() => {
    // Channels and cards belong to one bot: another bot cannot post there or edit them.
    if (before && (before.app_id !== appId || before.tenant_id !== tenantId)) {
      db.prepare("DELETE FROM platform_chat_channels WHERE kind = 'teams-bot'").run();
      db.prepare('DELETE FROM teams_bot').run();
    }
    db.prepare(`INSERT INTO teams_bot (id, app_id, tenant_id, secret_enc, updated_by) VALUES (1, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET secret_enc = excluded.secret_enc, updated_by = excluded.updated_by, updated_at = datetime('now')`)
      .run(appId, tenantId, encrypt(secret), userId ?? null);
  })();
}

export function setDirectRelease(on, db = getDb()) {
  if (typeof on !== 'boolean') throw new ChatError('direct_release must be true or false');
  if (!db.prepare('UPDATE teams_bot SET direct_release = ? WHERE id = 1').run(on ? 1 : 0).changes) throw new ChatError('No Teams bot is set up', 409, 'NO_TEAMS_BOT');
}

export function deleteBot(db = getDb()) {
  db.transaction(() => {
    db.prepare("DELETE FROM platform_chat_channels WHERE kind = 'teams-bot'").run();
    db.prepare('DELETE FROM teams_bot').run();
  })();
}
