// Who gets an auto-patch outcome mail (dependency and image runs alike): the
// app owners always; the active platform admins too when the run failed in
// production (rolled back, or not rolled back and a person must act now).
// One entry per lower-cased e-mail address, owners first, so someone who is
// both gets one mail, as an owner.

import { appOwners, platformAdmins } from '../memoryAdmissionMail.js';

export const OWNER_FOOTER = 'You receive this as an owner of the app. Owners and platform admins can turn auto-patch off on the app\'s Manage page.';
export const ADMIN_FOOTER = 'You receive this as a platform admin because an auto-patch failed in production.';

export function failedInProduction(run) {
  return run.status === 'rolled_back' || (run.status === 'fallback' && !!run.production_deployment_id);
}

/** [{ id, email, as: 'owner' | 'admin' }] for this app and run outcome. */
export function patchMailRecipients(db, appId, run) {
  const seen = new Set();
  const out = [];
  const add = (u, as) => {
    const key = String(u.email).trim().toLowerCase();
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ id: u.id, email: u.email, as });
  };
  for (const o of appOwners(db, appId)) add(o, 'owner');
  if (failedInProduction(run)) for (const a of platformAdmins(db)) add(a, 'admin');
  return out;
}
