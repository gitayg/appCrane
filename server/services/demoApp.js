// The "Get started" card's demo app: a Crane-hosted repository with
// templates/demo in it, deployed to sandbox, so a new server shows a real app
// before anyone has written one. An ordinary app from then on: it counts
// toward the app limit and is deleted like any other.
import { getDb } from '../db.js';
import { AppError } from '../utils/errors.js';

export const DEMO_SLUG = 'equipment-requests';
const DEMO_NAME = 'Equipment requests';

/** The demo app's state for the card: null, or { slug, status, error }. */
export function demoAppState(db = getDb()) {
  const app = db.prepare('SELECT id, slug FROM apps WHERE slug = ?').get(DEMO_SLUG);
  if (!app) return null;
  const last = db.prepare("SELECT status FROM deployments WHERE app_id = ? AND env = 'sandbox' ORDER BY id DESC LIMIT 1").get(app.id);
  const live = db.prepare("SELECT 1 FROM deployments WHERE app_id = ? AND status = 'live' LIMIT 1").get(app.id);
  return { slug: app.slug, status: live ? 'live' : last?.status === 'failed' ? 'failed' : last ? 'deploying' : 'created' };
}

/** Create it (once), or deploy it again after a failed first try. */
export async function addDemoApp(user, deps = {}) {
  const db = getDb();
  let app = db.prepare('SELECT * FROM apps WHERE slug = ?').get(DEMO_SLUG);
  if (app) {
    if (app.source_type !== 'managed' || app.name !== DEMO_NAME) throw new AppError(`There is already an app at /${DEMO_SLUG}`, 409, 'SLUG_TAKEN');
    if (demoAppState(db).status === 'live') return demoAppState(db);
  } else {
    const { callTool } = await import('./mcpTools.js');
    const { assertMayCreateApp } = await import('./appLimit.js');
    assertMayCreateApp(db, user);
    await callTool(user, 'appcrane_create_managed_app', {
      name: DEMO_NAME, slug: DEMO_SLUG,
      description: 'Demo app: people ask for equipment, the app\'s admins approve.',
      intake: { purpose: 'Demo app that shows how AppCrane works', data_classification: 'internal' },
    });
    app = db.prepare('SELECT * FROM apps WHERE slug = ?').get(DEMO_SLUG);
  }

  // A first try can stop after the app row and before its files.
  const { readManagedRepoFile } = await import('./managedRepo.js');
  const seeded = await Promise.resolve().then(() => readManagedRepoFile(app, 'package.json')).catch(() => null);
  if (!seeded) {
    const { DEMO_TEMPLATE_ID, seedManagedAppFromTemplate } = await import('./scaffoldTemplates.js');
    const r = await seedManagedAppFromTemplate(app, DEMO_TEMPLATE_ID, { actorId: user.id });
    if (!r.seeded) throw new AppError(`The demo app was created, but its files could not be saved: ${r.error}`, 500, 'DEMO_SEED_FAILED');
  }

  const deployer = await import('./deployer.js');
  const { getPortsForSlot } = await import('./portAllocator.js');
  deployer.assertNoInflightDeploy(db, app.id, 'sandbox', app.slug);
  await deployer.refuseDeployForMemory({ db, app, env: 'sandbox', userId: user.id });
  const id = db.prepare("INSERT INTO deployments (app_id, env, status, deployed_by, release_label) VALUES (?, 'sandbox', 'pending', ?, 'Demo')").run(app.id, user.id).lastInsertRowid;
  (deps.deployApp || deployer.deployApp)(id, app, 'sandbox', getPortsForSlot(app.slot)).catch(() => { /* on the deployment row */ });
  return demoAppState(db);
}
