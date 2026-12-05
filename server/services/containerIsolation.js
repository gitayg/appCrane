import { getDb } from '../db.js';
import { getSync } from '../pro/index.js';

// The one place a container start asks how the container is isolated: the
// egress policy and the gVisor runtime, both AppCrane Pro features reached
// through the registry (server/pro/index.js). With Pro installed these are the
// real modules; without it, the fail-closed stubs (server/pro/stubs/egress.js,
// gvisor.js), which refuse an app set up to be protected rather than start it
// less isolated. Every path that starts an app or helper container comes
// through here (test/container-start-gate.test.js lists them):
//
//   assertStartAllowed   before a running container is stopped (deploy,
//                        restart, disk convert) and before an existing
//                        container is started again (wake, docker restart);
//   appStartIsolation    the egress plan and runtime flags of a new app
//                        container (docker.js runAppContainer);
//   placeAppContainer    the argv rewrite and anchor of an enforced app;
//   helperIsolation      the runtime and network flags of a helper container
//                        (builder/helperSandbox.js);
//   helperRuntimeArgs    the runtime flags of a helper with no network.

const egress = () => getSync('egress');
const gvisor = () => getSync('gvisor');

/** Throws (with the running container untouched) when this app may not be started now. */
export async function assertStartAllowed({ slug, env }, db = getDb()) {
  await egress().assertStartAllowed({ slug, env }, db);
  await gvisor().assertStartAllowed({ slug, env }, db);
}

/** { egress: plan | null, runtimeArgs } for a new app container, or a throw. */
export async function appStartIsolation({ slug, env }, db = getDb()) {
  const plan = await egress().egressPlan({ slug, env }, db);
  // An egress-enforced app gets no resolver of its own: it shares the
  // anchor's, which points nowhere on purpose.
  const runtimeArgs = await gvisor().runtimeRunArgs(slug, db, { dns: !plan });
  return { egress: plan, runtimeArgs };
}

/** The app's `docker run` argv placed for its egress plan (the anchor started), or unchanged when there is none. */
export async function placeAppContainer(args, plan, { slug, env }) {
  if (!plan) return args;
  const m = egress();
  const { appArgs, publish } = m.applyEgressPlan(args, plan);
  await m.startAnchor(plan, publish, { slug, env });
  return appArgs;
}

/** After an app container is removed: its anchor, if any. */
export function releaseAppContainer(slug, env) {
  return egress().removeAnchor(slug, env);
}

/** Boot: the egress proxy for the enforced containers already running. */
export function resumeIsolation() {
  return egress().resumeEgress();
}

/**
 * The runtime and network flags of a helper container (coder, Ask, agent,
 * Crew, npm), or a throw. `slug` null: no app, so no app runtime.
 */
export async function helperIsolation({ slug = null, kind = 'agent', name = null, appNetwork }) {
  const m = egress();
  const plan = await m.helperEgressPlan({ slug, kind, name, appNetwork });
  const confined = !!plan?.anchor;
  const runtime = slug ? await gvisor().runtimeRunArgs(slug, undefined, { dns: !confined }) : [];
  if (confined) await m.startHelperAnchor(plan, { slug, kind });
  return [...runtime, ...(confined ? [] : ['--network', appNetwork]), ...m.helperEgressFlags(plan)];
}

/** The runtime flags alone, for a helper that gets `--network none`. */
export function helperRuntimeArgs(slug) {
  return gvisor().runtimeRunArgs(slug);
}

export function fitHelperArgv(argv) {
  return egress().fitHelperArgv(argv);
}

/** Remove the egress anchor an argv joins, if any. Never throws. */
export function releaseHelperArgv(argv) {
  const m = egress();
  return m.releaseHelperAnchor(m.anchorOfArgv(argv));
}

/** Remove the egress anchor of the helper container named `name`, if one exists. Never throws. */
export function releaseHelperNamed(name) {
  const m = egress();
  let anchor;
  try { anchor = m.helperAnchorName(name); } catch (_) { return Promise.resolve(); }
  return m.releaseHelperAnchor(anchor);
}
