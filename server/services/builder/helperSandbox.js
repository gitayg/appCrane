// The `docker run` placement flags every container that runs AI-written code
// or holds a Claude credential gets (the coder, Ask, planner, codebase summary,
// AppStudio generator, Crew app-coder, AppStudio npm install): the isolated app
// network instead of Docker's default bridge, where the managed database
// containers sit and anything can dial their own addresses with nothing
// filtering it, and the app's gVisor runtime when its policy requires one. A
// host that cannot give the required runtime refuses the start (runtimeRunArgs
// throws), as it does for the app itself.
//
// Outbound control (egress_coder_mode, services/egress/helperPolicy.js):
// observe adds the egress proxy env and keeps the network; enforce replaces
// the network with the namespace of an anchor that has no default route, so
// the proxy is the only way out. A caller whose argv also has --add-host runs
// it through fitHelperArgv; anchors are released with releaseHelperSandbox.

import { ensureAppNetwork } from '../docker.js';
import { runtimeRunArgs } from '../containerRuntime.js';
import {
  helperEgressPlan, startHelperAnchor, helperEgressFlags, fitHelperArgv, anchorOfArgv, releaseHelperAnchor, helperAnchorName,
} from '../egress/helperContainer.js';

export { fitHelperArgv };

export async function helperSandboxArgs({ slug = null, kind = 'agent', name = null } = {}) {
  const network = await ensureAppNetwork();
  const plan = await helperEgressPlan({ slug, kind, name, appNetwork: network });
  const confined = !!plan?.anchor;
  const runtime = slug ? await runtimeRunArgs(slug, undefined, { dns: !confined }) : [];
  if (confined) await startHelperAnchor(plan, { slug, kind });
  return [...runtime, ...(confined ? [] : ['--network', network]), ...helperEgressFlags(plan)];
}

/** Remove the anchor an argv (or sandbox fragment) joins, if any. Never throws. */
export function releaseHelperSandbox(argv) {
  return releaseHelperAnchor(anchorOfArgv(argv));
}

/** Remove the anchor of the helper container named `name`, if one exists. Never throws. */
export function releaseHelperSandboxFor(name) {
  let anchor;
  try { anchor = helperAnchorName(name); } catch (_) { return Promise.resolve(); }
  return releaseHelperAnchor(anchor);
}
