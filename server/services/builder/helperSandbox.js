// The `docker run` placement flags every container that runs AI-written code
// or holds a Claude credential gets (the coder, Ask, planner, codebase summary,
// AppStudio generator, Crew app-coder, AppStudio npm install): the isolated app
// network instead of Docker's default bridge, where the managed database
// containers sit and anything can dial their own addresses with nothing
// filtering it, and the app's gVisor runtime when its policy requires one. A
// host that cannot give the required runtime refuses the start (runtimeRunArgs
// throws), as it does for the app itself. Both come through
// containerIsolation.js (AppCrane Pro gvisor and egress; without Pro, an app
// that must run under runsc, or egress_coder_mode enforce, refuses the start).
//
// Outbound control (egress_coder_mode, the Pro egress module's helperPolicy.js):
// observe adds the egress proxy env and keeps the network; enforce replaces
// the network with the namespace of an anchor that has no default route, so
// the proxy is the only way out. A caller whose argv also has --add-host runs
// it through fitHelperArgv; anchors are released with releaseHelperSandbox.

import { ensureAppNetwork } from '../docker.js';
import { helperIsolation, fitHelperArgv, releaseHelperArgv, releaseHelperNamed } from '../containerIsolation.js';

export { fitHelperArgv };

export async function helperSandboxArgs({ slug = null, kind = 'agent', name = null } = {}) {
  const network = await ensureAppNetwork();
  return helperIsolation({ slug, kind, name, appNetwork: network });
}

/** Remove the anchor an argv (or sandbox fragment) joins, if any. Never throws. */
export function releaseHelperSandbox(argv) {
  return releaseHelperArgv(argv);
}

/** Remove the anchor of the helper container named `name`, if one exists. Never throws. */
export function releaseHelperSandboxFor(name) {
  return releaseHelperNamed(name);
}
