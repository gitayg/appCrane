// The only attestation module that reads the gVisor and egress services.
// They are public on main (imported the same way governance/risk.js does);
// the open-core split moves them to the Pro overlay, where public code reaches
// them through server/pro/index.js getSync('gvisor' | 'egress'). Keeping every
// such import here means that merge changes this one file.

import { effectiveRuntime, platformDefault, platformDefaultSource, runscUnderFips } from '../containerRuntime.js';
import { egressMode } from '../egress/policy.js';

export const isolation = {
  effectiveRuntime,
  platformDefault,
  platformDefaultSource,
  runscUnderFips,
  egressMode,
};
