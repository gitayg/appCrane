// The only attestation module that reads the gVisor and egress features.
// Both are AppCrane Pro, reached through the registry (server/pro/index.js
// getSync): with the overlay installed these are the real modules, without it
// the fail-closed stubs, and `gvisorAvailable` / `egressAvailable` say which,
// so a section never reports isolation the install cannot provide.

import { getSync } from '../../pro/index.js';

const gvisor = () => getSync('gvisor');
const egress = () => getSync('egress');

export const isolation = {
  gvisorAvailable: () => gvisor().available === true,
  egressAvailable: () => egress().available === true,
  effectiveRuntime: (app, db) => gvisor().effectiveRuntime(app, db),
  platformDefault: (db) => gvisor().platformDefault(db),
  platformDefaultSource: (db) => gvisor().platformDefaultSource(db),
  runscUnderFips: (db) => gvisor().runscUnderFips(db),
  egressMode: (db) => egress().egressMode(db),
};
