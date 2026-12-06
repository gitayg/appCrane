// 8. Customer responsibility: controls AppCrane cannot see from inside its own
// process. Listed so the report is complete; none of them is measured.

import { notMeasured } from '../item.js';

const REASON = 'Customer responsibility, not measured.';
const SOURCE = 'outside AppCrane';

const ITEMS = [
  ['customer.host_os_fips', 'Host operating system FIPS validation', 'Whether the host OS, kernel and SSH run validated cryptography (docs/FIPS.md, "What the deployer must provide").'],
  ['customer.entropy', 'Kernel entropy source (SP 800-90B)', 'The entropy source validation of the host kernel random number generator.'],
  ['customer.network', 'Network boundary and firewall', 'Firewalls, network segmentation and who can reach the host.'],
  ['customer.idp', 'Identity provider configuration', 'The IdP\'s multi-factor, password and account lifecycle policies.'],
  ['customer.backup_storage', 'Off-site backup storage', 'Where off-site backups are stored, who can read them and how long they are kept.'],
  ['customer.policies_hr', 'Policies and personnel', 'Security policies, staff screening, training and access approval procedures.'],
];

export function customerSection() {
  return ITEMS.map(([id, label, what]) => notMeasured({ id, label, source: SOURCE, reason: `${REASON} ${what}` }));
}
