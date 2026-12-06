// Control references for every attestation report item, in one place.
//
// These are identifiers only: no control text is reproduced or paraphrased
// here. A reader looks each one up in the framework itself:
//   soc2      AICPA Trust Services Criteria (2017, revised points of focus 2022)
//   iso27001  ISO/IEC 27001:2022 Annex A
//   nist171   NIST SP 800-171 Rev. 2 (the requirements CMMC Level 2 assesses)
// A reference says which control an item is evidence for. It does not say the
// control is met.

import { CONTROLS } from '../evidencePack/controls.js';

export const FRAMEWORKS = Object.freeze({
  soc2: 'AICPA SOC 2 Trust Services Criteria',
  iso27001: 'ISO/IEC 27001:2022 Annex A',
  nist171: 'NIST SP 800-171 Rev. 2 (CMMC Level 2)',
});

// SOC 2 ids the evidence pack does not carry a file for, used by items here.
export const SOC2_EXTRA = Object.freeze(['CC1.4', 'CC5.3', 'CC6.6', 'CC6.7', 'CC6.8']);
export const SOC2_IDS = Object.freeze([...CONTROLS.map((c) => c.id), ...SOC2_EXTRA]);

const r = (soc2, iso27001, nist171) => Object.freeze({ soc2: Object.freeze(soc2), iso27001: Object.freeze(iso27001), nist171: Object.freeze(nist171) });

export const REFS = Object.freeze({
  // 1. Cryptography
  'crypto.fips_setting': r(['C1.1'], ['A.8.24'], ['3.13.11']),
  'crypto.fips_active': r(['C1.1'], ['A.8.24'], ['3.13.11']),
  'crypto.node_provider': r(['C1.1'], ['A.8.24'], ['3.13.11']),
  'crypto.self_check': r(['C1.1'], ['A.8.24'], ['3.13.11']),
  'crypto.legacy_algorithms': r(['C1.1'], ['A.8.24', 'A.5.17'], ['3.13.11', '3.5.10']),
  'crypto.short_hmac_keys': r(['C1.1'], ['A.8.24'], ['3.13.11']),
  'crypto.host_kernel_flag': r(['C1.1'], ['A.8.24'], ['3.13.11']),
  'crypto.caddy': r(['CC6.7', 'C1.1'], ['A.8.24'], ['3.13.8', '3.13.11']),
  'crypto.tls_pq': r(['CC6.7'], ['A.8.24'], ['3.13.8']),
  // 2. Identity and access
  'identity.sso_provider': r(['CC6.1'], ['A.5.16', 'A.8.5'], ['3.5.1', '3.5.2']),
  'identity.sso_required': r(['CC6.1'], ['A.5.17', 'A.8.5'], ['3.5.2']),
  'identity.mfa_required': r(['CC6.1'], ['A.8.5'], ['3.5.3']),
  'identity.admin_mfa': r(['CC6.1'], ['A.8.2', 'A.8.5'], ['3.5.3']),
  'identity.platform_admins': r(['CC6.1', 'CC6.3'], ['A.5.15', 'A.5.18', 'A.8.2'], ['3.1.5', '3.1.7']),
  'identity.session_policy': r(['CC6.1'], ['A.8.5'], ['3.1.11']),
  'identity.lockout': r(['CC6.1'], ['A.8.5'], ['3.1.8']),
  'identity.api_key_expiry': r(['CC6.2'], ['A.5.17'], ['3.5.2']),
  'identity.stale_accounts': r(['CC6.2', 'CC6.3'], ['A.5.18'], ['3.5.6']),
  // 3. Change control
  'change.release_check': r(['CC8.1'], ['A.8.25', 'A.8.29', 'A.8.32'], ['3.4.3', '3.4.4']),
  'change.step_up': r(['CC6.1', 'CC8.1'], ['A.8.5', 'A.8.32'], ['3.4.5', '3.5.3']),
  'change.dual_approval': r(['CC8.1'], ['A.8.31', 'A.8.32'], ['3.4.3', '3.4.5']),
  'change.open_promotions': r(['CC8.1'], ['A.8.32'], ['3.4.3']),
  // 4. Audit
  'audit.chain': r(['CC7.2'], ['A.8.15'], ['3.3.1', '3.3.8']),
  'audit.siem_sinks': r(['CC7.2', 'CC7.3'], ['A.8.15', 'A.8.16'], ['3.3.4', '3.3.5']),
  'audit.app_streams': r(['CC7.2'], ['A.8.15', 'A.8.16'], ['3.3.5']),
  'audit.event_retention': r(['CC7.2'], ['A.8.15'], ['3.3.1']),
  'audit.audit_log_retention': r(['CC7.2'], ['A.8.15'], ['3.3.1']),
  // 5. Isolation
  'isolation.gvisor_default': r(['CC6.8'], ['A.8.27'], ['3.13.4']),
  'isolation.gvisor_apps': r(['CC6.8'], ['A.8.27'], ['3.13.4']),
  'isolation.egress_mode': r(['CC6.6'], ['A.8.20', 'A.8.22'], ['3.13.1', '3.13.6']),
  'isolation.egress_apps': r(['CC6.6'], ['A.8.20', 'A.8.22'], ['3.13.1', '3.13.6']),
  // 6. Supply chain
  'supply.image_trust_mode': r(['CC7.1', 'CC8.1'], ['A.8.28', 'A.8.30'], ['3.4.1', '3.14.1']),
  'supply.unsigned_live': r(['CC7.1', 'CC8.1'], ['A.8.28', 'A.8.32'], ['3.4.1']),
  'supply.open_advisories': r(['CC7.1'], ['A.8.8'], ['3.11.2', '3.14.1']),
  'supply.scan_coverage': r(['CC7.1'], ['A.8.8'], ['3.11.2']),
  'supply.patch_runs': r(['CC7.1', 'CC8.1'], ['A.8.8', 'A.8.32'], ['3.14.1']),
  // 7. Ownership
  'ownership.orphaned': r(['CC6.3'], ['A.5.9', 'A.5.18'], ['3.1.1']),
  'ownership.dormant': r(['CC6.3'], ['A.5.9', 'A.5.18'], ['3.1.1']),
  'ownership.single_owner': r(['CC6.3'], ['A.5.9'], ['3.1.1']),
  'ownership.owned': r(['CC6.3'], ['A.5.9'], ['3.1.1']),
  // 8. Customer responsibility
  'customer.host_os_fips': r(['C1.1'], ['A.8.24'], ['3.13.11']),
  'customer.entropy': r(['C1.1'], ['A.8.24'], ['3.13.11']),
  'customer.network': r(['CC6.6'], ['A.8.20', 'A.8.22'], ['3.13.1', '3.13.5']),
  'customer.idp': r(['CC6.1'], ['A.5.16', 'A.5.17', 'A.8.5'], ['3.5.2', '3.5.3']),
  'customer.backup_storage': r(['A1.2', 'C1.1'], ['A.8.13'], ['3.8.9']),
  'customer.policies_hr': r(['CC1.4', 'CC5.3'], ['A.5.1', 'A.6.1', 'A.6.3'], ['3.2.1', '3.9.1']),
});

/** The references for an item id. Throws on an id with none: every item must be mapped here. */
export function refsFor(id) {
  const refs = REFS[id];
  if (!refs) throw new Error(`attestation: no control references for item '${id}'`);
  return { soc2: [...refs.soc2], iso27001: [...refs.iso27001], nist171: [...refs.nist171] };
}
