// The attestation report: this install's security configuration as measured
// at one moment, each item mapped to SOC 2, ISO/IEC 27001:2022 and
// NIST SP 800-171 identifiers (controlRefs.js), signed (sign.js). Evidence
// for the customer's own audit; see wording.js for what it must never say.

import { readFileSync } from 'fs';
import { installId } from '../installCheckin.js';
import { guarded } from './item.js';
import { cryptoSection } from './sections/crypto.js';
import { identitySection } from './sections/identity.js';
import { changeSection } from './sections/changeControl.js';
import { auditSection } from './sections/audit.js';
import { isolationSection } from './sections/isolation.js';
import { supplySection } from './sections/supplyChain.js';
import { ownershipSection } from './sections/ownership.js';
import { customerSection } from './sections/customer.js';
import { FRAMEWORKS } from './controlRefs.js';
import { signReport } from './sign.js';
import { DISCLAIMER, FORMAT_VERSION, KIND, STATUSES, statement } from './wording.js';

const VERSION = JSON.parse(readFileSync(new URL('../../../package.json', import.meta.url), 'utf8')).version;

// Each section's first item id and label, used if its reader throws.
const FALLBACK = {
  identity: [['identity.sso_provider', 'Identity and access', 'attestation/sections/identity']],
  change_control: [['change.release_check', 'Change control', 'attestation/sections/changeControl']],
  audit: [['audit.chain', 'Audit', 'attestation/sections/audit']],
  isolation: [['isolation.gvisor_default', 'Isolation', 'attestation/sections/isolation']],
  supply_chain: [['supply.image_trust_mode', 'Supply chain', 'attestation/sections/supplyChain']],
  ownership: [['ownership.orphaned', 'Ownership', 'attestation/sections/ownership']],
};

export function summarize(sections) {
  const out = Object.fromEntries(STATUSES.map((s) => [s, 0]));
  let total = 0;
  for (const s of sections) for (const i of s.items) { out[i.status] += 1; total += 1; }
  return { total, ...out };
}

/**
 * Build and sign the report. `deps` are test seams: env, crypto (cryptoStatus
 * overrides), caddy and probe (see sections/crypto.js), installId.
 */
export async function buildReport(db, { now = new Date(), deps = {} } = {}) {
  const nowMs = now.getTime();
  const generatedAt = now.toISOString();
  const sections = [
    { id: 'cryptography', title: 'Cryptography', items: await cryptoSection(db, deps) },
    { id: 'identity', title: 'Identity and access', items: guarded(FALLBACK.identity, () => identitySection(db)) },
    { id: 'change_control', title: 'Change control', items: guarded(FALLBACK.change_control, () => changeSection(db)) },
    { id: 'audit', title: 'Audit', items: guarded(FALLBACK.audit, () => auditSection(db, { nowMs })) },
    { id: 'isolation', title: 'Isolation', items: guarded(FALLBACK.isolation, () => isolationSection(db)) },
    { id: 'supply_chain', title: 'Supply chain', items: guarded(FALLBACK.supply_chain, () => supplySection(db, { nowMs })) },
    { id: 'ownership', title: 'Ownership', items: guarded(FALLBACK.ownership, () => ownershipSection(db, { now })) },
    { id: 'customer', title: 'Customer responsibility', items: customerSection() },
  ];
  return signReport({
    kind: KIND,
    format_version: FORMAT_VERSION,
    generated_at: generatedAt,
    appcrane_version: VERSION,
    install_id: (deps.installId || installId)(),
    statement: statement(generatedAt),
    disclaimer: DISCLAIMER,
    frameworks: FRAMEWORKS,
    summary: summarize(sections),
    sections,
  });
}
