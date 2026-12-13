// 6. Supply chain: image signing (imageTrust), live production images without
// a signed attestation, and the scan and patch state the governance overview
// reports (governance/patch.js).

import { getTrustMode } from '../../imageTrust/policy.js';
import { patchSection } from '../../governance/patch.js';
import { DAY_MS, WINDOW_DAYS, toSql } from '../../governance/time.js';
import { item } from '../item.js';

export function supplySection(db, { nowMs }) {
  const mode = getTrustMode(db);
  const live = db.prepare(`
    SELECT d.app_id,
           (SELECT t.status FROM deploy_attestations t WHERE t.app_id = d.app_id AND t.deployment_id = d.id ORDER BY t.id DESC LIMIT 1) AS attestation
      FROM deployments d
     WHERE d.id IN (SELECT MAX(id) FROM deployments WHERE env = 'production' AND status = 'live' AND started_at <= ? GROUP BY app_id)`).all(toSql(nowMs));
  const unsigned = live.filter((r) => r.attestation !== 'signed').length;
  const p = patchSection(db, { nowMs, sinceMs: nowMs - WINDOW_DAYS * DAY_MS });
  const prod = p.scans.by_env.find((e) => e.env === 'production');
  const c = p.runs.counts;
  return [
    item({
      id: 'supply.image_trust_mode', label: 'Image signature check before a container runs', source: 'imageTrust/policy.getTrustMode',
      value: mode, status: mode === 'enforce' ? 'ok' : 'attention',
      detail: mode === 'warn' ? 'An unsigned or altered image is reported but still runs.' : mode === 'off' ? 'Images are not checked.' : 'An unsigned or altered image is refused.',
    }),
    item({
      id: 'supply.unsigned_live', label: 'Live production images without a signed attestation', source: 'deployments + deploy_attestations',
      value: `${unsigned} of ${live.length}`, status: unsigned ? 'attention' : 'ok',
    }),
    item({
      id: 'supply.open_advisories', label: 'Open vulnerability advisories', source: 'governance/patch.patchSection (vuln_alerts)',
      value: `${p.open_advisories.count} across ${p.open_advisories.apps} app(s)`,
      status: p.open_advisories.count ? 'attention' : 'ok',
      detail: p.open_advisories.oldest[0] ? `Oldest open for ${p.open_advisories.oldest[0].age_days} days. ${p.severity_note}` : p.severity_note,
    }),
    item({
      id: 'supply.scan_coverage', label: 'Dependency scan coverage', source: 'governance/patch.patchSection (appScan.fleetScanSummary)',
      value: `${p.scans.never_scanned} app(s) never scanned; production: ${prod.apps_with_findings} app(s) with findings, ${prod.errors} scan error(s)`,
      status: p.scans.never_scanned || prod.errors ? 'attention' : 'ok',
    }),
    item({
      id: 'supply.patch_runs', label: `Automatic patch runs, last ${WINDOW_DAYS} days`, source: 'governance/patch.patchSection (auto_patch_runs, runtime_patch_runs)',
      value: `${c.applied.total} applied, ${c.applied_sandbox.total} applied in sandbox only, ${c.awaiting_approval.total} awaiting approval, ${c.rolled_back.total} rolled back, ${c.fallback.total} fallback`,
      status: 'info',
    }),
  ];
}
