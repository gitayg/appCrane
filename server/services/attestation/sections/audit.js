// 4. Audit: the hash chain's last verification (governance/integrity.js), SIEM
// sinks and per-app audit streams (AppCrane Pro: audit_streams, asked through
// the registry; without it nothing is delivered, and the items say so), and
// how long events are kept.

import { integritySection } from '../../governance/integrity.js';
import { getRetention } from '../../eventRetention.js';
import { getSync } from '../../../pro/index.js';
import { item } from '../item.js';

function enabledCount(db, table) {
  const t = db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(table);
  if (!t) return null;
  return db.prepare(`SELECT COUNT(*) AS total, COALESCE(SUM(enabled = 1), 0) AS enabled FROM ${table}`).get();
}

export function auditSection(db, { nowMs }) {
  const chain = integritySection(db, { nowMs });
  const sinks = enabledCount(db, 'siem_sinks');
  const streams = enabledCount(db, 'app_audit_streams');
  const ret = getRetention(db);
  const streamsPro = getSync('audit_streams').available === true;
  const streamItem = (id, label, source, c, what) => (streamsPro ? item({
    id, label, source,
    value: c ? `${c.enabled} enabled of ${c.total}` : 'not installed',
    status: c && c.enabled > 0 ? 'ok' : 'info',
    detail: `${what} An AppCrane Pro feature (audit_streams).`,
  }) : item({
    id, label, source: `${source}; pro registry: audit_streams not installed`,
    value: `nothing delivered (Requires AppCrane Pro)${c ? `; ${c.enabled} enabled of ${c.total} configured` : ''}`,
    status: c && c.enabled > 0 ? 'attention' : 'info',
    detail: `${what} An AppCrane Pro feature (audit_streams) that is not installed here, so no event is sent.`,
  }));
  return [
    item({
      id: 'audit.chain', label: 'Audit hash chain', source: 'auditChain.chainStatus via governance/integrity.integritySection',
      value: chain.status === 'verified' ? `verified at ${chain.last_verified_at} (${chain.checked} entries checked)`
        : chain.status === 'problems' ? `${chain.problems} problem(s) found at ${chain.last_verified_at}` : 'never verified',
      status: chain.status === 'verified' && (chain.last_verified_age_days ?? 99) <= 1 ? 'ok' : 'attention',
      detail: [
        chain.status === 'verified' && chain.last_verified_age_days > 1 ? `The last verification is ${chain.last_verified_age_days} days old; the job runs every 6 hours.` : null,
        `${chain.unsealed} row(s) written since the last seal.`,
      ].filter(Boolean).join(' '),
    }),
    streamItem('audit.siem_sinks', 'Platform SIEM sinks', 'siem_sinks', sinks, 'Platform events forwarded to a SIEM (syslog, HTTPS or S3).'),
    streamItem('audit.app_streams', 'Per-app audit streams', 'app_audit_streams', streams, 'App owners\' audit events forwarded to their own log destination.'),
    item({
      id: 'audit.event_retention', label: 'Event retention', source: 'eventRetention.getRetention',
      value: `info ${ret.info} days, warning ${ret.warning} days, critical ${ret.critical} days`, status: 'info',
    }),
    item({
      id: 'audit.audit_log_retention', label: 'Audit log retention', source: 'code: no setting or job removes audit_log rows',
      value: 'no retention setting; AppCrane does not delete audit log rows', status: 'info',
      detail: 'How long the database and its backups are kept is set by the customer\'s backup storage.',
    }),
  ];
}
