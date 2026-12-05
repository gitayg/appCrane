// 3. Change control: the release check mode, step-up re-authentication, dual
// approval for production per app and the promotion requests still open.

import { getClassificationPolicy } from '../../dataClassification.js';
import { ACTIONS, windowMinutes } from '../../stepUp.js';
import { OPEN_STATUSES } from '../../productionApproval.js';
import { item } from '../item.js';

const SENSITIVE = ['confidential', 'restricted'];

export function changeSection(db) {
  const policy = getClassificationPolicy(db);
  const mode = policy.release_check_mode;
  const perLevel = Object.entries(policy.levels).map(([l, v]) => `${l} ${v.release_check}`).join(', ');
  const anyOff = mode === 'off' || (mode === 'by_classification' && Object.values(policy.levels).some((v) => v.release_check === 'off'));

  const apps = db.prepare('SELECT COUNT(*) AS n FROM apps').get().n;
  const dual = db.prepare('SELECT COUNT(*) AS n FROM app_production_approval WHERE enabled = 1').get().n;
  const sensitiveWithout = db.prepare(`SELECT COUNT(*) AS n FROM apps a JOIN app_intake i ON i.app_id = a.id
      WHERE i.data_classification IN (${SENSITIVE.map(() => '?').join(',')})
        AND a.id NOT IN (SELECT app_id FROM app_production_approval WHERE enabled = 1)`).get(...SENSITIVE).n;
  const open = db.prepare(`SELECT COUNT(*) AS n FROM promotion_requests WHERE status IN (${OPEN_STATUSES.map(() => '?').join(',')})`).get(...OPEN_STATUSES).n;

  return [
    item({
      id: 'change.release_check', label: 'Release check before production', source: 'dataClassification.getClassificationPolicy',
      value: mode === 'by_classification' ? `by data classification (${perLevel})` : mode,
      status: mode === 'enforce' ? 'ok' : anyOff ? 'attention' : mode === 'warn' ? 'attention' : 'ok',
      detail: mode === 'warn' ? 'A failing release check is reported but does not stop the release.' : null,
    }),
    item({
      id: 'change.step_up', label: 'Step-up re-authentication', source: 'stepUp.windowMinutes + stepUp.ACTIONS',
      value: `${windowMinutes(db)} min window; required to ${Object.values(ACTIONS).map((a) => a.label).join('; ')}`,
      status: 'ok',
    }),
    item({
      id: 'change.dual_approval', label: 'Dual approval for production', source: 'app_production_approval (productionApproval.dualApprovalOn)',
      value: `on for ${dual} of ${apps} apps`,
      status: sensitiveWithout ? 'attention' : 'info',
      detail: sensitiveWithout ? `${sensitiveWithout} confidential or restricted app(s) release to production without a second approver.` : null,
    }),
    item({
      id: 'change.open_promotions', label: 'Open promotion requests', source: 'promotion_requests (productionApproval.OPEN_STATUSES)',
      value: String(open), status: 'info',
    }),
  ];
}
