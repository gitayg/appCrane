// 5. Isolation: the container runtime (gVisor) and outbound traffic (egress),
// both AppCrane Pro features, read through isolationSource.js only. The
// runtime is the configured one; whether this host's Docker registers runsc is
// not read here (it would run `docker info`).

import { isolation } from '../isolationSource.js';
import { item } from '../item.js';

export function isolationSection(db) {
  const apps = db.prepare('SELECT * FROM apps ORDER BY slug').all();
  const def = isolation.platformDefault(db);
  const src = isolation.platformDefaultSource(db);
  const runsc = apps.filter((a) => isolation.effectiveRuntime(a, db).runtime === 'runsc').length;
  const mode = isolation.egressMode(db);
  const appEnforced = db.prepare('SELECT COUNT(*) AS n FROM app_egress WHERE enforced = 1 AND app_id IN (SELECT id FROM apps)').get().n;
  const egressApps = mode === 'enforced' ? apps.length : appEnforced;
  return [
    item({
      id: 'isolation.gvisor_default', label: 'Default container runtime', source: 'containerRuntime.platformDefault + platformDefaultSource',
      value: `${def === 'runsc' ? 'gVisor (runsc)' : 'runc'}, ${src === 'builtin' ? 'built-in default' : 'set by a platform admin'}`,
      status: def === 'runsc' ? 'ok' : 'attention',
      detail: 'Configured runtime. Whether this host\'s Docker has runsc registered is not measured here. An AppCrane Pro feature (gvisor).',
    }),
    item({
      id: 'isolation.gvisor_apps', label: 'Apps sandboxed with gVisor', source: 'containerRuntime.effectiveRuntime (per app)',
      value: `${runsc} of ${apps.length}`, status: runsc === apps.length ? 'ok' : 'attention',
      detail: runsc === apps.length ? null : `${apps.length - runsc} app(s) run under runc.`,
    }),
    item({
      id: 'isolation.egress_mode', label: 'Outbound traffic, platform-wide', source: 'egress/policy.egressMode',
      value: mode === 'enforced' ? 'restricted to each app\'s allow-list' : 'open', status: mode === 'enforced' ? 'ok' : 'attention',
      detail: 'An AppCrane Pro feature (egress).',
    }),
    item({
      id: 'isolation.egress_apps', label: 'Apps with outbound traffic restricted', source: 'egress/policy.egressMode + app_egress',
      value: `${egressApps} of ${apps.length}`, status: egressApps === apps.length ? 'ok' : 'info',
    }),
  ];
}
