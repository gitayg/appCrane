// 5. Isolation: the container runtime (gVisor) and outbound traffic (egress),
// both AppCrane Pro features, read through isolationSource.js only. Without
// the Pro overlay the items say so and report no isolation. With it, the
// runtime is the configured one; whether this host's Docker registers runsc is
// not read here (it would run `docker info`).

import { isolation } from '../isolationSource.js';
import { item } from '../item.js';

export function isolationSection(db) {
  const apps = db.prepare('SELECT * FROM apps ORDER BY slug').all();
  const appEnforced = db.prepare('SELECT COUNT(*) AS n FROM app_egress WHERE enforced = 1 AND app_id IN (SELECT id FROM apps)').get().n;
  return [...gvisorItems(db, apps), ...egressItems(db, apps, appEnforced)];
}

const PRO = 'Requires AppCrane Pro';

function gvisorItems(db, apps) {
  const eff = apps.map((a) => isolation.effectiveRuntime(a, db));
  const runsc = eff.filter((e) => e.runtime === 'runsc').length;
  if (!isolation.gvisorAvailable()) {
    // Without the overlay nothing runs under gVisor: an app set to runsc is
    // refused at start (stubs/gvisor.js), never reported as sandboxed.
    const refused = eff.filter((e) => e.desired === 'runsc').length;
    return [
      item({
        id: 'isolation.gvisor_default', label: 'Default container runtime', source: 'pro registry: gvisor not installed',
        value: `runc (gVisor: ${PRO})`, status: 'attention',
        detail: 'gVisor is an AppCrane Pro feature (gvisor) that is not installed here, so every app that starts runs under runc.',
      }),
      item({
        id: 'isolation.gvisor_apps', label: 'Apps sandboxed with gVisor', source: 'pro registry: gvisor not installed',
        value: `0 of ${apps.length}`, status: apps.length ? 'attention' : 'ok',
        detail: [`${PRO}: no app runs under gVisor.`, refused ? `${refused} app(s) set to runsc are refused at start rather than run under runc.` : null].filter(Boolean).join(' '),
      }),
    ];
  }
  const def = isolation.platformDefault(db);
  const src = isolation.platformDefaultSource(db);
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
  ];
}

function egressItems(db, apps, appEnforced) {
  const mode = isolation.egressMode(db);
  if (!isolation.egressAvailable()) {
    // Without the overlay there is no egress proxy: enforcement refuses the
    // start (stubs/egress.js), so no app is reported as restricted.
    const refused = mode === 'enforced' ? apps.length : appEnforced;
    return [
      item({
        id: 'isolation.egress_mode', label: 'Outbound traffic, platform-wide', source: 'pro registry: egress not installed',
        value: `open (egress control: ${PRO})`, status: 'attention',
        detail: mode === 'enforced'
          ? 'egress_mode is set to enforced, but egress (an AppCrane Pro feature) is not installed: there is no egress proxy, so apps are refused at start, not restricted.'
          : 'Egress control is an AppCrane Pro feature (egress) that is not installed here.',
      }),
      item({
        id: 'isolation.egress_apps', label: 'Apps with outbound traffic restricted', source: 'pro registry: egress not installed',
        value: `0 of ${apps.length}`, status: refused ? 'attention' : 'info',
        detail: refused ? `${refused} app(s) have egress enforcement on and are refused at start without AppCrane Pro.` : `${PRO}.`,
      }),
    ];
  }
  const egressApps = mode === 'enforced' ? apps.length : appEnforced;
  return [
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
