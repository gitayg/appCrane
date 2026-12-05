// Apps by risk class: the EU AI Act answer, the data classification, and the
// platform controls that change how exposed an app is. Every input is read in
// one query per source (or one service call), never one query per app, except
// the container runtime, whose resolution (platform default, app override,
// plan floor) lives in the gVisor module's effectiveRuntime and is not
// re-implemented here. gVisor and egress are AppCrane Pro features reached
// through the registry: without them their rows and the platform egress mode
// say so (pro_required) and their two signals are not counted.

import { aiInventory } from '../aiAct/inventory.js';
import { LEVELS, DEFAULT_LEVEL } from '../accessReviews/policy.js';
import { getSync } from '../../pro/index.js';
import { getTrustMode } from '../imageTrust/policy.js';
import { listOrphanedApps } from '../appOwnership.js';

const RISKIEST_LIMIT = 10;
const LIST_CAP = 200;

export const AI_CLASSES = Object.freeze([
  { key: 'annex_iii', label: 'High risk (Annex III)' },
  { key: 'decisions_about_people', label: 'Decisions about people' },
  { key: 'assistive', label: 'Assistive AI' },
  { key: 'none', label: 'No AI' },
  { key: 'not_answered', label: 'Not answered' },
]);

// Weight of each signal in the riskiest-apps ranking. The ranking is a count
// of what is true about an app, weighted, and every signal it counted is
// listed beside it: nothing is hidden in the score.
export const SIGNALS = Object.freeze({
  annex_iii: { weight: 3, label: 'EU AI Act Annex III (high-risk) use' },
  restricted: { weight: 3, label: 'Restricted data' },
  decisions_about_people: { weight: 2, label: 'AI makes decisions about people' },
  undeclared_ai: { weight: 2, label: 'AI traffic, but AI use not declared' },
  confidential: { weight: 2, label: 'Confidential data' },
  no_sign_in: { weight: 2, label: 'No sign-in (headless)' },
  no_owner: { weight: 2, label: 'No active owner' },
  open_advisories: { weight: 2, label: 'Open vulnerability advisories' },
  open_to_all: { weight: 1, label: 'Open to every signed-in user' },
  no_dual_approval: { weight: 1, label: 'Sensitive app without dual approval for production' },
  unsigned_production: { weight: 1, label: 'Live production image not signed' },
  no_gvisor: { weight: 1, label: 'Not sandboxed with gVisor' },
  egress_open: { weight: 1, label: 'Outbound traffic not restricted' },
});

const idSet = (rows) => new Set(rows.map((r) => r.app_id));

export function riskSection(db) {
  const apps = db.prepare('SELECT id, slug, name, visibility, public_access, auth_mode FROM apps ORDER BY slug').all();
  const ai = new Map(db.prepare('SELECT app_id, ai_use, annex_iii_category FROM app_ai_profile').all().map((r) => [r.app_id, r]));
  const cls = new Map(db.prepare('SELECT app_id, data_classification FROM app_intake').all().map((r) => [r.app_id, r.data_classification]));
  const dual = idSet(db.prepare('SELECT app_id FROM app_production_approval WHERE enabled = 1').all());
  const gvisorPro = getSync('gvisor');
  const egressPro = getSync('egress');
  const hasGvisor = gvisorPro.available === true;
  const hasEgress = egressPro.available === true;
  const platformEgress = hasEgress ? egressPro.egressMode(db) : null;
  const egressOn = idSet(db.prepare('SELECT app_id FROM app_egress WHERE enforced = 1').all());
  const live = new Map(db.prepare(`
    SELECT d.app_id, d.id AS deployment_id,
           (SELECT t.status FROM deploy_attestations t WHERE t.app_id = d.app_id AND t.deployment_id = d.id ORDER BY t.id DESC LIMIT 1) AS attestation
      FROM deployments d
     WHERE d.id IN (SELECT MAX(id) FROM deployments WHERE env = 'production' AND status = 'live' GROUP BY app_id)`).all()
    .map((r) => [r.app_id, r]));
  const advisories = new Map(db.prepare('SELECT app_id, COUNT(*) AS n FROM vuln_alerts GROUP BY app_id').all().map((r) => [r.app_id, r.n]));
  const orphaned = idSet(listOrphanedApps(db));
  const undeclared = new Set(aiInventory(db).apps.filter((i) => i.mismatch).map((i) => i.app));

  const aiCounts = Object.fromEntries(AI_CLASSES.map((c) => [c.key, 0]));
  const aiApps = Object.fromEntries(AI_CLASSES.map((c) => [c.key, []]));
  const clsCounts = Object.fromEntries(LEVELS.map((l) => [l, 0]));
  const clsApps = Object.fromEntries(LEVELS.map((l) => [l, []]));
  const control = {
    no_sign_in: [], open_to_all: [], gvisor: [], egress_enforced: [], dual_approval: [],
    production_signed: [], production_unsigned: [], undeclared_ai: [], no_owner: [],
  };
  const ranked = [];

  for (const a of apps) {
    const ref = { slug: a.slug, name: a.name };
    const use = ai.get(a.id)?.ai_use ?? null;
    const aiKey = use == null ? 'not_answered' : use;
    aiCounts[aiKey] += 1;
    aiApps[aiKey].push(ref);
    const level = LEVELS.includes(cls.get(a.id)) ? cls.get(a.id) : DEFAULT_LEVEL;
    clsCounts[level] += 1;
    clsApps[level].push(ref);

    const headless = a.auth_mode === 'headless';
    const openToAll = a.visibility === 'public' || a.public_access === 1;
    const gvisor = hasGvisor && gvisorPro.effectiveRuntime(a, db).runtime === 'runsc';
    const egress = hasEgress && (platformEgress === 'enforced' || egressOn.has(a.id));
    const dualOn = dual.has(a.id);
    const lv = live.get(a.id);
    const signed = lv ? lv.attestation === 'signed' : null;
    const openAdv = advisories.get(a.id) || 0;

    if (headless) control.no_sign_in.push(ref);
    if (openToAll) control.open_to_all.push(ref);
    if (gvisor) control.gvisor.push(ref);
    if (egress) control.egress_enforced.push(ref);
    if (dualOn) control.dual_approval.push(ref);
    if (signed === true) control.production_signed.push(ref);
    if (signed === false) control.production_unsigned.push(ref);
    if (undeclared.has(a.slug)) control.undeclared_ai.push(ref);
    if (orphaned.has(a.id)) control.no_owner.push(ref);

    const hits = [];
    if (aiKey === 'annex_iii') hits.push('annex_iii');
    if (aiKey === 'decisions_about_people') hits.push('decisions_about_people');
    if (undeclared.has(a.slug)) hits.push('undeclared_ai');
    if (level === 'restricted') hits.push('restricted');
    if (level === 'confidential') hits.push('confidential');
    if (headless) hits.push('no_sign_in');
    else if (openToAll) hits.push('open_to_all');
    if (orphaned.has(a.id)) hits.push('no_owner');
    if (openAdv > 0) hits.push('open_advisories');
    const sensitive = aiKey === 'annex_iii' || level === 'restricted' || level === 'confidential';
    if (sensitive && !dualOn) hits.push('no_dual_approval');
    if (signed === false) hits.push('unsigned_production');
    if (hasGvisor && !gvisor) hits.push('no_gvisor');
    if (hasEgress && !egress) hits.push('egress_open');
    const score = hits.reduce((s, k) => s + SIGNALS[k].weight, 0);
    if (score > 0) {
      ranked.push({
        ...ref, score, open_advisories: openAdv,
        signals: hits.map((k) => ({ key: k, label: k === 'open_advisories' ? `${openAdv} open vulnerability advisor${openAdv === 1 ? 'y' : 'ies'}` : SIGNALS[k].label, weight: SIGNALS[k].weight })),
      });
    }
  }
  ranked.sort((x, y) => y.score - x.score || x.slug.localeCompare(y.slug));

  const cap = (list) => list.slice(0, LIST_CAP);
  const total = apps.length;
  const row = (key, label, list, of = total) => ({ key, label, count: list.length, of, apps: cap(list) });
  const proRow = (feature, has, key, label, list) => (has ? row(key, label, list) : { ...row(key, label, []), pro_required: feature });
  return {
    apps_total: total,
    ai_act: AI_CLASSES.map((c) => ({ key: c.key, label: c.label, count: aiCounts[c.key], apps: cap(aiApps[c.key]) })),
    data_classification: [...LEVELS].reverse().map((l) => ({ key: l, label: l[0].toUpperCase() + l.slice(1), count: clsCounts[l], apps: cap(clsApps[l]) })),
    controls: [
      row('no_sign_in', 'No sign-in (headless)', control.no_sign_in),
      row('open_to_all', 'Open to every signed-in user', control.open_to_all),
      row('undeclared_ai', 'AI traffic, but AI use not declared', control.undeclared_ai),
      row('no_owner', 'No active owner', control.no_owner),
      proRow('gvisor', hasGvisor, 'gvisor', 'Sandboxed with gVisor (configured)', control.gvisor),
      proRow('egress', hasEgress, 'egress_enforced', 'Outbound traffic restricted', control.egress_enforced),
      row('dual_approval', 'Dual approval for production', control.dual_approval),
      row('production_signed', 'Live production image signed', control.production_signed, control.production_signed.length + control.production_unsigned.length),
    ],
    platform: { egress_mode: platformEgress, image_trust_mode: getTrustMode(db), pro_required: [...(hasGvisor ? [] : ['gvisor']), ...(hasEgress ? [] : ['egress'])] },
    riskiest: ranked.slice(0, RISKIEST_LIMIT),
    apps_with_signals: ranked.length,
  };
}
