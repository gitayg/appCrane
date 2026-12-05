// CSV for the ownership report (RFC 4180 quoting). A cell that starts with
// = + - @ tab or CR is prefixed with a single quote so a spreadsheet shows it
// as text instead of running it as a formula (CSV injection): app names, owner
// names and e-mail addresses are user-controlled.

const FORMULA_START = /^[=+\-@\t\r]/;

export function csvCell(value) {
  if (value == null) return '';
  let s = String(value);
  if (FORMULA_START.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export const csvLine = (cells) => cells.map(csvCell).join(',');

export const REPORT_COLUMNS = [
  'slug', 'name', 'state', 'active_owners', 'single_owner', 'owners', 'owner_emails',
  'last_owner_activity_at', 'dormant_since', 'last_production_deploy_at', 'last_production_version',
];

const ownerLabel = (o) => `${o.name || o.email || `#${o.id}`}${o.active ? '' : ' (inactive)'} - last activity ${o.last_activity_at ? o.last_activity_at.slice(0, 10) : 'none'}`;

export function ownershipReportCsv(report) {
  const lines = [csvLine(REPORT_COLUMNS)];
  for (const a of report.apps) {
    lines.push(csvLine([
      a.slug, a.name, a.state, a.active_owner_count, a.single_owner ? 'yes' : 'no',
      a.owners.map(ownerLabel).join('; '),
      a.owners.map((o) => o.email || '').filter(Boolean).join('; '),
      a.last_owner_activity_at, a.dormant_since,
      a.last_production_deploy?.at, a.last_production_deploy?.version,
    ]));
  }
  return `${lines.join('\r\n')}\r\n`;
}
