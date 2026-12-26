// appcrane_import_data: the MCP face of services/dataImport. The people list
// stays out of the answers except as counts: a tool result is a transcript.

const shown = (v) => {
  if (!v) return v;
  const { result, ...rest } = v;
  if (!result) return rest;
  const { people, ...r } = result;
  return { ...rest, result: { ...r, people_count: people?.length || 0 } };
};

function nextStep(v, slug) {
  if (v.status === 'reading' || v.status === 'importing') return `Still ${v.status}. Call action="status" import_id="${v.id}" again in a few seconds.`;
  if (v.status === 'ready') {
    const t = v.report.target;
    return `Tell the user what was found${t.has_data ? ` and that running it REPLACES the database ${t.envs.join(' and ')} use now` : ''}, then call action="run" import_id="${v.id}"${t.has_data ? ` confirm="${slug}" once they agree` : ''}.`;
  }
  if (v.status === 'done') {
    return [
      v.result?.database ? 'The app reads this database from DATABASE_URL: give deployhub.json "database": { "engine": "postgres" } if it has none, and deploy.' : null,
      v.report?.source === 'supabase' ? 'Pages that called Supabase from the browser must call a route in the app\'s own server, which reads DATABASE_URL and takes the signed-in person from the X-AppCrane-* headers.' : null,
      v.report?.policies?.count ? 'The row rules (report.policies.text) were NOT copied. The server code must enforce them: until it does, anyone who can open the app may reach every row its routes return.' : null,
      v.result?.people?.length ? 'action="grant_access" gives the imported people who already have an AppCrane account access to the app.' : null,
      v.can_undo ? `action="undo" confirm="${slug}" puts the earlier database back.` : null,
    ].filter(Boolean).join(' ');
  }
  return null;
}

export const importDataTool = ({ getAppForUser, requireAppUserTier }) => ({
  name: 'appcrane_import_data',
  description:
    'Bring an app\'s DATABASE, PEOPLE and FILES from Lovable, Anything (anything.com, whose hosting ends on 4 January 2027), Supabase or any Postgres into this app. For the code itself use appcrane_adopt_app first. '
    + 'What to export: Lovable: More > Database > Manage > Settings > Export project data gives a .backup file; files come from More > Storage as a zip. Anything: anything.com/migrate > Export, or the database viewer\'s Export database, gives a zip. Supabase or Postgres: pg_dump (plain or custom format). '
    + 'Steps: (1) stage the file with appcrane_stage_upload_url; (2) action="start" with slug and staged_token reads it and changes nothing; (3) action="status" until it says ready, and show the user what was found; (4) action="run"; (5) action="status" until done. '
    + 'The database is loaded as the app\'s own login into a copy and swapped in only if every row loaded; what it replaces is kept for 7 days for action="undo". Left out: the old platform\'s own tables, its roles and permissions, its row-level policies (returned as text to rebuild in the server code) and, unless keep_passwords is true, password hashes. '
    + 'App owner or platform admin only.',
  inputSchema: {
    type: 'object',
    properties: {
      action: { type: 'string', enum: ['start', 'status', 'run', 'grant_access', 'undo'], description: 'start reads an upload; run imports it; status reports; grant_access lets imported people with an account in; undo puts the earlier database back.' },
      slug: { type: 'string', description: 'The app that gets the data.' },
      env: { type: 'string', enum: ['sandbox', 'production'], description: 'start: where the data goes. Default sandbox. The sandbox shares production\'s database unless the app has a separate one; the report says which environments are affected.' },
      staged_token: { type: 'string', description: 'start: the staged_token of the uploaded export.' },
      database: { type: 'string', enum: ['production', 'development'], description: 'start: which one to take when the export holds both. Default production.' },
      import_id: { type: 'string', description: 'status, run, grant_access, undo: the id start returned. status without it lists the latest imports.' },
      confirm: { type: 'string', description: 'run (when the database already has tables) and undo: the app slug, after the user agreed.' },
      keep_passwords: { type: 'boolean', description: 'run: also keep Supabase password hashes in auth.users. Only for an app that keeps its own sign-in. Default false.' },
      files: { type: 'boolean', description: 'run: copy the export\'s files to /data/imported. Default true.' },
    },
    required: ['action', 'slug'],
    additionalProperties: false,
  },
  requiredRole: 'any',
  handler: async (user, args) => {
    const app = getAppForUser(user, args.slug);
    requireAppUserTier(user, app, 'import data into it');
    const svc = await import('./index.js');
    const id = args.import_id;
    if (args.action !== 'start' && args.action !== 'status' && !id) throw new Error('import_id is required.');
    let v;
    if (args.action === 'start') v = svc.startImport(user, app, { token: args.staged_token, env: args.env, database: args.database });
    else if (args.action === 'run') v = await svc.runImport(user, app, id, { confirm: args.confirm, keep_passwords: args.keep_passwords === true, files: args.files !== false });
    else if (args.action === 'undo') v = await svc.undoImport(user, app, id, { confirm: args.confirm });
    else if (args.action === 'grant_access') {
      const r = await svc.grantImported(user, app, id);
      return { granted: r.granted, failed: r.failed.length, already_had_access: r.with_access, without_an_account: r.no_account.length, next: r.no_account.length ? 'The others have no AppCrane account. They get one by signing in with the company account, or the owner invites them as guests on the app\'s Access tab.' : null };
    } else if (args.action === 'status') {
      if (!id) return { imports: svc.listImports(user, app).map(shown) };
      v = svc.getImport(user, app, id);
    } else throw new Error('action must be start, status, run, grant_access or undo.');
    return { import: shown(v), next: nextStep(v, app.slug) };
  },
});
