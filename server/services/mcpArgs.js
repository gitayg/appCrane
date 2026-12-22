// The shape of a tool call's arguments, checked once before any gate reads
// them. A gate that asks `typeof args.slug === 'string'` and a handler that
// hands args.slug to SQLite must see the same thing: better-sqlite3 binds the
// array ['app'] exactly like the string 'app'.

const IDENTITY = new Set(['slug', 'new_slug', 'app', 'app_slug']);
const typesOf = (schema) => [].concat(schema?.type || []);
const isScalar = (v) => v === null || ['string', 'number', 'boolean'].includes(typeof v);

/** Throw when an argument is a list or an object where the tool takes a plain value. */
export function assertToolArgs(tool, args) {
  if (args === undefined || args === null) return;
  if (typeof args !== 'object' || Array.isArray(args)) throw new Error('Invalid arguments: expected an object');
  const props = tool.inputSchema?.properties || {};
  for (const [key, value] of Object.entries(args)) {
    if (value === undefined || value === null) continue;
    if (IDENTITY.has(key)) {
      if (typeof value !== 'string') throw new Error(`Invalid arguments: ${key} must be a string`);
      continue;
    }
    const schema = Object.hasOwn(props, key) ? props[key] : null;
    const types = typesOf(schema);
    const takesPlain = schema ? types.length > 0 && !types.some((t) => t === 'array' || t === 'object') : /(^|_)id$/.test(key);
    if (takesPlain && !isScalar(value)) throw new Error(`Invalid arguments: ${key} must be ${types.length ? types.join(' or ') : 'a plain value'}`);
  }
}

/** Every existing app a call names: by slug, and by the deployment it points at. */
export function appsNamedBy(db, args) {
  const apps = [];
  if (typeof args?.slug === 'string') {
    const app = db.prepare('SELECT id, slug FROM apps WHERE slug = ?').get(args.slug);
    if (app) apps.push(app);
  }
  if (args?.deployment_id !== undefined && args?.deployment_id !== null) {
    const app = db.prepare('SELECT a.id, a.slug FROM deployments d JOIN apps a ON a.id = d.app_id WHERE d.id = ?').get(args.deployment_id);
    if (app && !apps.some((a) => a.id === app.id)) apps.push(app);
  }
  return apps;
}
