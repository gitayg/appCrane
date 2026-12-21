// Which credential made an MCP request, as the behaviour detector names it.
// The key is '<kind>:<row id>' and never carries the credential, its hash or a
// prefix of it. AppCrane's own coder container keys (issued per turn, one app,
// read-only) are not watched: they are new on every turn by design.

const clamp = (s, n = 80) => (s == null ? null : String(s).slice(0, n));

/**
 * The credential of an authenticated MCP request, or null when it is not one
 * this detector watches. Reads only what the auth middleware put on req.
 */
export function credentialOf(req) {
  const owner = req.real_user || req.user;
  if (!owner?.id) return null;
  const ownerId = owner.id;
  if (req.app_mcp_via === 'crew' && req.app_mcp_crew_token != null) {
    return { key: `crew:${req.app_mcp_crew_token}`, kind: 'crew_token', label: clamp(req.app_mcp_agent), ownerId };
  }
  const k = req.user_mcp_key;
  if (k?.coder || req.user?.coder_key) return null;
  const oauthId = k?.oauth?.grant_id ?? (typeof k?.id === 'string' && k.id.startsWith('oauth-') ? k.id.slice(6) : null);
  if (oauthId != null) {
    return { key: `oauth:${oauthId}`, kind: 'oauth', label: clamp(k.label), ownerId, clientId: clamp(k.oauth?.client_id ?? null, 200) };
  }
  if (k?.id != null) return { key: `mcp_key:${k.id}`, kind: 'mcp_key', label: clamp(k.label), ownerId };
  if (req.auth_kind === 'api_key') return { key: `api_key:${ownerId}`, kind: 'api_key', label: clamp(`${owner.username || owner.name || ownerId}'s API key`), ownerId };
  if (req.auth_kind === 'session') return { key: `session:${ownerId}`, kind: 'session', label: clamp(`${owner.username || owner.name || ownerId}'s dashboard session`), ownerId };
  return null;
}

/**
 * The credential named by an auth refusal (middleware/auth.js refuse()): only
 * one that matched a row, so a stream of invented keys is not attributed to
 * anyone (sign-in risk's stuffing detector covers those).
 */
export function credentialOfRefusal({ method, keyId, userId }) {
  if (userId == null) return null;
  if (method === 'mcp_key' && keyId != null) return { key: `mcp_key:${keyId}`, kind: 'mcp_key', label: null, ownerId: userId };
  if (method === 'oauth_token' && typeof keyId === 'string' && keyId.startsWith('oauth-')) {
    return { key: `oauth:${keyId.slice(6)}`, kind: 'oauth', label: null, ownerId: userId };
  }
  if (method === 'api_key') return { key: `api_key:${userId}`, kind: 'api_key', label: null, ownerId: userId };
  return null;
}

/** /24 for IPv4 (IPv4-mapped IPv6 included), /48 for IPv6, never the full address. */
export function networkOf(ip) {
  let s = String(ip || '').trim().toLowerCase();
  if (s.startsWith('::ffff:') && s.includes('.')) s = s.slice(7);
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/.exec(s);
  if (v4) return `${v4[1]}.${v4[2]}.${v4[3]}.0/24`;
  if (s.includes(':')) {
    const [head, tail] = s.split('::');
    const groups = head.split(':').filter(Boolean);
    // "2001:db8::1" keeps its two leading groups; a zero run fills the rest.
    if (tail === undefined && groups.length < 3) return 'unknown';
    while (groups.length < 3) groups.push('0');
    return `${groups.slice(0, 3).map((g) => g.replace(/^0+(?=.)/, '')).join(':')}::/48`;
  }
  return 'unknown';
}

/** The User-Agent's first product token, lower-cased: "claude-code/2.1 (cli)" -> "claude-code". */
export function clientFamilyOf(userAgent) {
  const s = String(userAgent || '').trim().toLowerCase();
  if (!s) return '(none)';
  const tok = s.split(/[\s/;(]/)[0].replace(/[^a-z0-9._-]/g, '').slice(0, 40);
  return tok || '(none)';
}
