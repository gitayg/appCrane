// Is a folder a member of an npm workspace? npm expands each `workspaces`
// pattern of the root package.json as a glob of folders. Only the subset real
// apps use is understood here: literal paths, `*` inside a segment and `**` as
// whole segments. Anything else (negation, braces, character classes, `?`,
// extglobs) is reported as unsupported, and the caller refuses rather than
// guess.

const UNSUPPORTED = /[!{}[\]?()+@\\]/;

/** The pattern list of a package.json `workspaces` field, or null when it has another shape. */
export function workspacePatterns(ws) {
  const list = Array.isArray(ws) ? ws : Array.isArray(ws?.packages) ? ws.packages : null;
  if (!list || !list.every((p) => typeof p === 'string')) return null;
  return list;
}

function segRe(seg) {
  return new RegExp(`^${seg.split('*').map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('[^/]*')}$`);
}

function matchSegs(pat, path) {
  if (!pat.length) return !path.length;
  if (pat[0] === '**') {
    // `**` spans zero or more folders, never a dot-folder (glob without `dot`).
    for (let i = 0; i <= path.length; i++) {
      if (i > 0 && path[i - 1].startsWith('.')) return false;
      if (matchSegs(pat.slice(1), path.slice(i))) return true;
    }
    return false;
  }
  if (!path.length) return false;
  // Like glob without `dot`, a wildcard does not match a dot-folder.
  if (pat[0].includes('*') && path[0].startsWith('.')) return false;
  return segRe(pat[0]).test(path[0]) && matchSegs(pat.slice(1), path.slice(1));
}

/**
 * @returns {{ member: boolean, pattern?: string } | { unsupported: string }}
 *   rel is the folder's path relative to the workspace root, '/'-separated.
 */
export function workspaceMember(patterns, rel) {
  const path = rel.split('/').filter(Boolean);
  // Every pattern is checked first: a later "!x" can take back an earlier match.
  const parsed = [];
  for (const raw of patterns) {
    if (UNSUPPORTED.test(raw)) return { unsupported: raw };
    const pat = raw.replace(/^\.\//, '').replace(/\/+$/, '').split('/').filter((s) => s && s !== '.');
    if (pat.some((s) => s === '..' || (s.includes('**') && s !== '**'))) return { unsupported: raw };
    parsed.push([raw, pat]);
  }
  for (const [raw, pat] of parsed) {
    if (matchSegs(pat, path)) return { member: true, pattern: raw };
  }
  return { member: false };
}
