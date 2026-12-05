import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

// The AppCrane Pro overlay as tests see it: the paths in the .gitignore block
// "# AppCrane Pro overlay" (repo-relative, no leading slash), and whether the
// Pro package installed a feature here (server/pro/installed.json and its files).

export const ROOT = fileURLToPath(new URL('..', import.meta.url));
const HEADER = '# AppCrane Pro overlay';

export function overlayPaths(gitignore = readFileSync(join(ROOT, '.gitignore'), 'utf8')) {
  const lines = gitignore.split('\n');
  const start = lines.findIndex((l) => l.startsWith(HEADER));
  if (start < 0) throw new Error(`.gitignore has no "${HEADER}" block`);
  const out = [];
  for (const l of lines.slice(start + 1)) {
    if (!l.trim()) break;
    if (l.startsWith('#')) continue;
    out.push(l.trim().replace(/^\//, ''));
  }
  return out;
}

export function proInstalled(feature) {
  const file = join(ROOT, 'server/pro/installed.json');
  if (!existsSync(file)) return false;
  try {
    const j = JSON.parse(readFileSync(file, 'utf8'));
    return Array.isArray(j.features) && j.features.includes(feature) && existsSync(join(ROOT, 'server/pro/features', `${feature}.js`));
  } catch (_) {
    return false;
  }
}
