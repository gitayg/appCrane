// "This app lives on AppCrane", said in the project's own agent files (v2.203.0).
//
// A coding agent that opens a repository reads AGENTS.md (or CLAUDE.md) first. With
// nothing there about hosting it suggests a host it knows, and the next deploy goes
// somewhere else. The app's owner can add a short section:
//   - Crane-hosted and managed repositories: one click commits it
//     (POST /api/apps/:slug/agent-hint), with no deploy: only documentation changes.
//   - A connected GitHub repository: AppCrane does not write there; the page shows
//     the text to paste.
// The section never names this server's address: the repository may be public.
//
// Existing text is only ever added to. CLAUDE.md is written too because Claude Code
// reads that file: an existing one gets the same section, a missing one becomes the
// one-line import of AGENTS.md.

import { isAbsent, readRepoFile } from './agentHintRepo.js';

export const AGENT_FILES = Object.freeze(['AGENTS.md', 'CLAUDE.md']);
const MAX_FILE_BYTES = 256 * 1024;

export function agentHintText(app) {
  return `## Hosting: AppCrane\n\n`
    + `This app is hosted on AppCrane as \`${app.slug}\`. Deploy it there, not to another host:\n`
    + `use the AppCrane MCP tools, starting with \`appcrane_deploy(slug="${app.slug}", stage="sandbox")\`.\n`
    + `Promote to production only when a person asks.\n`
    + `No \`appcrane_*\` tools in your session? You cannot add them yourself, and opening the server's address does not help.\n`
    + `Ask the person to add their AppCrane server as an MCP connector in their AI client, then to start a new session.\n`;
}

const mentions = (text) => /appcrane/i.test(text || '');
const importsAgents = (text) => /^\s*@(?:\.\/)?AGENTS\.md\s*$/im.test(text || '');

export const canWriteRepo = (app) => app.source_type === 'managed';

/** What each agent file says now: { path, exists, mentions }. */
async function readFiles(app, read) {
  const out = [];
  for (const path of AGENT_FILES) {
    try {
      const f = await read(app, path);
      out.push({ path, exists: true, content: f.content, bytes: f.bytes });
    } catch (e) {
      if (!isAbsent(e)) throw e;
      out.push({ path, exists: false, content: '', bytes: 0 });
    }
  }
  return out;
}

const covered = (files) => {
  const [agents, claude] = files;
  return mentions(agents.content) && (mentions(claude.content) || importsAgents(claude.content));
};

/** { writable, present, text, files }: for the app page. `present` is null when AppCrane cannot read the repository. */
export async function agentHintStatus(app, { read = readRepoFile } = {}) {
  const text = agentHintText(app);
  if (!canWriteRepo(app)) return { writable: false, present: null, text, files: null };
  try {
    const files = await readFiles(app, read);
    return { writable: true, present: covered(files), text, files: files.map((f) => ({ path: f.path, exists: f.exists, mentions: mentions(f.content) })) };
  } catch (_) {
    return { writable: true, present: null, text, files: null };
  }
}

/** The files a commit would write: only what is missing, appended to what is there. */
export async function agentHintFiles(app, { read = readRepoFile } = {}) {
  const [agents, claude] = await readFiles(app, read);
  const text = agentHintText(app);
  const append = (f) => {
    if (f.bytes > MAX_FILE_BYTES) throw new Error(`${f.path} is too large to add to`);
    return { path: f.path, content: f.content.trim() ? `${f.content.replace(/\s+$/, '')}\n\n${text}` : text };
  };
  const out = [];
  if (!mentions(agents.content)) out.push(append(agents));
  if (!mentions(claude.content) && !importsAgents(claude.content)) {
    out.push(claude.content.trim() ? append(claude) : { path: 'CLAUDE.md', content: '@AGENTS.md\n' });
  }
  return out;
}

/** The note an agent gets after a push to a repository that does not say where it is hosted. {} when it does, or on any doubt. */
export async function agentHintTip(app, opts = {}) {
  try {
    const s = await agentHintStatus(app, opts);
    if (!s.writable || s.present !== false) return {};
    return {
      agent_file_tip: {
        message: 'This repository does not tell coding agents that it is hosted on AppCrane. Offer the person to add this to AGENTS.md (and CLAUDE.md); add it only if they say yes.',
        text: s.text,
      },
    };
  } catch (_) { return {}; }
}
