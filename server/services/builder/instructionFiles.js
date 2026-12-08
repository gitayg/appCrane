// Files an AI coding agent loads as trusted instructions or configuration when
// it opens this repository: the coder itself (Claude Code reads CLAUDE.md and
// .claude/ on every session) and other agents (AGENTS.md, .mcp.json).
//
// The coder is told to keep its project memory in CLAUDE.md, and request text
// it reads is untrusted. A request that talks it into writing an instruction
// there would steer every later session once released, so the Changes tab
// marks these files and does not preselect them: a person ticks each one.
const INSTRUCTION_NAMES = new Set(['CLAUDE.md', 'CLAUDE.local.md', 'AGENTS.md', '.mcp.json']);

export function isAgentInstructionFile(path) {
  const parts = String(path || '').split('/');
  if (INSTRUCTION_NAMES.has(parts[parts.length - 1])) return true;
  return parts.slice(0, -1).includes('.claude');
}
