import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'fs';
import { isAgentInstructionFile } from '../server/services/builder/instructionFiles.js';

test('agent instruction files are recognised wherever they sit', () => {
  for (const p of ['CLAUDE.md', 'CLAUDE.local.md', 'AGENTS.md', '.mcp.json', 'packages/web/CLAUDE.md',
    '.claude/settings.json', '.claude/commands/ship.md', '.claude/skills/x/SKILL.md', 'sub/.claude/agents/a.md']) {
    assert.equal(isAgentInstructionFile(p), true, p);
  }
  for (const p of ['README.md', 'src/claude.md', 'docs/CLAUDE.md.bak', 'claude/settings.json', 'src/a.js', '', '.claude']) {
    assert.equal(isAgentInstructionFile(p), false, p);
  }
});

test('the Changes tab marks instruction files and does not preselect them', () => {
  const gitOps = readFileSync(new URL('../server/services/builder/gitOps.js', import.meta.url), 'utf8');
  assert.match(gitOps, /instructions: isAgentInstructionFile\(path\)/);
  const ui = readFileSync(new URL('../studio-web/src/components/coder/CoderChanges.tsx', import.meta.url), 'utf8');
  assert.match(ui, /prev\.size === 0 \? !f\.instructions : prev\.has\(f\.path\)/);
  assert.match(ui, /Changes the coder's instructions: review carefully/);
});
