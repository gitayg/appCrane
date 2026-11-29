import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, lstatSync, readFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// The skills mount is bind-mounted into coder/Ask/AppStudio containers as
// ~/.claude/skills. It held symlinks to DATA_DIR/skills/<slug>, a host path
// that does not exist inside the container, so no skill ever loaded there
// (seen under runc and runsc). It must hold real copies, and must not carry a
// link out of a bundle into the container.

const DATA = mkdtempSync(join(tmpdir(), 'skills-copy-'));
process.env.DATA_DIR = DATA;
process.env.ENCRYPTION_KEY = 'a'.repeat(64);
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const { prepareSkillsMount } = await import('../server/services/skills.js');

test('the mount holds copies of each enabled skill, never links, and drops links inside a bundle', () => {
  const db = getDb();
  db.prepare('INSERT INTO apps (name, slug, slot, source_type) VALUES (?, ?, ?, ?)').run('app1', 'app1', 901, 'github');
  db.prepare('INSERT INTO skills (slug, name) VALUES (?, ?)').run('sk1', 'sk1');
  db.prepare('INSERT INTO app_skills (app_slug, skill_slug) VALUES (?, ?)').run('app1', 'sk1');
  const src = join(DATA, 'skills', 'sk1');
  mkdirSync(join(src, 'assets'), { recursive: true });
  writeFileSync(join(src, 'SKILL.md'), '# skill one\n');
  writeFileSync(join(src, 'assets', 'a.txt'), 'asset\n');
  const secret = join(DATA, 'host-secret.txt');
  writeFileSync(secret, 'secret\n');
  symlinkSync(secret, join(src, 'leak.txt'));

  const m = prepareSkillsMount('app1');
  assert.ok(m, 'expected a mount');
  try {
    const top = join(m.dir, 'sk1');
    assert.equal(lstatSync(top).isSymbolicLink(), false);
    assert.equal(lstatSync(top).isDirectory(), true);
    assert.equal(readFileSync(join(top, 'SKILL.md'), 'utf8'), '# skill one\n');
    assert.equal(readFileSync(join(top, 'assets', 'a.txt'), 'utf8'), 'asset\n');
    assert.equal(existsSync(join(top, 'leak.txt')), false);
  } finally {
    m.cleanup();
  }
  assert.equal(existsSync(m.dir), false);
});

test.after(() => rmSync(DATA, { recursive: true, force: true }));
