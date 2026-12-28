#!/usr/bin/env node
// Runs `node --test` with the arguments given and stops a test file that never ends.
//
// node's --test-timeout covers a test, not the file: a file whose event loop is blocked, or
// that keeps a handle open after its last test, runs until the CI job's own limit, and the
// log does not say which file it was (main, 2026-12-28: one shard, an hour, no name).
// Here a file still running after TEST_FILE_LIMIT_SECONDS is named, its process tree is
// printed, and it is stopped, so node reports that file as failed and the rest still run.
import { spawn, execFileSync } from 'child_process';

const LIMIT_S = Number(process.env.TEST_FILE_LIMIT_SECONDS) || 900;
const CHECK_MS = Math.min(15_000, LIMIT_S * 250);

const runner = spawn(process.execPath, ['--test', ...process.argv.slice(2)], { stdio: 'inherit' });

function processes() {
  const out = execFileSync('ps', ['-eo', 'pid=,ppid=,etimes=,args='], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
  return out.split('\n').map((l) => /^\s*(\d+)\s+(\d+)\s+(\d+)\s+(.*)$/.exec(l)).filter(Boolean)
    .map(([, pid, ppid, age, args]) => ({ pid: Number(pid), ppid: Number(ppid), age: Number(age), args }));
}

function tree(all, pid, depth = 1) {
  return all.filter((p) => p.ppid === pid)
    .flatMap((p) => [`${'  '.repeat(depth)}${p.pid} (${p.age}s) ${p.args.slice(0, 200)}`, ...tree(all, p.pid, depth + 1)]);
}

const stopped = new Set();
const watch = setInterval(() => {
  let all;
  try { all = processes(); } catch (_) { return; }
  for (const p of all) {
    if (p.ppid !== runner.pid || p.age < LIMIT_S) continue;
    const file = p.args.split(' ').pop();
    if (!stopped.has(p.pid)) {
      console.error([`STUCK TEST FILE: ${file} still running after ${p.age}s; stopping it. Its processes:`, ...tree(all, p.pid)].join('\n'));
    }
    try { process.kill(p.pid, stopped.has(p.pid) ? 'SIGKILL' : 'SIGTERM'); } catch (_) {}
    stopped.add(p.pid);
  }
}, CHECK_MS);

for (const s of ['SIGINT', 'SIGTERM']) process.on(s, () => runner.kill(s));
runner.on('error', (e) => { console.error(e.message); process.exit(1); });
runner.on('exit', (code, signal) => {
  clearInterval(watch);
  process.exit(stopped.size ? (code || 1) : (signal ? 1 : code));
});
