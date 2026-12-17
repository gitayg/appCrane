import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'child_process';
import { readFileSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';

// LIVE: a running Node 24 process with better-sqlite3 open keeps answering
// stmt.get() while the addon is rebuilt beside it under Node 22, the way a
// production server died twice (SIGSEGV) when scripts/safe-boot.sh was run by
// hand from a shell whose first `node` was v22. prebuild-install (tar-fs)
// rewrites better_sqlite3.node in place (same inode), and the running process
// executes the other build's code. The fix renames the file aside first.
//
// node_modules sits on a named volume (ext4 in the Docker VM), not the image's
// overlayfs: a write there copies the file up to a new inode, which hides the
// crash. The first case is the control: a bare in-place `npm rebuild` must kill
// the process, or the other two prove nothing.
// Skips without a reachable Docker daemon or when the image cannot be built
// (it downloads node images and the better-sqlite3 prebuilds for ABI 127 and 137).

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const IMAGE = 'appcrane-test-addon-swap:24';
const VOLUME = `appcrane-addonswap-${process.pid}`;
const BSQ = JSON.parse(readFileSync(join(ROOT, 'package-lock.json'), 'utf8')).packages['node_modules/better-sqlite3'].version;

// Opt-in (APPCRANE_LIVE_ADDON_SWAP=1): in a full parallel run one case once ended
// in under a second with "reader never started" while passing alone; until that
// is understood it must not make CI red at random.
let skip = process.env.APPCRANE_LIVE_ADDON_SWAP === '1' ? false : 'set APPCRANE_LIVE_ADDON_SWAP=1 to run';
if (!skip) try { execFileSync('docker', ['version', '--format', '{{.Server.Version}}'], { timeout: 15000, stdio: 'pipe' }); } catch (e) {
  skip = `no reachable Docker daemon (${String(e.stderr || e.message).trim().split('\n')[0]})`;
}
if (!skip) {
  try {
    execFileSync('docker', ['build', '-q', '-t', IMAGE, '-'], {
      input: [
        'FROM mirror.gcr.io/library/node:22-bookworm-slim AS n22',
        'FROM mirror.gcr.io/library/node:24-bookworm-slim',
        'COPY --from=n22 /usr/local/bin/node /opt/node22/bin/node',
        'WORKDIR /w',
        // Both prebuilds end up in npm's cache, so the rebuilds below need no network.
        `RUN echo '{"name":"w","private":true}' > package.json && npm install --no-audit --no-fund better-sqlite3@${BSQ} >/dev/null 2>&1 \\`,
        ' && PATH=/opt/node22/bin:$PATH npm rebuild better-sqlite3 >/dev/null 2>&1 \\',
        ' && /opt/node22/bin/node -e \'new (require("better-sqlite3"))(":memory:").prepare("select 1").get()\' \\',
        ' && npm rebuild better-sqlite3 >/dev/null 2>&1 \\',
        ' && node -e \'new (require("better-sqlite3"))(":memory:").prepare("select 1").get()\'',
        '',
      ].join('\n'),
      stdio: ['pipe', 'pipe', 'pipe'], timeout: 600_000,
    });
    execFileSync('docker', ['volume', 'create', VOLUME], { stdio: 'pipe' });
  } catch (e) { skip = `test image not built: ${String(e.stderr || e.message).trim().split('\n').pop()}`; }
}

after(() => { if (!skip) { try { execFileSync('docker', ['volume', 'rm', '-f', VOLUME], { stdio: 'pipe' }); } catch (_) {} } });

// One case per container. Prints `inode <before> <after>` and `LOOP_ALIVE <ticks>`
// or `LOOP_DEAD exit=<code>` for the reader process.
const SCRIPT = String.raw`
set -u
D=/v/$CASE; rm -rf "$D" && cp -a /w "$D" && cd "$D"
F=node_modules/better-sqlite3/build/Release/better_sqlite3.node
cat > /tmp/loop.js <<JS
const db = new (require('$D/node_modules/better-sqlite3'))(':memory:');
const st = db.prepare('select 1 as x');
let n = 0;
setInterval(() => { for (let i = 0; i < 1000; i++) st.get(); n++; require('fs').writeFileSync('/tmp/ticks', String(n)); }, 10);
JS
node /tmp/loop.js 2>/tmp/loop.err & P=$!
for i in $(seq 100); do [ -s /tmp/ticks ] && break; sleep 0.1; done
[ -s /tmp/ticks ] || { echo "reader never started"; cat /tmp/loop.err; exit 9; }
before=$(stat -c %i $F)
case "$CASE" in
  inplace)
    PATH=/opt/node22/bin:$PATH npm rebuild better-sqlite3 >/dev/null 2>&1 ;;
  module)
    mkdir -p /app/server/services && echo '{"type":"module"}' > /app/package.json
    cp /src/nativeModules.js /app/server/services/nativeModules.js
    node --input-type=module -e "
      const { ensureNativeModules } = await import('/app/server/services/nativeModules.js');
      console.log('result', JSON.stringify(ensureNativeModules('$D', { node: '/opt/node22/bin/node' })));" ;;
  safeboot)
    mkdir -p scripts server && cp /src/safe-boot.sh scripts/ && echo 'process.exit(0)' > server/index.js
    echo '{"name":"appcrane","version":"0.0.0","engines":{"node":">=22"}}' > package.json
    PATH=/opt/node22/bin:$PATH bash scripts/safe-boot.sh 2>&1 | grep -E 'better-sqlite3|native addon|rebuild did not' ;;
esac
after=$(stat -c %i $F 2>/dev/null || echo none)
echo "inode $before $after"
t0=$(cat /tmp/ticks); sleep 2; t1=$(cat /tmp/ticks)
if kill -0 $P 2>/dev/null && [ "$t1" -gt "$t0" ]; then echo "LOOP_ALIVE $t1"; kill $P; else wait $P; echo "LOOP_DEAD exit=$?"; fi
`;

function run(kase) {
  const r = spawnSync('docker', ['run', '--rm', '-e', `CASE=${kase}`,
    '-v', `${VOLUME}:/v`,
    '-v', `${join(ROOT, 'server/services/nativeModules.js')}:/src/nativeModules.js:ro`,
    '-v', `${join(ROOT, 'scripts/safe-boot.sh')}:/src/safe-boot.sh:ro`,
    IMAGE, 'bash', '-c', SCRIPT], { encoding: 'utf8', timeout: 180_000 });
  return `${r.stdout}${r.stderr}`;
}

test('LIVE control: rewriting the addon in place under a running reader kills it', { skip }, (t) => {
  const out = run('inplace');
  t.diagnostic(out.trim().replace(/\n/g, ' | '));
  const [, before, afterIno] = /inode (\S+) (\S+)/.exec(out) || [];
  assert.equal(afterIno, before, `the in-place rebuild keeps the inode:\n${out}`);
  assert.match(out, /LOOP_DEAD exit=(13[2-9]|1[4-9]\d)/, `the reader must die by a signal (SIGSEGV/SIGBUS), or this harness cannot see the bug:\n${out}`);
});

test('LIVE: ensureNativeModules rebuilds under another Node without killing the running reader', { skip }, (t) => {
  const out = run('module');
  t.diagnostic(out.trim().replace(/\n/g, ' | '));
  assert.match(out, /result \{"ok":true,"rebuilt":true\}/, out);
  const [, before, afterIno] = /inode (\S+) (\S+)/.exec(out) || [];
  assert.notEqual(afterIno, before, `the rebuild must write a new inode:\n${out}`);
  assert.match(out, /LOOP_ALIVE \d+/, out);
});

test('LIVE: safe-boot.sh reconcile_native under another Node leaves the running reader alive', { skip }, (t) => {
  const out = run('safeboot');
  t.diagnostic(out.trim().replace(/\n/g, ' | '));
  assert.match(out, /native addon rebuilt against v22/, out);
  const [, before, afterIno] = /inode (\S+) (\S+)/.exec(out) || [];
  assert.notEqual(afterIno, before, `the rebuild must write a new inode:\n${out}`);
  assert.match(out, /LOOP_ALIVE \d+/, out);
});
