import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'child_process';
import { createHash } from 'crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { dirname, join, resolve } from 'path';
import { fileURLToPath } from 'url';

// Serial and slow: builds the OpenSSL FIPS provider in a Linux container (or
// takes APPCRANE_FIPS_PROVIDER_TARBALL), installs it with scripts/fips-enable.sh
// into the official Node 22 and Node 24 images, and boots AppCrane with
// APPCRANE_FIPS=require. Skipped without Docker.

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const env = Object.fromEntries(readFileSync(join(REPO, 'scripts/fips/provider.env'), 'utf8')
  .split('\n').filter((l) => /^[A-Z_]+=/.test(l)).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));

let docker = false;
try { execFileSync('docker', ['info'], { stdio: 'pipe', timeout: 10000 }); docker = true; } catch (_) {}

const arch = (() => {
  try { return execFileSync('docker', ['info', '--format', '{{.Architecture}}'], { encoding: 'utf8' }).trim() === 'x86_64' ? 'x64' : 'arm64'; } catch { return 'x64'; }
})();
const NAME = `appcrane-fips-provider-${env.FIPS_PROVIDER_VERSION}-linux-${arch}.tar.gz`;

let built = null;
const work = mkdtempSync(join(tmpdir(), 'fips-live-'));
after(() => rmSync(work, { recursive: true, force: true }));

function providerTarball() {
  const given = process.env.APPCRANE_FIPS_PROVIDER_TARBALL;
  if (given) return resolve(given);
  if (built) return built;
  execFileSync('docker', ['run', '--rm', '-v', `${join(REPO, 'scripts/fips')}:/fips:ro`, '-v', `${work}:/out`, 'debian:12', 'bash', '-c',
    'apt-get update -qq && apt-get install -y -qq --no-install-recommends build-essential perl curl ca-certificates >/dev/null && /fips/build-provider.sh /out'],
  { stdio: 'pipe', timeout: 3_000_000, maxBuffer: 256 * 1024 * 1024 });
  built = join(work, NAME);
  return built;
}

const INSIDE = String.raw`
set -euo pipefail
mkdir -p /app
# Exit status 1 is GNU tar's "a file changed while it was read" (a live checkout).
{ tar -C /src --exclude=./node_modules --exclude=./.git --exclude=./.squash --exclude=./studio-web --exclude=./test \
  --exclude=./data --exclude=./.runtime --exclude=./docs/admin-app -cf - . || [ $? -eq 1 ]; } | tar -C /app -xf -
cd /app
npm ci --no-audit --no-fund --loglevel=error >/tmp/npm.log 2>&1 || { tail -20 /tmp/npm.log; exit 1; }
scripts/fips-enable.sh --tarball "/pkg/$NAME" --sha256 "$SHA" --no-systemd --node "$(command -v node)" >/tmp/enable.log 2>&1 || { cat /tmp/enable.log; exit 1; }
export OPENSSL_CONF=/opt/appcrane/fips/$VER/openssl.cnf
node --input-type=module -e '
  import crypto from "crypto";
  const fm = await import("/app/server/services/fipsMode.js");
  const fp = await import("/app/server/services/fipsProvider.js");
  let md5 = "available"; try { crypto.createHash("md5"); } catch { md5 = "refused"; }
  const sc = fm.selfCheck();
  console.log("RESULT " + JSON.stringify({ node: process.version, getFips: crypto.getFips(), md5, selfCheck: sc.ok, checks: sc.checks, provider: fp.fipsProviderInfo() }));
'
APPCRANE_FIPS=require ENCRYPTION_KEY=$(printf "e%.0s" $(seq 1 64)) DATA_DIR=/tmp/data PORT=5097 HOST=127.0.0.1 node server/index.js >/tmp/boot.log 2>&1 &
pid=$!
for i in $(seq 1 90); do
  if node -e 'fetch("http://127.0.0.1:5097/api/info").then((r) => process.exit(r.ok ? 0 : 1), () => process.exit(1))'; then break; fi
  kill -0 $pid 2>/dev/null || break
  sleep 1
done
if node -e 'fetch("http://127.0.0.1:5097/api/info").then((r) => process.exit(r.ok ? 0 : 1), () => process.exit(1))'; then echo "BOOT up"; else echo "BOOT down"; fi
grep "\[fips\]" /tmp/boot.log | sed "s/^/BOOTLOG /" || true
kill $pid 2>/dev/null || true
unset OPENSSL_CONF
APPCRANE_FIPS=require ENCRYPTION_KEY=$(printf "e%.0s" $(seq 1 64)) DATA_DIR=/tmp/data2 PORT=5096 HOST=127.0.0.1 timeout 60 node server/index.js >/tmp/refuse.log 2>&1 && echo "REFUSE no" || echo "REFUSE yes $(grep -o "APPCRANE_FIPS=require: refusing to start[^;]*" /tmp/refuse.log | head -1)"
`;

for (const major of ['22', '24']) {
  test(`LIVE: AppCrane's FIPS provider in the official Node ${major} image: getFips 1, MD5 refused, self-check passes, APPCRANE_FIPS=require boots`,
    { skip: !docker && 'no docker', timeout: 3_600_000 }, () => {
      {
        const tarball = providerTarball();
        assert.ok(existsSync(tarball), `${tarball} missing`);
        const sha = createHash('sha256').update(readFileSync(tarball)).digest('hex');
        let out;
        try {
          out = execFileSync('docker', ['run', '--rm',
          '-v', `${REPO}:/src:ro`, '-v', `${dirname(tarball)}:/pkg:ro`,
          '-e', `NAME=${NAME}`, '-e', `SHA=${sha}`, '-e', `VER=${env.FIPS_PROVIDER_VERSION}`,
          `node:${major}-bookworm-slim`, 'bash', '-c', INSIDE], { encoding: 'utf8', timeout: 900_000, maxBuffer: 64 * 1024 * 1024 });
        } catch (e) {
          assert.fail(`container exited ${e.status}: ${String(e.stdout || '').slice(-3000)}`);
        }
        const line = out.split('\n').find((l) => l.startsWith('RESULT '));
        assert.ok(line, out.slice(-2000));
        const r = JSON.parse(line.slice(7));
        assert.match(r.node, new RegExp(`^v${major}\\.`));
        assert.equal(r.getFips, 1);
        assert.equal(r.md5, 'refused');
        assert.equal(r.selfCheck, true, JSON.stringify(r.checks));
        assert.equal(r.provider.bundled, true);
        assert.equal(r.provider.version, env.FIPS_PROVIDER_VERSION);
        assert.equal(r.provider.loadedFrom, `/opt/appcrane/fips/${env.FIPS_PROVIDER_VERSION}/lib/ossl-modules/fips.so`);
        assert.match(out, /^BOOT up$/m, out.slice(-3000));
        assert.match(out, new RegExp(`BOOTLOG .*OpenSSL FIPS Provider ${env.FIPS_PROVIDER_VERSION.replace(/\./g, '\\.')} \\(CMVP #${env.FIPS_CMVP_CERT}\\)`));
        assert.match(out, /^REFUSE yes APPCRANE_FIPS=require: refusing to start/m);
      }
    });
}
