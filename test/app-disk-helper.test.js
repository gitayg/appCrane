import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { execFileSync, spawnSync } from 'child_process';
import { createHash, randomBytes } from 'crypto';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';

// scripts/appcrane-app-disk.sh, the root helper behind per-app disk limits.
// Arguments are checked with plain bash. Then, when Docker is available, the
// real thing under systemd in a privileged Ubuntu container running its own
// dockerd: installed by install-host-hardening.sh, run by the non-root run user
// through sudo, an app's shared/ converted to an image, filled until ENOSPC,
// grown online (and after a grow that failed half way), refused while locked
// or while another mount namespace or a container holds it, kept mounted across
// a reboot, renamed and released back to a plain directory; a symlinked path, a
// failed copy and a missing chattr change nothing; and after a reboot with an
// image gone, Docker and the other apps start while that app cannot.

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const SCRIPTS = join(ROOT, 'scripts');
const HELPER = join(SCRIPTS, 'appcrane-app-disk.sh');
const sha = (s) => createHash('sha256').update(s).digest('hex');

const runArgs = (...a) => spawnSync('bash', [HELPER, ...a], { encoding: 'utf8' });

test('arguments outside the contract exit 2 before anything is read or changed', () => {
  const bad = [
    [], ['nope', 'demo', 'production'], ['status'], ['status', 'demo'], ['status', 'demo', 'production', 'extra'],
    ['status', 'Demo', 'production'], ['status', '-demo', 'production'], ['status', 'de_mo', 'production'],
    ['status', '../etc', 'production'], ['status', 'demo/x', 'production'], ['status', `a${'b'.repeat(63)}`, 'production'],
    ['status', 'demo', 'staging'], ['status', 'demo', 'Production'], ['status', 'demo', ''],
    ['convert', 'demo', 'production'], ['convert', 'demo', 'production', '63'], ['convert', 'demo', 'production', '10000001'],
    ['convert', 'demo', 'production', '064'], ['convert', 'demo', 'production', '1e3'], ['convert', 'demo', 'production', '100 '],
    ['convert', 'demo', 'production', '-100'], ['grow', 'demo', 'production', '0'], ['grow', 'demo', 'production', '99999999'],
    ['rename', 'demo', 'demo', 'production'], ['rename', 'demo', 'Other', 'production'], ['rename', 'demo', 'other'],
    ['remove', 'demo', 'production'], ['release', 'demo', 'production', '/'], ['drop-old-copy', 'demo', 'x'], ['mount', '', 'production'],
    ['status', 'demo\n', 'production'], ['status', 'demo', 'production\n'],
  ];
  for (const a of bad) {
    const r = runArgs(...a);
    assert.equal(r.status, 2, `${JSON.stringify(a)} exited ${r.status}: ${r.stderr}`);
    assert.match(r.stderr, /^appcrane-app-disk: /);
    assert.equal(r.stdout, '');
  }
});

test('arguments inside the contract pass validation (and then stop at the missing root-owned config here)', () => {
  const good = [
    ['status', 'demo', 'production'], ['status', 'a', 'sandbox'], ['status', `a${'b'.repeat(62)}`, 'production'],
    ['convert', 'demo-1', 'production', '64'], ['convert', 'demo', 'sandbox', '10000000'], ['grow', '0demo', 'sandbox', '2048'],
    ['mount', 'demo', 'production'], ['umount', 'demo', 'production'], ['rename', 'old', 'new', 'sandbox'],
    ['release', 'demo', 'production'], ['drop-old-copy', 'demo', 'sandbox'],
  ];
  for (const a of good) {
    const r = runArgs(...a);
    assert.notEqual(r.status, 2, `${JSON.stringify(a)} was refused as an argument error: ${r.stderr}`);
  }
});

test('the helper takes no path argument and fixes PATH; the data root comes only from the root-owned config', () => {
  const src = readFileSync(HELPER, 'utf8');
  assert.match(src, /^CONF=\/etc\/appcrane\/app-disk\.conf$/m);
  assert.match(src, /^PATH=\/usr\/local\/sbin:\/usr\/local\/bin:\/usr\/sbin:\/usr\/bin:\/sbin:\/bin$/m);
  assert.ok(!/\$\{?DATA_DIR:-/.test(src) && !/\benv\b.*DATA_DIR/.test(src), 'DATA_DIR is never taken from the environment');
});


test('images, their metadata and locks live under root-only /var/lib/appcrane/disks, never under DATA_DIR', () => {
  const src = readFileSync(HELPER, 'utf8');
  assert.match(src, /^VAR_DIR=\/var\/lib\/appcrane$/m);
  assert.match(src, /^DISKS="\$VAR_DIR\/disks"$/m);
  assert.ok(!/\$DATA_DIR\/disks/.test(src), 'nothing is kept in DATA_DIR/disks');
});

// ---- real run ---------------------------------------------------------------

function dockerUp() {
  try { execFileSync('docker', ['version', '--format', '{{.Server.Version}}'], { stdio: 'pipe', timeout: 10000 }); return true; }
  catch (_) { return false; }
}
const TAG = 'appcrane-test-app-disk:24.04-docker';
const BUSYBOX = 'mirror.gcr.io/library/busybox:1.36.1';
let image = null;
let busyboxTar = null;
if (dockerUp()) {
  const t0 = Date.now();
  try {
    execFileSync('docker', ['build', '-q', '-t', TAG, '-'], {
      input: 'FROM mirror.gcr.io/library/ubuntu:24.04\nRUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd sudo util-linux e2fsprogs docker.io >/dev/null && rm -rf /var/lib/apt/lists/*\nRUN useradd -m app\n',
      stdio: ['pipe', 'pipe', 'pipe'], timeout: 400000,
    });
    try { execFileSync('docker', ['image', 'inspect', BUSYBOX], { stdio: 'pipe' }); }
    catch (_) { execFileSync('docker', ['pull', '-q', BUSYBOX], { stdio: 'pipe', timeout: 120000 }); }
    busyboxTar = join(mkdtempSync(join(tmpdir(), 'app-disk-')), 'busybox.tar');
    execFileSync('docker', ['save', '-o', busyboxTar, BUSYBOX], { stdio: 'pipe', timeout: 60000 });
    image = TAG;
  } catch (e) { process.stderr.write(`app-disk: image not built: ${String(e.stderr || e.message).slice(-400)}\n`); }
  process.stderr.write(`app-disk: image ${image ? 'built' : 'not built'} in ${Date.now() - t0} ms\n`);
}

const dk = (...a) => execFileSync('docker', a, { encoding: 'utf8', timeout: 400000, stdio: ['ignore', 'pipe', 'pipe'] });
// umask pinned: the expected modes (755 for a directory made with mkdir -p) assume 022, and a
// docker exec under nested Docker was measured running with 0000.
const sh = (name, body) => dk('exec', name, 'bash', '-c', `umask 022\n${body}`);
function waitBooted(name) {
  for (let i = 0; i < 120; i++) {
    try {
      const s = dk('exec', name, 'systemctl', 'is-system-running').trim();
      if (s === 'running' || s === 'degraded') return s;
    } catch (e) {
      if (/^(running|degraded)/.test(String(e.stdout || ''))) return String(e.stdout).trim();
    }
    execFileSync('sleep', ['0.5']);
  }
  throw new Error('systemd did not finish booting');
}
function waitDocker(name) {
  for (let i = 0; i < 60; i++) {
    try { dk('exec', name, 'docker', 'info', '--format', '{{.ServerVersion}}'); return; } catch (_) { execFileSync('sleep', ['0.5']); }
  }
  throw new Error('dockerd did not start');
}
const section = (out, n) => {
  const m = out.match(new RegExp(`^@@${n}\\n([\\s\\S]*?)(?=^@@|(?![\\s\\S]))`, 'm'));
  return m ? m[1].trim() : null;
};
const lines = (out, n) => section(out, n).split('\n');
const json = (out, n) => JSON.parse(lines(out, n).filter((l) => l.startsWith('{')).pop());
const MiB = 1024 * 1024;
const H = '/usr/local/lib/appcrane/appcrane-app-disk.sh';
const D = '/opt/appcrane/data';
const V = '/var/lib/appcrane/disks';
const MP = (slug) => `${D}/apps/${slug}/production/shared`;
const as = (cmd) => `su app -c "sudo -n ${H} ${cmd}" 2>&1; echo "rc=$?"`;
const unitOf = (slug) => `$(systemd-escape --path --suffix=mount ${MP(slug)})`;
// The directory under a mount point, seen through a non-recursive bind of its parent.
const under = (slug) => String.raw`mkdir -p /mnt/under; mount --bind ${D}/apps/${slug}/production /mnt/under; mount --make-private /mnt/under
  stat -c '%U:%G %a' /mnt/under/shared; lsattr -d /mnt/under/shared | cut -d' ' -f1; ls -A /mnt/under/shared | wc -l
  mkdir /mnt/under/shared/x 2>&1 | sed 's/.*: //'; umount /mnt/under`;
const nofs = { image: false, mounted: false, image_bytes: null, fs_bytes: null, used_bytes: null, avail_bytes: null, unit: false, attached: false };

test('real Linux: install, convert, ENOSPC, grow (and a failed grow), locks, in-use refusals, reboot, rename, release, a lost image', { skip: image ? false : 'docker (or the package mirror) unavailable', timeout: 900000 }, () => {
  const name = `appcrane-test-app-disk-${randomBytes(4).toString('hex')}`;
  const log = [];
  try {
    dk('run', '-d', '--privileged', '--name', name, '--tmpfs', '/run', '--tmpfs', '/run/lock',
      '-v', D, '-v', '/var/lib/docker', '-v', '/var/lib/containerd',
      '-v', `${SCRIPTS}:/src/scripts:ro`, '-v', `${join(ROOT, 'package.json')}:/src/package.json:ro`, '-v', `${busyboxTar}:/busybox.tar:ro`,
      image, '/lib/systemd/systemd');
    waitBooted(name); waitDocker(name);
    const out = sh(name, String.raw`
      mount --make-rshared /
      mkdir -p /opt/appcrane/scripts ${MP('demo')}/data ${D}/apps/evil/production ${MP('other')}/data ${MP('gone')}/data
      cp /src/scripts/*.sh /opt/appcrane/scripts/; cp /src/package.json /opt/appcrane/
      printf "DATA_DIR=${D}\n" > /opt/appcrane/.env
      docker load -i /busybox.tar >/dev/null; docker tag ${BUSYBOX} bb
      for i in 1 2 3; do head -c 3145728 /dev/urandom > ${MP('demo')}/data/f$i; done
      mkdir ${MP('demo')}/volumes; echo hi > ${MP('demo')}/volumes/v; echo g > ${MP('gone')}/data/g; ln ${MP('demo')}/data/f1 ${MP('demo')}/volumes/f1link
      chown -R app:app /opt/appcrane; chmod 750 ${MP('demo')}
      ln -s /etc ${D}/apps/evil/production/shared
      truncate -s 64M /root/secret.img; mkfs.ext4 -q -F /root/secret.img; mkdir /mnt/s; mount /root/secret.img /mnt/s; echo TOPSECRET > /mnt/s/x; umount /mnt/s
      echo @@INSTALL; bash /opt/appcrane/scripts/install-host-hardening.sh app >/dev/null 2>&1; echo "rc=$?"
      echo @@CONF; cat /etc/appcrane/app-disk.conf; stat -c '%U:%G %a' /etc/appcrane/app-disk.conf ${H} /etc/sudoers.d/appcrane-app-disk ${V}
      echo @@STAMP; cat /usr/local/lib/appcrane/host-hardening.version
      echo @@SUM0; md5sum ${MP('demo')}/data/f* | cut -d' ' -f1
      echo @@BUSY; docker run -d --name busy -v ${MP('demo')}/data:/data bb sleep 600 >/dev/null; ${as('convert demo production 64')}; ls ${V}/demo/production.img 2>&1 | head -1; docker rm -f busy >/dev/null
      echo @@SMALL; head -c 62914560 /dev/zero > ${MP('demo')}/data/big; ${as('convert demo production 64')}; rm ${MP('demo')}/data/big
      echo @@EVIL; ${as('convert evil production 64')}; ls -ld /etc | cut -c1; ls ${V}/evil/production.img 2>&1 | head -1
      echo @@NOCHATTR; printf '#!/bin/sh\nexit 1\n' > /usr/local/sbin/chattr; chmod 755 /usr/local/sbin/chattr; ${as('convert demo production 64')}; rm /usr/local/sbin/chattr
      ls ${V}/demo/production.img 2>&1 | head -1; ls -A ${D}/apps/demo/production
      echo @@FAILCP; printf '#!/bin/sh\nexit 1\n' > /usr/local/sbin/cp; chmod 755 /usr/local/sbin/cp; ${as('convert demo production 64')}; rm /usr/local/sbin/cp
      ls ${V}/demo/ 2>&1; ls ${D}/apps/demo/production; ls /etc/systemd/system | grep -c '\.mount$'; findmnt -n ${MP('demo')} | wc -l
      echo @@CONVERT; ${as('convert demo production 64')}
      echo @@STATUS1; ${as('status demo production')}
      echo @@OWNER; stat -c '%U:%G %a' ${MP('demo')}; ls ${D}/apps/demo/production | sort; ls ${MP('demo')} | sort
      echo @@UNDER; ${under('demo')}
      echo @@META; stat -c '%U:%G %a' ${V} ${V}/demo ${V}/demo/production.meta ${V}/demo/production.img; cat ${V}/demo/production.meta
      echo @@SUM1; md5sum ${MP('demo')}/data/f* | cut -d' ' -f1
      echo @@UNIT; cat /etc/systemd/system/${unitOf('demo')}; systemctl is-enabled ${unitOf('demo')}
      echo @@ATTACK; su app -c "ls ${V}" 2>&1 | sed 's/.*: //'; su app -c "mv ${V} /tmp/x" 2>&1 | sed 's/.*: //'
      su app -c "mkdir -p ${D}/disks/demo && ln -s /root/secret.img ${D}/disks/demo/production.img"; echo "plant rc=$?"
      echo @@AGAIN; ${as('convert demo production 128')}
      echo @@FILL; su app -c "dd if=/dev/zero of=${MP('demo')}/data/fill bs=1M count=200 status=none" 2>&1; echo "rc=$?"
      echo @@STATUS2; ${as('status demo production')}
      echo @@SHRINK; ${as('grow demo production 64')}
      echo @@GROWFAIL; printf '#!/bin/sh\nexit 1\n' > /usr/local/sbin/resize2fs; chmod 755 /usr/local/sbin/resize2fs; ${as('grow demo production 128')}; rm /usr/local/sbin/resize2fs
      echo @@STATUSGF; ${as('status demo production')}
      echo @@GROW; ${as('grow demo production 128')}
      echo @@MORE; su app -c "dd if=/dev/zero of=${MP('demo')}/data/more bs=1M count=30 status=none" 2>&1; echo "rc=$?"
      echo @@LOCK; flock ${V}/demo/.production.lock sleep 4 & sleep 1; ${as('umount demo production')}; ${as('grow demo production 160')}; ${as('release demo production')}; wait
      echo @@NS; unshare --mount --propagation private bash -c "cd ${MP('demo')}/data && exec sleep 60" & NSP=$!; sleep 1
      ${as('umount demo production')}; ${as('release demo production')}
      mkdir -p ${MP('demo3')}; ${as('rename demo demo3 production')}; rm -r ${D}/apps/demo3
      echo @@NSGROW; ${as('grow demo production 144')}
      nsenter -t $NSP -m df -B1 ${MP('demo')} | awk 'NR == 2 { print "in namespace: " $2 + 0 }'
      echo @@NSEND
      kill $NSP; wait; sleep 1
      ${as('status demo production')}
      echo @@CONTAINER; docker run -d --name c1 -v ${MP('demo')}/data:/data bb sleep 600 >/dev/null
      awk '$5 == "/data" { t = ""; for (i = 7; $i != "-"; i++) t = t " " $i; print "tags:" t }' /proc/$(docker inspect -f '{{.State.Pid}}' c1)/mountinfo
      ${as('grow demo production 160')}
      docker exec c1 df -B1 /data | awk 'NR == 2 { print "in container: " $2 + 0 }'
      ${as('umount demo production')}; ${as('release demo production')}; docker rm -f c1 >/dev/null
      dumpe2fs -h ${V}/demo/production.img 2>/dev/null | grep -E '^Block (count|size):' | tr -s ' '
      echo @@GONECONV; ${as('convert gone production 64')}
      docker run -d --name app-gone --restart=on-failure:2 -v ${MP('gone')}/data:/data bb sleep 100000 >/dev/null
      docker run -d --name app-other --restart=on-failure:2 -v ${MP('other')}/data:/data bb sleep 100000 >/dev/null
      docker ps --format '{{.Names}}' | sort
      echo @@END
    `);
    log.push(`---- run 1 ----\n${out}`);
    assert.equal(section(out, 'INSTALL'), 'rc=0', out);
    assert.deepEqual(lines(out, 'CONF'), [`DATA_DIR=${D}`, 'root:root 644', 'root:root 755', 'root:root 440', 'root:root 700']);
    const stamp = Object.fromEntries(lines(out, 'STAMP').map((l) => l.split('=')));
    assert.equal(stamp.app_disk_sha256, sha(readFileSync(HELPER, 'utf8')), 'the stamp names the app-disk helper it installed');
    assert.match(section(out, 'BUSY'), /a running container mounts .*shared\/data: stop it first\nrc=3\n.*No such file/, 'a container using shared/ refuses the convert');
    assert.match(section(out, 'SMALL'), /smaller than the current usage \(\d+ bytes\) plus 10%\nrc=3$/, 'below usage + 10% refuses');
    assert.match(section(out, 'EVIL'), /is a symlink\nrc=1\nd\n.*No such file/, 'a symlinked shared/ is refused and nothing is created');
    assert.match(section(out, 'NOCHATTR'), /chattr \+i is not supported on the filesystem of .*\nrc=3\n.*No such file.*\nshared$/, 'no chattr: refused, no image, shared/ untouched');
    assert.equal(section(out, 'FAILCP'), `appcrane-app-disk: copy into ${V}/demo/production.img failed (is the size too small?)\nrc=1\nshared\n0\n0`,
      'a failed copy exits 1, removes the image, leaves shared/ in place with no pre-disk copy, and leaves no unit or mount');

    const conv = json(out, 'CONVERT');
    assert.match(conv.old_copy, new RegExp(`^${MP('demo')}\\.pre-disk-\\d{8}T\\d{6}$`));
    assert.match(section(out, 'CONVERT'), /rc=0$/);
    const st1 = json(out, 'STATUS1');
    assert.deepEqual({ ...st1, used_bytes: typeof st1.used_bytes, avail_bytes: typeof st1.avail_bytes, fs_bytes: typeof st1.fs_bytes },
      { image: true, mounted: true, image_bytes: 64 * MiB, fs_bytes: 'number', used_bytes: 'number', avail_bytes: 'number', unit: true, attached: true });
    assert.equal(st1.fs_bytes, st1.used_bytes + st1.avail_bytes);
    const owner = lines(out, 'OWNER');
    assert.equal(owner[0], 'app:app 750', 'the mounted disk keeps the owner and mode of the old shared/');
    assert.match(owner[1], /^shared$/); assert.match(owner[2], /^shared\.pre-disk-/);
    assert.deepEqual(owner.slice(3), ['data', 'lost+found', 'volumes']);
    assert.deepEqual(lines(out, 'UNDER'), ['root:root 0', '----i---------e-------', '0', 'Operation not permitted'],
      'under the mount point: empty, root 0000, immutable; even root cannot create a file there');
    const meta = lines(out, 'META');
    assert.deepEqual(meta.slice(0, 4), ['root:root 700', 'root:root 700', 'root:root 600', 'root:root 600'], 'image dir, slug dir, metadata and image are root-only');
    assert.match(meta[4], /^owner=\d+:\d+$/); assert.equal(meta[5], 'mode=750');
    assert.equal(section(out, 'SUM1'), section(out, 'SUM0'), 'the data came across byte for byte');
    const unit = section(out, 'UNIT');
    for (const l of [`What=${V}/demo/production.img`, `Where=${MP('demo')}`, 'Type=ext4', 'Options=loop,nodev,nosuid', 'Before=docker.service', 'WantedBy=docker.service local-fs.target']) {
      assert.ok(unit.split('\n').includes(l), `unit has ${l}: ${unit}`);
    }
    assert.match(unit, /\nenabled$/);
    assert.deepEqual(lines(out, 'ATTACK'), ['Permission denied', 'Permission denied', 'plant rc=0'], 'the run user can neither read nor move the image directory');
    assert.match(section(out, 'AGAIN'), /already exists\nrc=3$/);
    assert.match(section(out, 'FILL'), /No space left on device\nrc=1$/, 'the app hits ENOSPC at the hard limit');
    assert.ok(json(out, 'STATUS2').avail_bytes < MiB, `full: ${section(out, 'STATUS2')}`);
    assert.match(section(out, 'SHRINK'), /not larger than the filesystem.*shrinking is not supported\nrc=3$/);
    assert.match(section(out, 'GROWFAIL'), /online resize2fs of \/dev\/loop\d+ failed\nrc=1$/);
    const gf = json(out, 'STATUSGF');
    assert.equal(gf.image_bytes, 128 * MiB, 'the file was extended before the resize failed');
    assert.ok(gf.fs_bytes < 64 * MiB, `status shows the filesystem's true size after the failed grow: ${JSON.stringify(gf)}`);
    const grown = json(out, 'GROW');
    assert.match(section(out, 'GROW'), /rc=0$/, 'a retry of the same size succeeds');
    assert.equal(grown.image_bytes, 128 * MiB);
    assert.ok(grown.fs_bytes > 110 * MiB && grown.avail_bytes > 60 * MiB, `grown online: ${JSON.stringify(grown)}`);
    assert.equal(section(out, 'MORE'), 'rc=0', 'more writes fit after the grow');
    const lk = section(out, 'LOCK');
    assert.equal((lk.match(/busy: another disk operation on demo production is running\nrc=4/g) || []).length, 3, `a held lock refuses umount, grow and release with exit 4: ${lk}`);
    const ns = section(out, 'NS');
    assert.equal((ns.match(/in use: \/dev\/loop\d+ is mounted at \S+shared in another mount namespace[^\n]*\nrc=3(?:\n|$)/g) || []).length, 3,
      `umount, release and rename refuse while a process in another mount namespace holds a private copy of the disk: ${ns}`);
    // What a gVisor container's gofer looks like from the host: a private copy in a namespace that is not the container pid's.
    const ng = section(out, 'NSGROW');
    assert.match(ng, /^\{[^\n]*\}\nrc=0\n/, `grow works while another namespace holds the disk: ${ng}`);
    assert.equal(json(out, 'NSGROW').image_bytes, 144 * MiB);
    assert.ok(Number(ng.match(/in namespace: (\d+)/)?.[1]) > 125 * MiB, `the other namespace sees the grown filesystem: ${ng}`);
    assert.equal(json(out, 'NSEND').fs_bytes, json(out, 'NSEND').used_bytes + json(out, 'NSEND').avail_bytes);
    const ct = section(out, 'CONTAINER');
    const ctl = ct.split('\n');
    assert.ok(ctl[0].startsWith('tags:'), ct);
    const cgrow = ct.slice(ct.indexOf('\n') + 1);
    assert.match(cgrow, /^\{[^\n]*\}\nrc=0\n/, `grow works while the app's container runs: ${ct}`);
    assert.equal(JSON.parse(cgrow.split('\n')[0]).image_bytes, 160 * MiB);
    const inC = Number((ctl.find((l) => l.startsWith('in container: ')) || '').slice(14));
    assert.ok(inC > 140 * MiB, `the running container sees the grown filesystem (same superblock; it was 128 MiB): ${ct}`);
    assert.match(ct, /a running container mounts .*: stop it first\nrc=3\n.*a running container mounts .*: stop it first\nrc=3\n/, 'umount and release still refuse while it runs');
    assert.deepEqual(ctl.filter((l) => l.startsWith('Block ')), ['Block count: 40960', 'Block size: 4096'], 'after the container stops the filesystem keeps the grown size');
    assert.match(section(out, 'GONECONV'), /rc=0\napp-gone\napp-other$/);

    dk('restart', name);
    waitBooted(name); waitDocker(name);
    const out2 = sh(name, String.raw`
      mount --make-rshared /
      echo @@BOOT; ${as('status demo production')}; losetup -j /root/secret.img | wc -l; findmnt -n -o SOURCE ${MP('demo')} | xargs losetup -n -O BACK-FILE
      holders() { L=$(findmnt -n -o SOURCE ${MP('demo')}); MM=$(printf '%d:%d' 0x$(stat -c %t $L) 0x$(stat -c %T $L)); SELF=$(readlink /proc/self/ns/mnt)
        for p in $(ls /proc | grep -E '^[0-9]+$'); do n=$(readlink /proc/$p/ns/mnt 2>/dev/null) || continue; [ "$n" = "$SELF" ] && continue
          awk -v mm=$MM -v p=$p -v n="$n" '$3 == mm { t = ""; for (i = 7; $i != "-"; i++) t = t " " $i; print n, p, t }' /proc/$p/mountinfo 2>/dev/null
        done | sort -u -k1,1 | while read -r n p t; do echo "$(cat /proc/$p/comm) [$t]"; done; }
      echo @@HOLDERS; holders
      echo @@SLAVE; systemctl restart systemd-resolved systemd-logind; sleep 1; holders
      ${as('umount demo production')}
      echo @@UNDER2; ls -A ${MP('demo')} | wc -l; stat -c '%U:%G %a' ${MP('demo')}; lsattr -d ${MP('demo')} | cut -d' ' -f1
      echo @@GROWOFF; ${as('grow demo production 192')}
      echo @@MOUNT; ${as('mount demo production')}
      echo @@RENAME; ${as('umount demo production')}; su app -c "mv ${D}/apps/demo ${D}/apps/demo2"; echo "mv rc=$?"; ${as('rename demo demo2 production')}
      echo @@RENAMED; ls ${V}; ls -A ${V}/demo2; ls ${MP('demo2')}/data | sort | tr '\n' ' '; echo; ls /etc/systemd/system | grep 'demo.*\.mount$'
      echo @@OLDSTATUS; ${as('status demo production')}
      echo @@DROP; ${as('drop-old-copy demo2 production')}; ls ${D}/apps/demo2/production
      echo @@SUMR; cd ${MP('demo2')}; find . -type f ! -path './lost+found/*' | sort | xargs md5sum; cd /
      echo @@RELFAIL; printf '#!/bin/sh\nexit 1\n' > /usr/local/sbin/cp; chmod 755 /usr/local/sbin/cp; ${as('release demo2 production')}; rm /usr/local/sbin/cp
      ${as('status demo2 production')}; ${under('demo2')}
      echo @@RELEASE; ${as('release demo2 production')}
      echo @@RELEASED; stat -c '%U:%G %a' ${MP('demo2')}; lsattr -d ${MP('demo2')} | cut -d' ' -f1; findmnt -n ${MP('demo2')} | wc -l
      ls -A ${V}; ls /etc/systemd/system | grep -c 'demo2.*\.mount$'; ls ${MP('demo2')} | sort | tr '\n' ' '; echo
      echo @@SUMA; cd ${MP('demo2')}; find . -type f | sort | xargs md5sum; cd /
      echo @@LINKS; stat -c '%h %i' ${MP('demo2')}/data/f1 ${MP('demo2')}/volumes/f1link
      echo @@RMFCONV; mkdir -p ${MP('rmf')}/data; echo keep > ${MP('rmf')}/data/k; chown -R app:app ${D}/apps/rmf; ${as('convert rmf production 64')}
      echo @@RMFAIL; chattr +i ${V}/rmf/production.meta; ${as('release rmf production')}
      cat ${MP('rmf')}/data/k; stat -c '%U:%G %a' ${MP('rmf')}; findmnt -n ${MP('rmf')} | wc -l; ls /etc/systemd/system | grep -c 'rmf.*\.mount$'; ls ${V}/rmf
      chattr -i ${V}/rmf/production.meta
      echo @@GONEPRE; ${as('status gone production')}; docker ps --format '{{.Names}}' | sort
      rm -f ${V}/gone/production.img
      echo @@END
    `);
    log.push(`---- run 2 (after reboot 1) ----\n${out2}`);
    const boot = lines(out2, 'BOOT');
    assert.equal(json(out2, 'BOOT').mounted, true, 'the image is mounted again after a reboot');
    assert.equal(json(out2, 'BOOT').image_bytes, 160 * MiB);
    assert.deepEqual(boot.slice(-2), ['0', `${V}/demo/production.img`], 'the planted DATA_DIR/disks symlink is ignored: the secret image is not attached, the unit mounts the root-owned image');
    const held = lines(out2, 'HOLDERS');
    assert.ok(held.length >= 1 && held.every((l) => /\[shared:\d+\]$/.test(l)), `services started at boot, while this container's / was still private, hold private copies: ${held}`);
    const slave = lines(out2, 'SLAVE');
    assert.ok(slave.filter((l) => l.includes('[')).every((l) => / master:\d+\]$/.test(l)), `restarted with / shared, as on a host, they hold propagation slaves: ${slave}`);
    assert.equal(json(out2, 'SLAVE').mounted, false, 'slave copies, which an unmount takes with it, do not block umount');
    assert.equal(json(out2, 'SLAVE').attached, false);
    assert.deepEqual(lines(out2, 'UNDER2'), ['0', 'root:root 0', '----i---------e-------']);
    assert.match(section(out2, 'GROWOFF'), /is not mounted at \S+ by \S+\.mount: grow is online only, mount it first\nrc=3$/, 'grow refuses while the unit has the image unmounted');
    assert.equal(json(out2, 'MOUNT').mounted, true);
    const ren = json(out2, 'RENAME');
    assert.match(section(out2, 'RENAME'), /\nmv rc=0\n/, 'the run user can move an app directory holding the immutable mount point');
    assert.deepEqual([ren.image, ren.mounted, ren.unit], [true, true, true], out2);
    const renamed = lines(out2, 'RENAMED');
    const at = renamed.indexOf('.production.lock');
    assert.ok(at > 0 && renamed.slice(0, at).includes('demo2') && !renamed.slice(0, at).includes('demo'), `image dir moved to the new slug: ${renamed}`);
    assert.deepEqual(renamed.slice(at, at + 4), ['.production.lock', 'production.img', 'production.meta', 'f1 f2 f3 fill more ']);
    assert.deepEqual(renamed.slice(at + 4), [`${MP('demo2').slice(1).replace(/-/g, '\\x2d').replace(/\//g, '-')}.mount`], 'only the new unit is left');
    assert.deepEqual(json(out2, 'OLDSTATUS'), nofs);
    const drop = json(out2, 'DROP');
    assert.equal(drop.removed.length, 1);
    assert.match(section(out2, 'DROP'), /\nshared$/);
    const relfail = lines(out2, 'RELFAIL');
    assert.match(relfail[0], /copy back from .* failed/); assert.equal(relfail[1], 'rc=1');
    const rf = json(out2, 'RELFAIL');
    assert.deepEqual([rf.image, rf.mounted, rf.unit], [true, true, true], 'a failed release leaves the image and unit, mounted again');
    assert.deepEqual(relfail.slice(-4), ['root:root 0', '----i---------e-------', '0', 'Operation not permitted'], 'and the directory underneath empty and immutable again');
    assert.deepEqual(json(out2, 'RELEASE'), nofs);
    const rel = lines(out2, 'RELEASED');
    assert.deepEqual(rel.slice(0, 3), ['app:app 750', '--------------e-------', '0'], 'released: a plain directory with its old owner and mode, not mounted');
    assert.ok(!rel.includes('demo2') && rel.includes('gone'), `the image directory of demo2 is gone: ${rel}`);
    assert.deepEqual(rel.slice(-2), ['0', 'data volumes'], 'no unit left; the data is back');
    assert.equal(section(out2, 'SUMA'), section(out2, 'SUMR'), 'release round trip: every file byte for byte');
    assert.match(section(out2, 'SUMR'), /\.\/data\/f1\n/);
    const links = lines(out2, 'LINKS').map((l) => l.split(' '));
    assert.deepEqual([links[0][0], links[1][0], links[0][1] === links[1][1]], ['2', '2', true], `a hard link between data/ and volumes/ survives convert and release: ${links}`);
    assert.match(section(out2, 'RMFCONV'), /rc=0$/);
    assert.deepEqual(lines(out2, 'RMFAIL'), [
      `rm: cannot remove '${V}/rmf/production.meta': Operation not permitted`,
      `appcrane-app-disk: the data is back in ${MP('rmf')} and its unit is gone, but ${V}/rmf/production.img or ${V}/rmf/production.meta could not be deleted: delete them by hand`,
      'rc=1', 'keep', 'app:app 755', '0', '0', 'production.meta'],
    'a release that fails after the data is back keeps the data (owner and mode restored), not the image');
    assert.match(section(out2, 'GONEPRE'), /"mounted":true.*\nrc=0\napp-gone\napp-other$/);

    dk('restart', name);
    waitBooted(name);
    const out3 = sh(name, String.raw`
      echo @@D2; systemctl is-active docker; systemctl is-active ${unitOf('gone')}; findmnt -n ${MP('gone')} | wc -l
      sleep 3; docker ps -a --format '{{.Names}} {{.State}}' | sort; docker inspect -f 'app-gone error: {{.State.Error}}' app-gone
      docker run --rm -v ${MP('gone')}/data:/data bb true 2>&1 | grep -o 'mkdir [^:]*: operation not permitted'; echo "gone rc=$?"
      docker run --rm -v ${MP('other')}/data:/data bb true; echo "other rc=$?"
      su app -c "mkdir -p ${MP('gone')}/data" 2>&1 | sed 's/.*: //'
      find ${MP('gone')} -mindepth 1 | wc -l; stat -c '%U:%G %a' ${MP('gone')}; lsattr -d ${MP('gone')} | cut -d' ' -f1
      ${as('status gone production')}
      echo @@LOST; docker rm -f app-gone >/dev/null; cat ${V}/gone/production.meta | tr '\n' ' '; echo; ${as('release gone production')}
      systemctl list-units --all --plain --no-legend | grep -c 'gone.*\.mount'; ls /etc/systemd/system | grep -c 'gone.*\.mount$'
      stat -c '%U:%G %a' ${MP('gone')}; lsattr -d ${MP('gone')} | cut -d' ' -f1; ls -A ${V} | tr '\n' ' '; echo
      su app -c "rm -rf ${D}/apps/gone"; echo "rm rc=$?"
      echo @@LOSTAGAIN; ${as('release gone production')}
      echo @@END
    `);
    log.push(`---- run 3 (image deleted, after reboot 2) ----\n${out3}`);
    const d2 = lines(out3, 'D2');
    assert.deepEqual(d2.slice(0, 3), ['active', 'failed', '0'], 'docker starts although that app\'s mount failed');
    assert.ok(d2.includes('app-other running'), `the other app's container started at boot: ${section(out3, 'D2')}`);
    assert.ok(!d2.includes('app-gone running'), `the app whose image is gone did not start: ${section(out3, 'D2')}`);
    assert.ok(d2.includes(`mkdir ${MP('gone')}/data: operation not permitted`) && d2.includes('gone rc=0'), 'a start of that app fails: Docker cannot create shared/data');
    assert.ok(d2.includes('other rc=0'), 'another app starts');
    assert.deepEqual(d2.slice(d2.indexOf('other rc=0') + 1, d2.indexOf('other rc=0') + 5), ['Permission denied', '0', 'root:root 0', '----i---------e-------'], 'nothing was written under the mount point');
    const gs = json(out3, 'D2');
    assert.deepEqual([gs.image, gs.mounted, gs.unit], [false, false, true]);
    const lost = lines(out3, 'LOST');
    assert.match(lost[0], /^owner=\d+:\d+ mode=755 $/);
    assert.deepEqual(lost.slice(1), ['{"lost":true}', 'rc=0', '0', '0', 'app:app 755', '--------------e-------', lost[7], 'rm rc=0'],
      'release of a lost image: unit gone (not even failed), guard cleared, owner and mode restored, and the run user can delete the env');
    assert.ok(!lost[7].split(' ').includes('gone'), `no image directory left for gone: ${lost[7]}`);
    assert.match(section(out3, 'LOSTAGAIN'), /\/var\/lib\/appcrane\/disks\/gone\/production\.img does not exist\nrc=3$/, 'with nothing left, release refuses');
  } finally {
    process.stderr.write(`${log.join('\n')}\n`);
    try { dk('rm', '-f', '-v', name); } catch (_) { /* already gone */ }
  }
});
