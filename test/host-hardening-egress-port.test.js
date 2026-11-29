import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'child_process';
import { randomBytes } from 'crypto';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';

// The coder egress proxy (server/services/egress/proxy.js) listens on
// APPCRANE_EGRESS_PROXY_PORT (default 5003) at a Docker network gateway. On a
// host whose ufw denies incoming by default, host-hardening allowed only
// AppCrane's own port from the bridges, so containers could not reach the
// proxy: observe ran the coder without it and enforce refused to start.

const { buildNetImages, netImages, skipNet, runNet, block, exits } = await import('./host-hardening-harness.js');
const SCRIPT = join(dirname(fileURLToPath(import.meta.url)), '..', 'scripts', 'host-hardening.sh');
buildNetImages();
const R = '24.04';

// docker stand-in: the default bridge is docker0, appcrane-apps names its bridge br-abc.
const FAKE_DOCKER = `cat > /usr/local/bin/docker <<'S'
#!/bin/sh
[ "$1 $2" = "network inspect" ] || exit 1
for a; do n=$a; done
[ -f /tmp/net-$n ] || { echo "Error: No such network: $n" >&2; exit 1; }
cat /tmp/net-$n
S
chmod 755 /usr/local/bin/docker
echo "6370c886f7d06f1a6403185a5b220be793c9606f70f99d1117cdd7769269f576 docker0" > /tmp/net-bridge
echo "abc101c04cff403b6f1365595fa0fb973d9bd047d14c5f3550a54fab8b8be766 br-abc" > /tmp/net-appcrane-apps`;

const SAVE = 'for t in iptables ip6tables; do $t-save -t filter | grep -v "^#" | sed "s/ \\[[0-9]*:[0-9]*\\]$//"; done';
const added = (out, name) => block(out, name).split('\n').filter((l) => l.startsWith('ufw '));
const proxyRules = (port) => [
  ...['docker0', 'br-abc', 'appcrane-egr0'].map((b) => `ufw allow in on ${b} to any port ${port} proto tcp comment 'appcrane-bridge'`),
  `ufw deny in on eth0 to any port ${port} proto tcp comment 'appcrane-ext'`,
];
const inputLines = (save) => save.split('\n').filter((l) => l.startsWith('-A APPCRANE-INPUT') && / --dport 5[0-9]{3} /.test(l) && !/ --dport 5001 /.test(l));
const proxyChain = (port) => [
  ...['docker0', 'br-+', 'appcrane-egr0'].map((i) => `-A APPCRANE-INPUT -i ${i} -p tcp -m tcp --dport ${port} -j ACCEPT`),
  `-A APPCRANE-INPUT -i eth0 -p tcp -m tcp --dport ${port} -m conntrack --ctstate NEW -j DROP`,
];

test('ufw: the egress proxy port is allowed on docker0, the appcrane-apps bridge and appcrane-egr0 (not created yet) ahead of every deny and denied on eth0; a second run adds and deletes nothing; a custom port replaces the old rules; state and log carry it', { skip: skipNet(R) }, () => {
  const out = runNet(R, `
    ${FAKE_DOCKER}
    ufw --force enable >/dev/null
    echo @@BEFORE; ufw show added
    hh
    echo @@ADDED1; ufw show added
    echo @@NUM1; ufw status numbered
    echo @@KERNEL; iptables-save -t filter | grep -- '-i appcrane-egr0' || true
    echo @@LINK; ip link show appcrane-egr0 2>&1 || true
    echo @@STATE1; grep '^proxy_port=' /var/lib/appcrane/host-network.state
    hh
    echo @@ADDED2; ufw show added
    printf "DATA_DIR=/opt/appcrane/data\\nAPPCRANE_EGRESS_PROXY_PORT='5104'\\n" > /opt/appcrane/.env
    hh
    echo @@ADDED3; ufw show added
    echo @@STATE3; grep '^proxy_port=' /var/lib/appcrane/host-network.state
  `);
  assert.deepEqual(exits(out), [0, 0, 0], out);
  const before = added(out, 'BEFORE');
  const a1 = added(out, 'ADDED1');
  for (const r of proxyRules('5003')) assert.ok(a1.includes(r), `missing: ${r}\n${a1.join('\n')}`);
  assert.equal(a1.filter((l) => / port 5003 /.test(l)).length, 4, 'nothing else on 5003');
  assert.ok(!a1.some((l) => /^ufw allow .* on eth0 /.test(l)), 'nothing allowed on the public interface');

  const n1 = block(out, 'NUM1');
  for (const fam of [false, true]) {
    const rules = n1.split('\n').filter((l) => /^\[ *\d+\]/.test(l) && /\(v6\)/.test(l) === fam);
    const firstDeny = rules.findIndex((l) => / (DENY|REJECT|LIMIT) IN /.test(l) && !/# appcrane-ext$/.test(l.trimEnd()));
    for (const b of ['docker0', 'br-abc', 'appcrane-egr0']) {
      const i = rules.findIndex((l) => new RegExp(`\\] 5003/tcp${fam ? ' \\(v6\\)' : ''} on ${b} +ALLOW IN .*# appcrane-bridge$`).test(l.trimEnd()));
      assert.ok(i >= 0, `${fam ? 'v6' : 'v4'}: no 5003 allow on ${b}\n${n1}`);
      if (firstDeny >= 0) assert.ok(i < firstDeny, `${fam ? 'v6' : 'v4'}: the 5003 allow on ${b} is behind a deny\n${n1}`);
    }
    assert.ok(rules.some((l) => new RegExp(`\\] 5003/tcp${fam ? ' \\(v6\\)' : ''} on eth0 +DENY IN .*# appcrane-ext$`).test(l.trimEnd())), n1);
  }
  assert.match(block(out, 'LINK'), /does not exist/, 'appcrane-egr0 was never created in this container');
  assert.match(block(out, 'KERNEL'), /^-A ufw-user-input -i appcrane-egr0 -p tcp -m tcp --dport 5003 -j ACCEPT$/m, 'ufw loaded the rule for an interface that does not exist yet');
  assert.equal(block(out, 'STATE1'), 'proxy_port=5003\n');
  assert.match(out, /ufw denies tcp 5001 5003 45432 .* on eth0 .*allows tcp 5001 on docker0 br-abc and the egress proxy's tcp 5003 on docker0 br-abc appcrane-egr0 ahead of every deny/);

  assert.deepEqual(added(out, 'ADDED2'), a1, 'a second run changes nothing');
  const second = out.split('@@ADDED1')[1].split('@@ADDED2')[0];
  assert.doesNotMatch(second, /no longer AppCrane's deleted|would not add/, 'a second run deletes nothing');

  const a3 = added(out, 'ADDED3');
  for (const r of proxyRules('5104')) assert.ok(a3.includes(r), `missing: ${r}\n${a3.join('\n')}`);
  assert.ok(!a3.some((l) => / port 5003 /.test(l)), 'the old proxy port rules are deleted');
  assert.deepEqual(a3.filter((l) => !/ port 5104 /.test(l)), a1.filter((l) => !/ port 5003 /.test(l)), 'every other rule kept');
  assert.equal(before.length, 0);
  assert.equal(block(out, 'STATE3'), 'proxy_port=5104\n');
});

test('no ufw: APPCRANE-INPUT accepts the proxy port from docker0, br-+ and appcrane-egr0 and drops new connections to it on eth0 (both families); a custom port is honoured; an unusable value falls back to 5003 with a warning; the boot script re-applies it from state, and a state without proxy_port still applies the rest', { skip: skipNet(R) }, () => {
  const bad = ['22', '80', '1023', '0', '70000', 'abc', '5003x'];
  const out = runNet(R, `
    hh
    echo @@DEF; ${SAVE}
    echo @@DEFSTATE; grep '^proxy_port=' /var/lib/appcrane/host-network.state
    hh
    echo @@DEF2; ${SAVE}
    printf "DATA_DIR=/opt/appcrane/data\\nAPPCRANE_EGRESS_PROXY_PORT=\\"5104\\"\\n" > /opt/appcrane/.env
    hh
    echo @@CUSTOM; ${SAVE}
    for t in iptables ip6tables; do $t -P INPUT ACCEPT; $t -F; $t -X; done
    /usr/local/sbin/appcrane-host-network.sh >/dev/null 2>&1; echo "@@BOOT $?"
    echo @@BOOTED; ${SAVE}
    sed -i '/^proxy_port=/d' /var/lib/appcrane/host-network.state
    for t in iptables ip6tables; do $t -P INPUT ACCEPT; $t -F; $t -X; done
    /usr/local/sbin/appcrane-host-network.sh >/dev/null 2>&1; echo "@@OLDBOOT $?"
    echo @@OLDSTATE; iptables -S APPCRANE-INPUT
    for v in ${bad.join(' ')}; do
      printf "DATA_DIR=/opt/appcrane/data\\nAPPCRANE_EGRESS_PROXY_PORT=$v\\n" > /opt/appcrane/.env
      hh
      echo "@@BAD$v"; iptables -S APPCRANE-INPUT; grep '^proxy_port=' /var/lib/appcrane/host-network.state
    done
  `);
  assert.deepEqual(exits(out), [0, 0, 0, ...bad.map(() => 0)], out);
  for (const fam of block(out, 'DEF').split('*filter').slice(1)) assert.deepEqual(inputLines(fam), proxyChain('5003'), fam);
  assert.equal(block(out, 'DEF').split('*filter').length, 3, 'both families');
  assert.equal(block(out, 'DEFSTATE'), 'proxy_port=5003\n');
  assert.equal(block(out, 'DEF2'), block(out, 'DEF'), 'a second run yields the same tables');
  assert.match(out, /APPCRANE-INPUT drops new tcp 5001 5003 45432 .* on eth0 .*accepts tcp 5001 from the container bridges and the egress proxy's tcp 5003 from them and appcrane-egr0/);

  const custom = block(out, 'CUSTOM');
  for (const fam of custom.split('*filter').slice(1)) assert.deepEqual(inputLines(fam), proxyChain('5104'), fam);
  assert.match(out, /^@@BOOT 0$/m);
  assert.equal(block(out, 'BOOTED'), custom, 'the boot script re-applies the proxy port from state');

  assert.match(out, /^@@OLDBOOT 0$/m);
  const old = block(out, 'OLDSTATE');
  assert.deepEqual(inputLines(old), [], 'a state written before proxy_port existed adds no proxy rules');
  assert.match(old, /^-A APPCRANE-INPUT -i eth0 -p tcp -m tcp --dport 5001 -m conntrack --ctstate NEW -j DROP$/m, 'and still applies the rest');

  for (const v of bad) {
    const b = block(out, `BAD${v}`);
    assert.deepEqual(inputLines(b), proxyChain('5003'), `APPCRANE_EGRESS_PROXY_PORT=${v}: ${b}`);
    assert.match(b, /^proxy_port=5003$/m);
    assert.doesNotMatch(b, new RegExp(`--dport ${v} `), `${v} never reaches a rule`);
    assert.ok(out.includes(`APPCRANE_EGRESS_PROXY_PORT=${v} in /opt/appcrane/.env is below 1024, above 65535 or a port the baseline accepts — 5003 used for the egress proxy rules`), v);
  }
});

test('ufw packets: with default deny incoming, a container on the appcrane-apps bridge cannot reach the egress proxy before Apply; after Apply it can, and so can one on an appcrane-egr0 created after Apply, while the proxy port stays closed from the public interface', { skip: skipNet(R) }, () => {
  const id = randomBytes(4).toString('hex');
  const net = `appcrane-test-hne-${id}`;
  const box = `appcrane-test-hne-box-${id}`;
  const dk = (...a) => execFileSync('docker', a, { encoding: 'utf8', timeout: 60000, stdio: ['ignore', 'pipe', 'pipe'] });
  const probe = (ns, ip) => dk('exec', box, 'bash', '-c', `ip netns exec ${ns} nc -z -w 2 ${ip} 5003 && echo open || echo closed`);
  const fromExt = () => dk('run', '--rm', '--network', net, netImages[R], 'bash', '-c', `nc -z -w 2 ${box} 5003 && echo open || echo closed`);
  const veth = (ns, br, addr, gw) => `ip netns add ${ns} && ip link add v-${ns} type veth peer name c-${ns} && ip link set c-${ns} netns ${ns}
      ip link set v-${ns} master ${br} && ip link set v-${ns} up
      ip netns exec ${ns} ip addr add ${addr}/24 dev c-${ns} && ip netns exec ${ns} ip link set c-${ns} up && ip netns exec ${ns} ip route add default via ${gw}`;
  try {
    dk('network', 'create', net);
    dk('run', '-d', '--privileged', '--network', net, '--name', box, '-v', `${SCRIPT}:/src/host-hardening.sh:ro`, netImages[R], 'bash', '-c',
      'mkdir -p /opt/appcrane/scripts /opt/appcrane/data && cp /src/host-hardening.sh /opt/appcrane/scripts/ && printf "DATA_DIR=/opt/appcrane/data\\n" > /opt/appcrane/.env; nc -lk 0.0.0.0 5003 >/dev/null 2>&1 & sleep 300');
    dk('exec', box, 'bash', '-c', `${FAKE_DOCKER}
      ip link add br-abc type bridge && ip addr add 172.30.0.1/24 dev br-abc && ip link set br-abc up
      ${veth('c1', 'br-abc', '172.30.0.2', '172.30.0.1')}
      ufw --force enable >/dev/null`);
    assert.equal(probe('c1', '172.30.0.1'), 'closed\n', 'reproduced: default deny incoming drops the proxy port from the app bridge');
    const log = dk('exec', '-e', 'APPCRANE_RESERVE_MIN_FREE_GB=100000', box, 'bash', '-c', 'bash /opt/appcrane/scripts/host-hardening.sh 2>&1; echo "@@EXIT $?"');
    assert.deepEqual(exits(log), [0], log);
    assert.equal(probe('c1', '172.30.0.1'), 'open\n', 'observe: a container on appcrane-apps reaches the proxy');
    dk('exec', box, 'bash', '-c', `ip link add appcrane-egr0 type bridge && ip addr add 10.118.0.1/24 dev appcrane-egr0 && ip link set appcrane-egr0 up
      ${veth('c2', 'appcrane-egr0', '10.118.0.2', '10.118.0.1')}`);
    assert.equal(probe('c2', '10.118.0.1'), 'open\n', 'enforce: a container on appcrane-egr0, created after Apply, reaches the proxy');
    assert.equal(probe('c1', '10.118.0.1'), 'open\n', 'observe: the app bridge reaches the proxy at the egress gateway address');
    assert.equal(fromExt(), 'closed\n', 'the proxy port stays closed from the public interface');
  } finally {
    try { dk('rm', '-f', box); } catch (_) { /* not created */ }
    try { dk('network', 'rm', net); } catch (_) { /* not created */ }
  }
});
