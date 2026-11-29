// Which private addresses the proxy may dial for a helper container in
// observe. Observe must not break what the container reaches on its own
// direct route (an internal git server or npm mirror on 10.x / 192.168.x:
// measured, every proxied request to one was refused). But the proxy dials
// from the host, so it would also reach what only the host can: loopback,
// link-local (cloud metadata), the host's own addresses, and every Docker
// network (managed databases on the default bridge, the apps, the egress
// network). Those stay refused. Docker's subnets are read from Docker and
// cached briefly; when Docker cannot be read, every private address is
// refused. Enforce and the apps' own egress keep refusing all of them.

import os from 'os';
import net from 'net';
import { execFile } from 'child_process';
import { isBlockedAddress } from '../remoteFetch.js';

const CACHE_MS = 30_000;
const FAIL_CACHE_MS = 5_000;

const PRIVATE = new net.BlockList();
PRIVATE.addSubnet('10.0.0.0', 8, 'ipv4');
PRIVATE.addSubnet('172.16.0.0', 12, 'ipv4');
PRIVATE.addSubnet('192.168.0.0', 16, 'ipv4');
PRIVATE.addSubnet('100.64.0.0', 10, 'ipv4');
PRIVATE.addSubnet('fc00::', 7, 'ipv6');

const defaultDocker = (args) => new Promise((res, rej) => {
  execFile('docker', args, { timeout: 10_000, maxBuffer: 1024 * 1024 }, (err, stdout) => (err ? rej(err) : res(String(stdout))));
});
let docker = defaultDocker;
let interfaces = () => os.networkInterfaces();
/** Test seam: { docker(args) -> stdout, interfaces() -> os.networkInterfaces() shape }. */
export function _setObserveAddressSourcesForTests(s = {}) {
  docker = s.docker || defaultDocker;
  interfaces = s.interfaces || (() => os.networkInterfaces());
  cache = null;
}

let cache = null; // { at, subnets: BlockList|null }

async function dockerSubnets() {
  const ids = (await docker(['network', 'ls', '-q', '--no-trunc'])).split('\n').map((s) => s.trim()).filter(Boolean);
  if (!ids.length) throw new Error('docker lists no networks');
  const out = await docker(['network', 'inspect', '--format', '{{range .IPAM.Config}}{{.Subnet}} {{end}}', ...ids]);
  const list = new net.BlockList();
  for (const cidr of out.split(/\s+/).filter(Boolean)) {
    const [addr, bits] = cidr.split('/');
    const type = net.isIP(addr) === 6 ? 'ipv6' : 'ipv4';
    list.addSubnet(addr, Number(bits), type);
  }
  return list;
}

async function subnets() {
  if (cache && Date.now() - cache.at < (cache.subnets ? CACHE_MS : FAIL_CACHE_MS)) return cache.subnets;
  const s = await dockerSubnets().catch(() => null);
  cache = { at: Date.now(), subnets: s };
  return s;
}

function hostAddresses() {
  const out = new Set();
  for (const list of Object.values(interfaces() || {})) for (const a of list || []) out.add(String(a.address).split('%')[0].toLowerCase());
  return out;
}

/** isBlocked(address) for a helper in observe: true for anything the container could not reach itself. */
export async function observeAddressGuard() {
  const docker = await subnets();
  const own = hostAddresses();
  return (address) => {
    if (!isBlockedAddress(address)) return false;
    const type = net.isIP(address) === 6 ? 'ipv6' : 'ipv4';
    if (!net.isIP(address) || !PRIVATE.check(address, type)) return true;
    if (own.has(address.toLowerCase())) return true;
    return !docker || docker.check(address, type);
  };
}
