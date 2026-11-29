// TEST-ONLY. A self-signed RSA certificate built with node:crypto, so the tests
// that need a TLS server or a SAML signing certificate do not shell out to the
// `openssl` binary (which a FIPS host or a minimal CI image may not have, or may
// refuse to run in non-approved mode). Never used by server code.
//
// It reproduces what the tests used to get from
//   openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=<cn> [-addext subjectAltName=...]
// a v3 self-signed certificate, sha256WithRSAEncryption, with basicConstraints
// CA:TRUE (critical), subject and authority key identifiers, and the
// subjectAltName when one is given, so it can be both the server certificate
// and the CA a client trusts. Key: PKCS#8 PEM. Names in tests must be
// non-routable (*.test, *.invalid, localhost, 127.0.0.1).
import crypto from 'node:crypto';
import { isIP } from 'node:net';

function len(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const tlv = (tag, body) => {
  const b = Array.isArray(body) ? Buffer.concat(body) : body;
  return Buffer.concat([Buffer.from([tag]), len(b.length), b]);
};
const seq = (...items) => tlv(0x30, items);
const set = (...items) => tlv(0x31, items);
const octets = (b) => tlv(0x04, b);
const bitString = (b) => tlv(0x03, Buffer.concat([Buffer.from([0]), b]));
const explicit = (n, body) => tlv(0xa0 | n, body);
const NULL = Buffer.from([0x05, 0x00]);

function integer(buf) {
  let b = buf;
  while (b.length > 1 && b[0] === 0 && !(b[1] & 0x80)) b = b.subarray(1);
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  return tlv(0x02, b);
}

function oid(dotted) {
  const [a, b, ...rest] = dotted.split('.').map(Number);
  const out = [40 * a + b];
  for (const n of rest) {
    const chunk = [n & 0x7f];
    for (let v = n >> 7; v > 0; v >>= 7) chunk.unshift(0x80 | (v & 0x7f));
    out.push(...chunk);
  }
  return tlv(0x06, Buffer.from(out));
}

function time(d) {
  const iso = d.toISOString().replace(/[-:T]/g, '').slice(0, 14);
  return d.getUTCFullYear() < 2050 ? tlv(0x17, Buffer.from(`${iso.slice(2)}Z`)) : tlv(0x18, Buffer.from(`${iso}Z`));
}

function ipBytes(ip) {
  if (isIP(ip) === 4) return Buffer.from(ip.split('.').map(Number));
  throw new Error(`selfSignedCert: only IPv4 SANs are supported, got ${ip}`);
}

const name = (cn) => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(cn, 'utf8')))));
const ext = (id, critical, value) => seq(oid(id), ...(critical ? [tlv(0x01, Buffer.from([0xff]))] : []), octets(value));

/**
 * { keyPem, certPem } for a fresh RSA-2048 self-signed certificate.
 * `dnsNames` and `ips` become the subjectAltName; none means no SAN extension.
 */
export function selfSignedCert({ cn, dnsNames = [], ips = [], days = 30 } = {}) {
  if (!cn) throw new Error('selfSignedCert: cn is required');
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const keyId = crypto.createHash('sha256').update(spki).digest().subarray(0, 20);
  const serial = crypto.randomBytes(16);
  serial[0] &= 0x7f;
  const now = Date.now();
  const exts = [
    ext('2.5.29.14', false, octets(keyId)),
    ext('2.5.29.35', false, seq(tlv(0x80, keyId))),
    ext('2.5.29.19', true, seq(tlv(0x01, Buffer.from([0xff])))),
  ];
  const sans = [...dnsNames.map((d) => tlv(0x82, Buffer.from(d, 'ascii'))), ...ips.map((ip) => tlv(0x87, ipBytes(ip)))];
  if (sans.length) exts.push(ext('2.5.29.17', false, seq(...sans)));
  const sigAlg = seq(oid('1.2.840.113549.1.1.11'), NULL);
  const tbs = seq(
    explicit(0, integer(Buffer.from([2]))),
    integer(serial),
    sigAlg,
    name(cn),
    seq(time(new Date(now - 60 * 60 * 1000)), time(new Date(now + days * 24 * 60 * 60 * 1000))),
    name(cn),
    spki,
    explicit(3, seq(...exts)),
  );
  const signature = crypto.sign('sha256', tbs, privateKey);
  const der = seq(tbs, sigAlg, bitString(signature));
  return {
    keyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    certPem: `-----BEGIN CERTIFICATE-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`,
  };
}
