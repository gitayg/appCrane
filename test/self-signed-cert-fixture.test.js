import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import tls from 'node:tls';
import { selfSignedCert } from './fixtures/selfSignedCert.js';

// The test-only certificate builder that replaced `openssl req -x509` in the
// TLS and SAML tests. Checked back through node's own X.509 parser and a real
// TLS handshake, which a hand encoder cannot fake.

test('the certificate parses with the subject, SANs, CA flag and validity asked for, and signs itself', () => {
  const c = selfSignedCert({ cn: 'api.upstream.t.test', dnsNames: ['api.upstream.t.test', 'evil.t.test'], ips: ['127.0.0.1'] });
  const x = new crypto.X509Certificate(c.certPem);
  assert.equal(x.subject, 'CN=api.upstream.t.test');
  assert.equal(x.issuer, 'CN=api.upstream.t.test');
  assert.equal(x.subjectAltName, 'DNS:api.upstream.t.test, DNS:evil.t.test, IP Address:127.0.0.1');
  assert.equal(x.ca, true);
  assert.equal(x.verify(x.publicKey), true);
  assert.equal(x.checkPrivateKey(crypto.createPrivateKey(c.keyPem)), true);
  assert.equal(x.publicKey.asymmetricKeyType, 'rsa');
  assert.equal(x.publicKey.asymmetricKeyDetails.modulusLength, 2048);
  assert.ok(new Date(x.validFrom) < new Date() && new Date(x.validTo) > new Date());
  assert.match(c.keyPem, /^-----BEGIN PRIVATE KEY-----\n/);
  assert.equal(new crypto.X509Certificate(selfSignedCert({ cn: 'idp.example.test' }).certPem).subjectAltName, undefined);
});

async function handshake(cert, servername, ca) {
  const srv = tls.createServer({ key: cert.keyPem, cert: cert.certPem }, (s) => { s.on('error', () => {}); s.end('ok'); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try {
    return await new Promise((resolve) => {
      const s = tls.connect({ port: srv.address().port, host: '127.0.0.1', servername, ca }, () => { s.destroy(); resolve('authorized'); });
      s.on('error', (e) => resolve(e.code));
    });
  } finally {
    srv.close();
  }
}

test('a client that trusts it as its CA completes a verified handshake for a SAN name, and refuses other names and other CAs', async () => {
  const c = selfSignedCert({ cn: 'localhost', dnsNames: ['localhost'] });
  assert.equal(await handshake(c, 'localhost', c.certPem), 'authorized');
  assert.equal(await handshake(c, 'other.t.test', c.certPem), 'ERR_TLS_CERT_ALTNAME_INVALID');
  const unrelated = selfSignedCert({ cn: 'unrelated-ca' });
  assert.notEqual(await handshake(c, 'localhost', unrelated.certPem), 'authorized');
});
