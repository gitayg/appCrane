import { test } from 'node:test';
import assert from 'node:assert/strict';
import { redirectUriMatches } from '../server/services/oauthPolicy.js';

// redirectUriMatches (services/oauthPolicy.js): exact, except a registered http
// loopback URI may come back on any port (RFC 8252 section 7.3). The HTTP flow
// is covered in mcp-oauth.test.js and oauth-cimd.test.js.

test('loopback redirects match on any port, for 127.0.0.1, [::1] and localhost, with or without a registered port', () => {
  const ok = [
    ['http://127.0.0.1/callback', 'http://127.0.0.1:54321/callback'],
    ['http://127.0.0.1:53682/callback', 'http://127.0.0.1:1/callback'],
    ['http://[::1]/cb', 'http://[::1]:61023/cb'],
    ['http://localhost/callback', 'http://localhost:65535/callback'],
    ['http://localhost:3118/callback?x=1', 'http://localhost:49152/callback?x=1'],
    ['http://127.0.0.1:5000/callback', 'http://127.0.0.1/callback'],
    ['https://claude.ai/api/mcp/auth_callback', 'https://claude.ai/api/mcp/auth_callback'],
  ];
  for (const [reg, req] of ok) assert.equal(redirectUriMatches(reg, req), true, `${reg} <- ${req}`);
});

test('only the port is ignored, only for http loopback, and only for the canonical spelling', () => {
  const reg = 'http://127.0.0.1/callback';
  const no = [
    [reg, 'http://127.0.0.1:5/other'], [reg, 'http://127.0.0.1:5/callback/'], [reg, 'http://127.0.0.1:5/Callback'],
    [reg, 'http://127.0.0.1:5/callback?a=1'], [reg, 'http://127.0.0.1:5/callback#f'], [reg, 'https://127.0.0.1:5/callback'],
    [reg, 'http://localhost:5/callback'], [reg, 'http://[::1]:5/callback'], [reg, 'http://127.0.0.2:5/callback'],
    [reg, 'http://127.0.0.1.evil.test:5/callback'], [reg, 'http://127.0.0.1:5@evil.test/callback'], [reg, 'http://u@127.0.0.1:5/callback'],
    [reg, 'http://u:p@127.0.0.1:5/callback'], [reg, 'http://127.0.0.1.:5/callback'], [reg, 'http://0x7f.0.0.1:5/callback'],
    [reg, 'http://2130706433:5/callback'], [reg, 'http://127.1:5/callback'], [reg, 'HTTP://127.0.0.1:5/callback'],
    [reg, 'http://127.0.0.1:05/callback'], [reg, 'http://127.0.0.1:0/callback'], [reg, 'http://127.0.0.1:/callback'],
    [reg, 'http://127.0.0.1:65536/callback'], [reg, 'http://127.0.0.1:80/callback'], [reg, 'http://127.0.0.1:5/%63allback'],
    [reg, 'http://127.0.0.1:5/x/../callback'], [reg, 'http://127.0.0.1:5\\@evil.test/callback'], [reg, ' http://127.0.0.1:5/callback'],
    [reg, 'http://127.0.0.1:5/callback '], [reg, 'http:127.0.0.1:5/callback'], [reg, 'http:/127.0.0.1:5/callback'],
    ['http://[::1]/cb', 'http://[0:0:0:0:0:0:0:1]:5/cb'], ['http://[::1]/cb', 'http://[::ffff:127.0.0.1]:5/cb'],
    ['http://[::1]/cb', 'http://[::1%251]:5/cb'], ['http://localhost/cb', 'http://LOCALHOST:5/cb'],
    ['http://localhost/cb', 'http://localhost.:5/cb'], ['http://localhost/cb', 'http://localhost.evil.test:5/cb'],
    ['http://LOCALHOST/cb', 'http://localhost:5/cb'], ['http://127.0.0.1:5000', 'http://127.0.0.1:6000/'],
    ['https://127.0.0.1/cb', 'https://127.0.0.1:5/cb'], ['https://claude.ai/cb', 'https://claude.ai:444/cb'],
    ['https://claude.example:8443/cb', 'https://claude.example/cb'], ['http://evil.test/cb', 'http://evil.test:5/cb'],
    [reg, undefined], [undefined, reg], [reg, ''], ['', ''],
  ];
  for (const [r, q] of no) assert.equal(redirectUriMatches(r, q), false, `${r} <- ${q}`);
});
