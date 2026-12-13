import { test } from 'node:test';
import assert from 'node:assert/strict';
import { pinnedFetch } from '../server/services/autoPatch/pinnedFetch.js';
import { currentDigest, UnsupportedRegistry } from '../server/services/autoPatch/runtimeRegistry.js';
import { makeGuardedLookup } from '../server/services/remoteFetch.js';

test('pinnedFetch refuses to connect when the name resolves to a private address at connect time', async () => {
  const lookup = makeGuardedLookup({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] });
  await assert.rejects(pinnedFetch('https://registry.example.com/v2/', { method: 'HEAD', lookup }), (e) => e.code === 'EBLOCKEDADDRESS');
});

test('pinnedFetch refuses a private IP literal', async () => {
  await assert.rejects(pinnedFetch('https://169.254.169.254/v2/'), (e) => e.code === 'EBLOCKEDADDRESS');
});

test('a registry that rebinds to a private address after the pre-check is refused, not retried', async () => {
  const publicLookup = async () => [{ address: '93.184.216.34', family: 4 }];
  const rebinding = async () => { throw Object.assign(new Error('reg.example.com resolves to 127.0.0.1, a private, loopback or link-local address'), { code: 'EBLOCKEDADDRESS' }); };
  await assert.rejects(currentDigest('reg.example.com/acme/app:1', rebinding, { lookup: publicLookup }), (e) => e instanceof UnsupportedRegistry && /own network/.test(e.message));
});
