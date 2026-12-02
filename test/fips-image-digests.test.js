import { test } from 'node:test';
import assert from 'node:assert/strict';
import { FIPS_IMAGE_TAGS, FIPS_IMAGE_ENGINES } from '../server/services/fipsImages.js';

// A tag can be pushed again; a digest cannot change. FIPS servers pull the
// images fips-images.yml built, pinned by digest from that run.
test('every default FIPS image is pinned by digest', () => {
  for (const engine of FIPS_IMAGE_ENGINES) {
    assert.match(FIPS_IMAGE_TAGS[engine], /^[0-9a-z.-]+-openssl3\.5\.9@sha256:[0-9a-f]{64}$/, engine);
  }
});
