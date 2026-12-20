// Preloaded with --import into a real AppCrane process by tests that exercise
// licensed features (embedding since v2.190.0, sign-in through an outside
// identity provider since v2.189.0, backups since v2.187.0): the same
// _setLicensedForTests hook the in-process tests use, so the server behaves as
// a licensed one. Never an
// environment variable: a variable would be a bypass a production box could set.
import { _setLicensedForTests } from '../../server/pro/index.js';

_setLicensedForTests(true);
