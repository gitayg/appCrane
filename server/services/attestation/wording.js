// What the attestation report says about itself. It records measurements of
// this install; it never claims a control is met, so the words below must not
// appear anywhere in it. test/attestation-report.test.js pins this list and
// checks the JSON and the printable HTML against it.

export const KIND = 'appcrane-attestation-report';
export const FORMAT_VERSION = 1;

export const FORBIDDEN_WORDS = Object.freeze(['compliant', 'compliance', 'certified', 'certifies', 'attested by', 'attests', 'guarantee']);

export const STATUSES = Object.freeze(['ok', 'attention', 'info', 'not_measured']);

export const STATUS_LABELS = Object.freeze({
  ok: 'OK',
  attention: 'Needs attention',
  info: 'For information',
  not_measured: 'Not measured',
});

export const statement = (iso) => `This install's configuration as measured at ${iso}.`;

export const DISCLAIMER = 'This report is evidence for your own audit. It records what this AppCrane install measured about its own '
  + 'configuration at one moment. It is not an audit opinion, and it does not state that any control is designed or operating '
  + 'effectively: your auditor decides that. Control references name the controls an item is evidence for, not controls that are met. '
  + 'Items marked "customer responsibility" are outside what AppCrane can measure and were not checked.';
