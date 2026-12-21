import { DOMParser } from '@xmldom/xmldom';

// Checks a SAMLResponse before @node-saml/node-saml sees it. Version 5.2.0 only
// logs a warning, and still accepts the response, when (1) the Response's
// Destination is not our ACS URL, (2) a SubjectConfirmationData Recipient is not
// our ACS URL, or (3) the signature or a digest uses SHA-1. Each of those is
// refused here, together with shapes this server never accepts:
// - a DOCTYPE anywhere (no DTD, no entities, internal or external);
// - an EncryptedAssertion: buildSaml() configures no decryption key, so the
//   library cannot read one; refusing it here keeps that the only outcome;
// - more than one Assertion, the usual material of signature-wrapping attacks.
//
// A refusal throws an Error carrying popupCode 'failed' (the generic
// /login?saml_error=failed) and auditReason 'response_refused'; the message,
// which names the check, goes to the server log and the audit row only.

// express.urlencoded() keeps its default 100 kB body limit (server/index.js), so
// no SAMLResponse that reaches the callback decodes to more than this.
export const MAX_SAML_XML_BYTES = 100 * 1024;

const NS_PROTOCOL = 'urn:oasis:names:tc:SAML:2.0:protocol';
const NS_DSIG = 'http://www.w3.org/2000/09/xmldsig#';

// SHA-2 only. SHA-1 (rsa-sha1, dsa-sha1, hmac-sha1, ecdsa-sha1, xmldsig#sha1),
// MD5 and anything unknown are refused.
const SIGNATURE_ALGORITHMS = new Set([
  'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
  'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384',
  'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512',
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256',
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384',
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512',
]);
const DIGEST_ALGORITHMS = new Set([
  'http://www.w3.org/2001/04/xmlenc#sha256',
  'http://www.w3.org/2001/04/xmldsig-more#sha384',
  'http://www.w3.org/2001/04/xmlenc#sha512',
]);

function refuse(why) {
  return Object.assign(new Error(`SAML response refused: ${why}`), { popupCode: 'failed', auditReason: 'response_refused' });
}

const byLocalName = (doc, name) => Array.from(doc.getElementsByTagNameNS('*', name));

/**
 * Throws (see refuse()) unless `samlResponse`, the base64 form field, is a
 * response this server may hand to the library. `acsUrl` is our exact ACS URL.
 * A missing or non-string field is left to the library, which rejects it.
 */
export function precheckSamlResponse(samlResponse, acsUrl) {
  if (typeof samlResponse !== 'string') return;
  if (samlResponse.length > Math.ceil(MAX_SAML_XML_BYTES / 3) * 4 + 1024) throw refuse('too large');
  const xml = Buffer.from(samlResponse, 'base64').toString('utf8');
  if (Buffer.byteLength(xml) > MAX_SAML_XML_BYTES) throw refuse('too large');
  // Before any parsing: a DTD is what declares entities, so with none there is
  // nothing to expand or fetch. Case-insensitive, and anywhere in the text.
  if (/<!DOCTYPE/i.test(xml)) throw refuse('DOCTYPE present');
  if (/<!ENTITY/i.test(xml)) throw refuse('entity declaration present');

  let doc;
  try {
    doc = new DOMParser({
      errorHandler: {
        // xmldom 0.8 reports an unclosed tag only as a warning and repairs the
        // tree; a real IdP response produces none, so any is a refusal.
        warning: (m) => { throw new Error(String(m)); },
        error: (m) => { throw new Error(String(m)); },
        fatalError: (m) => { throw new Error(String(m)); },
      },
    }).parseFromString(xml, 'text/xml');
  } catch {
    throw refuse('not well-formed XML');
  }
  const root = doc?.documentElement;
  if (!root || root.localName !== 'Response' || root.namespaceURI !== NS_PROTOCOL) throw refuse('not a SAML 2.0 Response');

  // A signed response sent by HTTP-POST must carry Destination (SAML Bindings 3.5.5.2).
  const destination = root.getAttribute('Destination');
  if (destination !== acsUrl) throw refuse(destination ? 'Destination does not match the ACS URL' : 'Destination missing');

  if (byLocalName(doc, 'EncryptedAssertion').length) throw refuse('encrypted assertions are not supported');
  const assertions = byLocalName(doc, 'Assertion');
  if (assertions.length > 1) throw refuse('more than one Assertion');

  // Bearer confirmation must name the recipient (SAML Profiles 4.1.4.2).
  for (const scd of byLocalName(doc, 'SubjectConfirmationData')) {
    const recipient = scd.getAttribute('Recipient');
    if (recipient !== acsUrl) throw refuse(recipient ? 'Recipient does not match the ACS URL' : 'Recipient missing');
  }

  for (const el of Array.from(doc.getElementsByTagNameNS(NS_DSIG, 'SignatureMethod'))) {
    if (!SIGNATURE_ALGORITHMS.has(el.getAttribute('Algorithm'))) throw refuse(`signature algorithm not allowed: ${String(el.getAttribute('Algorithm')).slice(0, 100)}`);
  }
  for (const el of Array.from(doc.getElementsByTagNameNS(NS_DSIG, 'DigestMethod'))) {
    if (!DIGEST_ALGORITHMS.has(el.getAttribute('Algorithm'))) throw refuse(`digest algorithm not allowed: ${String(el.getAttribute('Algorithm')).slice(0, 100)}`);
  }
}
