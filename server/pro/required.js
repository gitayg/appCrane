import { AppError } from '../utils/errors.js';

// The one 402 every Pro gate answers with: the registry's requirePro and the
// fail-closed stubs in ./stubs/ (which cannot import the registry: it imports them).

export const CONTACT_URL = 'https://appcrane.dev/contact.html';

/** `detail` (optional) says what was refused, ahead of the standard sentence. */
export function proRequiredError(feature, detail = null) {
  return new AppError(`${detail ? `${detail} ` : ''}${feature} needs AppCrane Pro: the Pro package with this feature installed and a licence that includes it. To request a licence key: ${CONTACT_URL}`, 402, 'PRO_REQUIRED');
}
