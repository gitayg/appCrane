// Secrets out of a piece of an app's output (a log line, a stack, a job's last
// lines), keeping its lines and file paths: a stack without them says nothing.
// eventScrub.js scrubText is for one-line platform summaries; it joins lines,
// shortens paths and stops at 300 characters.

import { scrub } from './clientErrors.js';
import { stripUrlCredentials } from './gitCredentialScrub.js';

export function scrubOutput(value) {
  if (value == null) return '';
  return scrub(stripUrlCredentials(String(value))
    // postgres://user:password@host and the like, which the http-only rule above leaves.
    .replace(/\b([a-z][a-z0-9+.-]{1,20}:\/\/)[^\s/@:]{0,200}:[^\s/@]{1,300}@/gi, '$1[redacted]@')
    .replace(/\b(gh[pousr]_|github_pat_|sk-ant-|sk-|xox[abpr]-)[A-Za-z0-9_-]+/g, '$1[redacted]')
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, '[redacted]')
    .replace(/\b(basic)\s+[A-Za-z0-9+/=]{8,}/gi, '$1 [redacted]'));
}
