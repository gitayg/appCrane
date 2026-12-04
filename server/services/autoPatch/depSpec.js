// Where would npm fetch a package.json dependency spec from? The npm helper
// sees package.json and package-lock.json alone and can reach only
// registry.npmjs.org, so anything but a registry spec is refused up front.
//
// An allowlist, not a list of the forms to refuse: a spec is 'registry' only
// when it is a semver range or a dist-tag (neither can contain ':', '/' or
// '#': the range tokens do not allow them and a tag must survive URL encoding
// unchanged) or an npm: alias of one. Everything else is 'local' (file:, link:, a
// path) or 'remote' (git, hosted shorthands like user/repo, tarball URLs, a
// .tgz path, any other protocol). Checked against npm's own npm-package-arg in
// test/auto-patch-dep-spec.test.js.

const LOCAL = /^(?:file:|link:|portal:|workspace:|\.{1,2}(?:\/|$)|\/|~\/|[A-Za-z]:[\\/])/;
const TARBALL = /\.(?:tgz|tar\.gz|tar)$/i;
const NAME = /^(?:@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*$/i;

// One whitespace-separated token of a semver range: an operator, "||", the
// "-" of a hyphen range, or an optionally prefixed (partial) version. A
// dist-tag is one token npm accepts unencoded in a URL; npm-package-arg
// refuses any other tag.
const RANGE_TOKEN = /^(?:\|\||-|[<>]=?|=|\^|~|[<>=^~]*v?[0-9xX*]+(?:\.[0-9xX*]+){0,2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$/;

function registryRangeOrTag(spec) {
  // A tarball name is a valid tag, but npm reads it as a file.
  if (TARBALL.test(spec)) return false;
  const tokens = spec.split(/\s+/).filter(Boolean);
  if (tokens.length <= 1 && encodeURIComponent(spec) === spec) return true;
  return tokens.length > 0 && tokens.every((t) => RANGE_TOKEN.test(t));
}

/** 'registry' | 'local' | 'remote' */
export function classifySpec(raw) {
  const spec = String(raw ?? '').trim();
  if (LOCAL.test(spec) || (TARBALL.test(spec) && !/[:/]/.test(spec))) return 'local';
  if (spec.startsWith('npm:')) {
    const rest = spec.slice(4);
    const at = rest.lastIndexOf('@');
    const [name, range] = at > 0 ? [rest.slice(0, at), rest.slice(at + 1)] : [rest, ''];
    return NAME.test(name) && registryRangeOrTag(range) ? 'registry' : 'remote';
  }
  return registryRangeOrTag(spec) ? 'registry' : 'remote';
}

export const PLAIN_VERSION = /^v?[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
