// An app never names AppCrane's own images.
//
// Every image on the host shares one Docker daemon, and a `FROM` or a
// `COPY --from` that finds no registry copy quietly uses the local one. An app
// whose Dockerfile named another app's built image would read that app's code
// and whatever its build left in it. So a reference to an image AppCrane
// builds, or to a local image by id, is refused wherever an app supplies one:
// its Dockerfile, its base image's ONBUILD steps, its image_ref and its
// nixpacks file. docker.js also gives the tags it builds an unguessable part.

const OWN_IMAGE = /^appcrane(?:[-_./]|$)/;
// Docker takes any unambiguous prefix of an image id, however short.
const LOCAL_ID = /^(?:sha256:)?[0-9a-f]+$/i;
// Build arguments that get a value although the Dockerfile gives them none:
// AppCrane's own (docker.js buildImage), BuildKit's and the proxy ones.
const SUPPLIED_ARG = /^(?:APP_BASE_PATH|PUBLIC_URL|VITE_BASE_PATH|(?:BUILD|TARGET)(?:PLATFORM|OS|ARCH|VARIANT)|TARGETSTAGE|(?:HTTPS?|FTP|NO|ALL)_PROXY|(?:https?|ftp|no|all)_proxy|SOURCE_DATE_EPOCH|BUILDKIT_\w+)$/;

/** Why an app may not use this image reference, or null. */
export function foreignImageReason(ref) {
  const r = String(ref ?? '').trim().toLowerCase();
  if (LOCAL_ID.test(r)) return `"${ref}" is an image id on this server; name the image by its repository`;
  const name = r.replace(/^(?:(?:index\.|registry-1\.)?docker\.io\/)?(?:library\/)?/, '');
  if (OWN_IMAGE.test(name)) return `"${ref}" is the name of an image AppCrane builds for an app; an app cannot build on it or copy from it`;
  return null;
}

const NAME = '[A-Za-z_][A-Za-z0-9_]*';
const unquote = (s) => s.replace(/["']/g, '');

/**
 * `text` with the ARG values known at this point put in, or null when it uses a
 * form this cannot read. A name with no value is empty, as in a build.
 */
function expand(text, vars) {
  const out = text
    .replace(new RegExp(`\\$\\{(${NAME})(?:(:?[-+])([^${'$'}{}]*))?\\}`, 'g'), (_, name, op, word) => {
      if (op && SUPPLIED_ARG.test(name)) return '\\';
      const value = vars.get(name) ?? '';
      if (!op) return value;
      return op.endsWith('-') ? value || word : value ? word : '';
    })
    .replace(new RegExp(`\\$(${NAME})`, 'g'), (_, name) => vars.get(name) ?? '');
  return /[$\\]/.test(out) ? null : out;
}

const usesSuppliedArg = (text) => [...text.matchAll(new RegExp(`\\$\\{?(${NAME})`, 'g'))].some((m) => SUPPLIED_ARG.test(m[1]));

/** The flags at the start of an instruction's arguments, quotes kept together. */
function leadingFlags(rest) {
  const flags = [];
  let s = rest.trimStart();
  while (s.startsWith('--')) {
    const m = /^(?:"[^"]*"|'[^']*'|[^\s"'])+/.exec(s);
    if (!m) break;
    flags.push(unquote(m[0]));
    s = s.slice(m[0].length).trimStart();
  }
  return flags;
}

/** The images COPY --from / ADD --from / RUN --mount=from= of one instruction name. */
function copiedFrom(line) {
  const m = /^(?:COPY|ADD|RUN)\s+(.*)$/is.exec(line);
  if (!m) return [];
  const out = [];
  for (const flag of leadingFlags(m[1])) {
    const from = /^--from=(.*)$/i.exec(flag);
    if (from) out.push(from[1]);
    if (/^--mount=/i.test(flag)) for (const part of flag.slice(8).split(',')) if (/^\s*from\s*=/i.test(part)) out.push(part.slice(part.indexOf('=') + 1).trim());
  }
  return out;
}

const readable = (raw) => `cannot read the image name "${raw}"; write it out, or give its ARG a plain default`;
const stageIndex = (s) => /^\d{1,3}$/.test(s);

/**
 * What an app's Dockerfile builds on and copies from:
 * { errors, external, copied } where external are the FROM images outside the
 * file and copied the other names it copies from (a stage, or an image).
 */
export function dockerfileImages(content) {
  const errors = [];
  const external = [];
  const copied = [];
  const raw = String(content || '').replace(/^\uFEFF/, '').split(/\r?\n/);
  // Parser directives come first and change how everything after them is read.
  for (const line of raw) {
    if (!/^\s*(?:#|\/\/)/.test(line)) break;
    const d = /^\s*(?:#|\/\/)\s*(\w+)\s*=\s*(.*?)\s*$/.exec(line);
    if (!d) continue;
    if (d[1].toLowerCase() === 'syntax' && !/^(?:docker\.io\/)?docker\/dockerfile(?:[:@]|$)/.test(d[2])) errors.push(`# syntax=${d[2]} is not accepted; only docker/dockerfile is`);
    if (d[1].toLowerCase() === 'escape' && d[2] !== '\\') errors.push('# escape= may only be a backslash');
  }
  // Comment lines vanish even inside a continued instruction.
  const lines = raw.filter((l) => !/^\s*#/.test(l)).join('\n').replace(/\\[ \t]*\n(?:[ \t]*\n)*/g, '').split('\n').map((l) => l.trim());
  const vars = new Map();
  const stages = new Set();
  let inStage = false;
  for (const line of lines) {
    if (!inStage) {
      const arg = /^ARG\s+(.*)$/is.exec(line);
      if (arg) {
        for (const m of arg[1].matchAll(new RegExp(`(${NAME})=((?:"[^"]*"|'[^']*'|[^\\s"'])*)`, 'g'))) {
          const value = usesSuppliedArg(m[2]) ? null : expand(unquote(m[2]), vars);
          // Only a problem if an image name uses it: a backslash keeps it unreadable.
          vars.set(m[1], value === null ? '\\' : value);
        }
      }
    }
    const from = /^FROM\s+(.*)$/is.exec(line);
    if (from) {
      inStage = true;
      const words = from[1].split(/\s+/).filter((w) => w && !w.startsWith('--'));
      const ref = expand(unquote(words[0] || ''), vars);
      if (ref === null || !ref) errors.push(readable(words[0] || ''));
      else {
        const why = foreignImageReason(ref);
        if (why) errors.push(why);
        else if (!stages.has(ref.toLowerCase()) && ref.toLowerCase() !== 'scratch' && !external.includes(ref)) external.push(ref);
      }
      if (/^as$/i.test(words[1] || '') && words[2]) stages.add(words[2].toLowerCase());
      continue;
    }
    for (const src of copiedFrom(line.replace(/^ONBUILD\s+/i, ''))) {
      if (stageIndex(src)) continue;
      const why = /[$\\]/.test(src) ? readable(src) : foreignImageReason(src);
      if (why) errors.push(why);
      else if (!stages.has(src.toLowerCase()) && !copied.includes(src)) copied.push(src);
    }
  }
  return { errors: [...new Set(errors)], external, copied };
}

/** Why a base image's ONBUILD steps (from `docker image inspect`) may not run here, or null. */
export function onbuildReason(triggers) {
  for (const t of Array.isArray(triggers) ? triggers : []) {
    for (const src of copiedFrom(String(t).trim())) {
      if (stageIndex(src)) continue;
      const why = /[$\\]/.test(src) ? readable(src) : foreignImageReason(src);
      if (why) return why;
    }
  }
  return null;
}

/** Why nixpacks.toml / nixpacks.json content may not be used, or null. */
export function nixpacksFileReason(content) {
  const s = String(content || '');
  // Read as text, so every form that could hide a value from it is refused.
  if (/"""|'''/.test(s) || /\\(?:[nrux]|\r?\n)/i.test(s.replace(/\\\\/g, ''))) {
    return 'multi-line strings and escaped characters are not accepted in this file; put a longer command in a script';
  }
  // nixpacks writes these on the server, at the path the file gives.
  if (/static_?assets/i.test(s)) return 'staticAssets is not accepted; commit the files to the app instead';
  if (/\bappcrane[-_][\w.-]*:/i.test(s)) return 'it names an image AppCrane builds for an app; an app cannot build on it or copy from it';
  for (const m of s.matchAll(/["']?\b(?:build_?image|run_?image|base_?image)\b["']?\s*[:=]\s*["']+([^"'\n]*)/gi)) {
    const why = foreignImageReason(m[1]);
    if (why) return why;
  }
  return null;
}
