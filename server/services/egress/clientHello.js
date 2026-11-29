// The first bytes a client sends into a CONNECT tunnel, read as a TLS
// ClientHello. The proxy admits a tunnel by its CONNECT name, but a CDN
// address serves many sites: measured from an enforced coder, CONNECT to the
// npm registry or PyPI followed by a ClientHello naming another site on the
// same CDN (SNI switching) reached that site. proxy.js holds the client's
// bytes until this has read the name the client asks the far end for.

export const CLIENT_HELLO_MAX = 16 * 1024;
const SERVER_NAME = 0x0000;
const HIDDEN_NAME = new Set([0xfe0d, 0xffce]); // encrypted ClientHello, and its draft predecessor

/**
 * { state: 'more' } until buf holds a whole ClientHello, then
 * { state: 'tls', sni: string|null, ech: boolean }; { state: 'not-tls' }
 * when the first byte is not a TLS handshake record; { state: 'malformed' }.
 */
export function readClientHello(buf) {
  if (!buf.length) return { state: 'more' };
  if (buf[0] !== 0x16) return { state: 'not-tls' };
  const parts = [];
  let off = 0;
  let have = 0;
  while (off + 5 <= buf.length) {
    if (buf[off] !== 0x16 || buf[off + 1] !== 3) return { state: 'malformed' };
    const len = buf.readUInt16BE(off + 3);
    if (len === 0 || len > 16384) return { state: 'malformed' };
    if (off + 5 + len > buf.length) break;
    parts.push(buf.subarray(off + 5, off + 5 + len));
    off += 5 + len;
    have += len;
    if (have < 4) continue;
    const hs = Buffer.concat(parts);
    if (hs[0] !== 1) return { state: 'malformed' };
    const need = 4 + hs.readUIntBE(1, 3);
    if (need > CLIENT_HELLO_MAX) return { state: 'malformed' };
    if (hs.length >= need) return parseBody(hs.subarray(4, need));
  }
  return buf.length >= CLIENT_HELLO_MAX ? { state: 'malformed' } : { state: 'more' };
}

function parseBody(b) {
  try {
    let p = 34;
    p += 1 + b[p];
    p += 2 + b.readUInt16BE(p);
    p += 1 + b[p];
    if (p > b.length) return { state: 'malformed' };
    if (p === b.length) return { state: 'tls', sni: null, ech: false };
    const end = p + 2 + b.readUInt16BE(p);
    if (end !== b.length) return { state: 'malformed' };
    p += 2;
    let sni = null;
    let ech = false;
    const seen = new Set();
    while (p < end) {
      const type = b.readUInt16BE(p);
      const len = b.readUInt16BE(p + 2);
      const body = b.subarray(p + 4, p + 4 + len);
      if (body.length !== len || seen.has(type)) return { state: 'malformed' };
      seen.add(type);
      if (HIDDEN_NAME.has(type)) ech = true;
      if (type === SERVER_NAME) {
        sni = serverName(body);
        if (sni === undefined) return { state: 'malformed' };
      }
      p += 4 + len;
    }
    return { state: 'tls', sni, ech };
  } catch (_) {
    return { state: 'malformed' };
  }
}

/** The one host_name in a server_name extension, null for an empty one, undefined when malformed. */
function serverName(body) {
  if (!body.length) return null;
  if (body.readUInt16BE(0) !== body.length - 2) return undefined;
  let name = null;
  for (let p = 2; p < body.length;) {
    const type = body[p];
    const len = body.readUInt16BE(p + 1);
    const v = body.subarray(p + 3, p + 3 + len);
    if (v.length !== len || !len || type !== 0 || name !== null) return undefined;
    if (v.some((c) => c < 0x21 || c > 0x7e)) return undefined;
    name = v.toString('latin1');
    p += 3 + len;
  }
  return name;
}

/**
 * Read the client's first bytes from a tunnel socket until they settle what
 * readClientHello says. Resolves { hello, buf } with every byte read (head
 * included), the socket paused; hello.state is 'closed' when the client
 * ended first, 'timeout' after timeoutMs (0: no limit).
 */
export function awaitClientHello(socket, head, timeoutMs) {
  return new Promise((resolve) => {
    let buf = head?.length ? Buffer.from(head) : Buffer.alloc(0);
    let timer = null;
    let settled = false;
    const settle = (hello) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.off('data', onData);
      socket.off('end', onEnd);
      socket.off('close', onEnd);
      socket.pause();
      resolve({ hello, buf });
    };
    const check = () => { const h = readClientHello(buf); if (h.state !== 'more') settle(h); };
    function onData(d) { buf = Buffer.concat([buf, d]); check(); }
    function onEnd() { settle({ state: 'closed' }); }
    socket.on('data', onData);
    socket.once('end', onEnd);
    socket.once('close', onEnd);
    if (timeoutMs) timer = setTimeout(() => settle({ state: 'timeout' }), timeoutMs);
    if (buf.length) check();
  });
}

const bare = (h) => String(h).toLowerCase().replace(/\.$/, '');

/** null when hello is a ClientHello naming host, else why not. */
export function helloProblem(hello, host) {
  switch (hello.state) {
    case 'tls':
      if (hello.ech) return 'the TLS ClientHello hides its server name (encrypted ClientHello)';
      if (!hello.sni) return 'the TLS ClientHello names no server';
      if (bare(hello.sni) !== bare(host)) return `the TLS server name differs from the CONNECT host ${host}`;
      return null;
    case 'not-tls': return 'not TLS: a TLS ClientHello naming the CONNECT host was expected';
    case 'timeout': return 'no TLS ClientHello in time';
    case 'closed': return null;
    default: return 'malformed TLS ClientHello';
  }
}

export const sniOf = (hello) => (hello.state === 'tls' && hello.sni ? bare(hello.sni).slice(0, 253) : null);
