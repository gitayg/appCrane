import { existsSync, readFileSync, writeFileSync } from 'fs';
import { resolve4 } from 'dns/promises';
import { networkInterfaces } from 'os';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';
import { restartService } from './restartService.js';

// The server's own address, on the server:
//   crane signin-link         a one-time link that lets the first admin choose a password
//   crane domain <name>       move from the trial address (or any other) to a domain

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const ENV_FILE = join(ROOT, '.env');

export function envValue(text, key) {
  const line = text.split('\n').find((l) => l.startsWith(`${key}=`));
  return line ? line.slice(key.length + 1).trim().replace(/^(['"])(.*)\1$/, '$2') : '';
}

/** `text` with KEY=value set once (added at the end when absent). */
export function withEnv(text, key, value) {
  const lines = text.split('\n');
  const at = lines.findIndex((l) => l.startsWith(`${key}=`));
  if (at >= 0) { lines[at] = `${key}=${value}`; return lines.join('\n'); }
  return `${text}${text && !text.endsWith('\n') ? '\n' : ''}${key}=${value}\n`;
}

/** A plain lower-case host name, or null. */
export function cleanDomain(input) {
  const d = String(input || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/+$/, '');
  return d.length <= 253 && /^(?=.*[a-z])([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(d) ? d : null;
}

/** .env for `domain`: the certificate choice follows it, so a trial's self-signed one goes. */
export function envForDomain(text, domain, { cert = '', key = '' } = {}) {
  const old = envValue(text, 'CRANE_DOMAIN');
  let out = withEnv(text, 'CRANE_DOMAIN', domain);
  if (old && envValue(out, 'SMTP_FROM') === `appcrane@${old}`) out = withEnv(out, 'SMTP_FROM', `appcrane@${domain}`);
  if (/^CRANE_TLS=/m.test(out)) out = withEnv(out, 'CRANE_TLS', '');
  if (cert) out = withEnv(withEnv(out, 'TLS_CERT_FILE', cert), 'TLS_KEY_FILE', key);
  return out;
}

/** This server's IPv4 addresses, the one in a trial address included (a cloud server does not see its public one). */
export function ownAddresses(currentDomain, nets = networkInterfaces()) {
  const ips = Object.values(nets).flat().filter((n) => n && n.family === 'IPv4' && !n.internal).map((n) => n.address);
  const m = /^(\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3})\.sslip\.io$/.exec(currentDomain || '');
  return new Set(m ? [...ips, m[1].replaceAll('-', '.')] : ips);
}

export function registerAddress(program, out) {
  program
    .command('signin-link')
    .description('Print a one-time link that lets a platform admin without a password choose one (must run on server)')
    .option('--email <email>', 'For this admin (default: the first one)')
    .action(async (opts) => {
      try {
        const { openDb, getDb, pendingMigrationNames } = await import('../server/db.js');
        openDb();
        if (pendingMigrationNames().length) { out.err('Start AppCrane first: its database is not up to date yet.'); process.exit(1); }
        const { createSetupLink, SETUP_LINK_MINUTES } = await import('../server/services/setupLink.js');
        const r = createSetupLink(getDb(), { email: opts.email });
        if (r.refusal) { out.err(r.refusal); process.exit(1); }
        const env = existsSync(ENV_FILE) ? readFileSync(ENV_FILE, 'utf8') : '';
        const domain = process.env.CRANE_DOMAIN || envValue(env, 'CRANE_DOMAIN');
        const base = domain ? `https://${domain}` : `http://localhost:${process.env.PORT || envValue(env, 'PORT') || 5001}`;
        out.ok(`Sign-in link for ${r.user.email}, for ${SETUP_LINK_MINUTES} minutes and one use:`);
        console.log(`${base}/login#setup=${r.token}`);
      } catch (e) {
        out.err(`Failed: ${e.message}`);
        process.exit(1);
      }
    });

  program
    .command('domain <name>')
    .description('Serve AppCrane at this domain, e.g. after trying it without one (must run on server)')
    .option('--tls-cert <file>', 'Use this certificate instead of getting one automatically')
    .option('--tls-key <file>', 'Its private key')
    .option('--force', 'Go on although the domain does not point here yet')
    .action(async (name, opts) => {
      try {
        const domain = cleanDomain(name);
        if (!domain) { out.err(`${name} is not a domain name, e.g. crane.example.com`); process.exit(1); }
        if (!opts.tlsCert !== !opts.tlsKey) { out.err('Give both --tls-cert and --tls-key, or neither.'); process.exit(1); }
        for (const f of [opts.tlsCert, opts.tlsKey]) if (f && !existsSync(f)) { out.err(`${f} does not exist.`); process.exit(1); }
        const { serviceInstall, wrongCheckout } = await import('../server/services/serviceInstall.js');
        const wrong = wrongCheckout(ROOT, serviceInstall());
        if (wrong) { out.err(wrong); process.exit(1); }
        const text = readFileSync(ENV_FILE, 'utf8');
        const old = envValue(text, 'CRANE_DOMAIN');
        if (old === domain && !opts.tlsCert) { out.ok(`AppCrane is already at https://${domain}`); return; }

        const mine = ownAddresses(old);
        const found = await resolve4(domain).catch(() => []);
        if (!found.some((ip) => mine.has(ip)) && !opts.force) {
          out.err(found.length ? `${domain} points to ${found.join(', ')}, and this server is ${[...mine].join(', ')}.` : `${domain} has no DNS A record yet.`);
          out.dim(`Point it here first, or people cannot reach AppCrane. Behind a proxy or load balancer: crane domain ${domain} --force`);
          process.exit(1);
        }

        writeFileSync(`${ENV_FILE}.before-domain`, text, { mode: 0o600 });
        writeFileSync(ENV_FILE, envForDomain(text, domain, { cert: opts.tlsCert, key: opts.tlsKey }));
        out.ok(`${old || 'No domain'} -> ${domain} (the old settings are in .env.before-domain)`);
        const { version } = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
        if (!restartService('appcrane', { log: out, version })) process.exit(1);
        out.info(`Open https://${domain} in a minute, once it has its certificate. Everyone signs in again there.`);
        out.dim('Links to the old address stop working. Connect Claude, Cursor and other tools again with the new one.');
      } catch (e) {
        out.err(`Failed: ${e.message}`);
        process.exit(1);
      }
    });
}
