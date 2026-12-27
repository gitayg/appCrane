import { Command } from 'commander';
import { getApiUrl, getApiKey, saveConfig, getConfig, CONFIG_FILE_DISPLAY } from './config.js';
import * as out from './output.js';

const program = new Command();

/**
 * Stop a command that would otherwise operate on a schema older than its code.
 *
 * These commands open the database without migrating it (server/db.js
 * openDb), so a mismatch has to be named rather than silently repaired: the
 * server owns migrations, and applying them from the CLI can move the schema
 * underneath a running older process.
 */
function refuseIfBehind(pending) {
  if (!pending.length) return;
  out.err(`The database is ${pending.length} migration(s) behind this code.`);
  out.dim(`First pending: ${pending[0]}`);
  out.dim('Start AppCrane to apply them (the server migrates on boot). This command does not.');
  process.exit(1);
}

// HTTP helper
async function api(method, path, body) {
  const url = `${getApiUrl()}${path}`;
  const headers = { 'Content-Type': 'application/json' };
  const key = getApiKey();
  if (key) headers['X-API-Key'] = key;

  const opts = { method, headers };
  if (body && method !== 'GET') opts.body = JSON.stringify(body);

  try {
    const res = await fetch(url, opts);
    const data = await res.json();
    if (!res.ok) {
      out.err(data.error?.message || `HTTP ${res.status}`);
      process.exit(1);
    }
    return data;
  } catch (e) {
    out.err(`Connection failed: ${e.message}`);
    out.dim(`API URL: ${url}`);
    out.dim('Is the AppCrane server running? Start with: node server/index.js');
    process.exit(1);
  }
}

import { readFileSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';
const __clidir = dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(readFileSync(join(__clidir, '..', 'package.json'), 'utf8'));

program
  .name('crane')
  .description('AppCrane - Self-hosted deployment manager')
  .version(pkg.version);

// ── Config ──────────────────────────────
const configCmd = program
  .command('config')
  .description('Configure CLI connection; or export/import instance config (subcommands)')
  .option('--url <url>', 'API server URL (remote with APPCRANE_PRIVATE_API_PORT: https://<crane-host>:<port>)')
  .option('--key <key>', 'API key')
  .option('--show', 'Show current config')
  .action((opts) => {
    if (opts.show) {
      const config = getConfig();
      out.header('AppCrane Config');
      out.keyValue({
        'API URL': config.api_url,
        'API Key': config.api_key ? config.api_key.slice(0, 12) + '...' : '(not set)',
      });
      return;
    }
    const config = getConfig();
    if (opts.url) config.api_url = opts.url;
    if (opts.key) config.api_key = opts.key;
    saveConfig(config);
    out.ok('Config saved');
  });

// crane config export / import: since v2.147.0 /api/config refuses API keys
// (403 SESSION_REQUIRED). A settings snapshot is taken or applied from a
// signed-in dashboard session that stepped up recently, so the commands stay
// listed and say where to go instead.
function configArchiveMoved(what) {
  out.err(`crane config ${what} no longer works with an API key: settings snapshots need a signed-in dashboard session with a recent step-up.`);
  out.dim('Use the dashboard instead: Settings -> Backup & Restore -> Settings only (Export settings / Import settings), signed in as a platform admin.');
  process.exit(1);
}

configCmd
  .command('export')
  .description("Export this instance's settings (moved to the dashboard: Settings -> Backup -> Settings only)")
  .allowUnknownOption()
  .allowExcessArguments()
  .action(() => configArchiveMoved('export'));

configCmd
  .command('import [file]')
  .description('Import settings from an export (moved to the dashboard: Settings -> Backup -> Settings only)')
  .allowUnknownOption()
  .allowExcessArguments()
  .action(() => configArchiveMoved('import'));

// ── Init (direct DB access, no server needed) ──────────────────────────────
program
  .command('init')
  .description('Initialize AppCrane (first run - creates admin directly in DB)')
  .option('--name <name>', 'Admin name', 'admin')
  .option('--email <email>', 'Admin email')
  .action(async (opts) => {
    try {
      // Import DB and encryption directly - no API call needed
      const { dirname, join } = await import('path');
      const { fileURLToPath } = await import('url');
      const __dirname = dirname(fileURLToPath(import.meta.url));
      const { initDb, getDb } = await import(join(__dirname, '..', 'server', 'db.js'));
      const { generateApiKey, hashApiKey } = await import(join(__dirname, '..', 'server', 'services', 'encryption.js'));

      initDb();
      const db = getDb();

      // Check if admin already exists
      const userCount = db.prepare('SELECT COUNT(*) as count FROM users').get().count;
      if (userCount > 0) {
        out.err('AppCrane is already initialized. Admin user exists.');
        process.exit(1);
      }

      const adminName = opts.name || 'admin';
      const adminEmail = opts.email || 'admin@localhost';
      const apiKey = generateApiKey('dhk_admin');
      const keyHash = hashApiKey(apiKey);

      // The bootstrap user is the platform owner. Seed as platform_admin (not
      // plain 'admin') — role promotion is itself gated behind platform_admin,
      // so a fresh box seeded as 'admin' could never get a platform_admin.
      db.prepare(
        'INSERT INTO users (name, email, role, api_key_hash) VALUES (?, ?, ?, ?)'
      ).run(adminName, adminEmail, 'platform_admin', keyHash);

      // Generate and save ENCRYPTION_KEY to .env if not present
      const crypto = await import('crypto');
      const { readFileSync, writeFileSync, existsSync } = await import('fs');
      const envPath = join(__dirname, '..', '.env');
      let envContent = '';
      if (existsSync(envPath)) {
        envContent = readFileSync(envPath, 'utf8');
      }
      if (!envContent.includes('ENCRYPTION_KEY=') && !envContent.includes('APPCRANE_SECRETS_ID=')) {
        const encKey = crypto.randomBytes(32).toString('hex');
        envContent += `\nENCRYPTION_KEY=${encKey}\n`;
        writeFileSync(envPath, envContent);
        process.env.ENCRYPTION_KEY = encKey;
        out.ok('ENCRYPTION_KEY generated and saved to .env');
      }

      out.ok('AppCrane initialized!');
      out.header('Admin User');
      out.keyValue({ Name: adminName, Email: adminEmail, Role: 'platform_admin' });
      console.log('');
      out.warn(`API Key: ${apiKey}`);
      out.warn('Save this key! It will not be shown again.');

      // Auto-save key
      const config = getConfig();
      config.api_key = apiKey;
      saveConfig(config);
      console.log('');
      out.ok(`API key auto-saved to ${CONFIG_FILE_DISPLAY}`);
    } catch (e) {
      out.err(`Init failed: ${e.message}`);
      out.dim('Make sure you run this from the appCrane directory.');
      process.exit(1);
    }
  });

// ── Regenerate Admin Key (direct DB, server-only) ──────────────────────────────
program
  .command('regenerate-key')
  .description('Regenerate admin API key (must run on server)')
  .option('--email <email>', 'Regenerate for a specific user by email')
  .option('--user-id <id>', 'Regenerate for a specific user by id')
  .action(async (opts) => {
    try {
      const { dirname, join } = await import('path');
      const { fileURLToPath } = await import('url');
      const __dirname = dirname(fileURLToPath(import.meta.url));
      const { openDb, getDb, pendingMigrationNames } = await import(join(__dirname, '..', 'server', 'db.js'));
      const { generateApiKey, hashApiKey } = await import(join(__dirname, '..', 'server', 'services', 'encryption.js'));

      // Open without migrating: rotating a key must not alter the schema, least
      // of all under a server still running the older code. refuseIfBehind
      // turns a schema mismatch into a sentence instead of a failing query.
      openDb();
      refuseIfBehind(pendingMigrationNames());
      const db = getDb();

      // Default: the platform owner (role = 'platform_admin' only — NOT app
      // admins), oldest id first so it's deterministic (the bootstrap owner).
      // --email / --user-id override the pick to target a specific account.
      let admin;
      if (opts.userId) {
        admin = db.prepare('SELECT * FROM users WHERE id = ?').get(opts.userId);
        if (!admin) { out.err(`No user with id ${opts.userId}.`); process.exit(1); }
      } else if (opts.email) {
        admin = db.prepare('SELECT * FROM users WHERE email = ?').get(opts.email);
        if (!admin) { out.err(`No user with email ${opts.email}.`); process.exit(1); }
      } else {
        admin = db.prepare(
          "SELECT * FROM users WHERE role = 'platform_admin' ORDER BY id LIMIT 1"
        ).get();
        if (!admin) {
          out.err('No platform_admin user found.');
          out.dim('Regenerate for a specific account: crane regenerate-key --email <email>  (or --user-id <id>)');
          process.exit(1);
        }
      }

      const apiKey = generateApiKey('dhk_admin');
      const keyHash = hashApiKey(apiKey);
      db.prepare('UPDATE users SET api_key_hash = ? WHERE id = ?').run(keyHash, admin.id);

      out.ok(`Admin key regenerated for ${admin.name} (${admin.email}, role: ${admin.role}, id: ${admin.id})`);
      out.warn(`New API Key: ${apiKey}`);
      out.warn('Save this key! The old key no longer works.');

      // Auto-save
      const config = getConfig();
      config.api_key = apiKey;
      saveConfig(config);
      out.ok(`API key auto-saved to ${CONFIG_FILE_DISPLAY}`);
    } catch (e) {
      out.err(`Failed: ${e.message}`);
      out.dim('Make sure you run this from the appCrane directory.');
      process.exit(1);
    }
  });

// ── SSO sign-in requirement (direct DB, server-only break-glass) ──────────────
// "Require SSO sign-in" refuses password and API-key sign-in while an SSO
// provider is on. If the IdP is down, an operator on the host turns it off here:
// a direct database write, so it needs host access, not a network request.
const sso = program.command('sso').description('Single sign-on policy (must run on server)');
sso
  .command('enforce <state>')
  .description('Require SSO sign-in: on | off | status')
  .action(async (state) => {
    if (!['on', 'off', 'status'].includes(state)) {
      out.err('Usage: crane sso enforce <on|off|status>');
      process.exit(1);
    }
    try {
      const { dirname, join } = await import('path');
      const { fileURLToPath } = await import('url');
      const __dirname = dirname(fileURLToPath(import.meta.url));
      const { openDb, getDb, pendingMigrationNames } = await import(join(__dirname, '..', 'server', 'db.js'));
      const { isSsoOnly, ssoProviderConfigured, ssoProviderSaved, SSO_SETTING_KEY } = await import(join(__dirname, '..', 'server', 'services', 'authPolicy.js'));
      openDb();
      refuseIfBehind(pendingMigrationNames());
      const db = getDb();

      if (state !== 'status') {
        const value = state === 'on' ? 'true' : 'false';
        db.prepare(`INSERT INTO settings (key, value, updated_by, updated_at) VALUES (?, ?, NULL, datetime('now'))
          ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = NULL, updated_at = datetime('now')`).run(SSO_SETTING_KEY, value);
        const { logAudit } = await import(join(__dirname, '..', 'server', 'middleware', 'audit.js'));
        try { logAudit(null, null, 'sso-enforce-cli', { value, via: 'crane sso enforce' }, 'system'); } catch (_) {}
      }

      const on = isSsoOnly(db);
      const provider = ssoProviderConfigured(db);
      out.ok(`Require SSO sign-in: ${on ? 'on' : 'off'}`);
      if (on && provider) out.dim('In force: password and API-key sign-in are refused; sign in through the SSO provider.');
      else if (on && ssoProviderSaved(db)) out.dim('An SSO provider is saved, but this server has no valid AppCrane Pro licence, so single sign-on is off and password sign-in works.');
      else if (on) out.dim('No SSO provider is enabled, so it has no effect: password sign-in works.');
      else out.dim('Password sign-in and the API-key sign-in on the login page are allowed.');
      if (state === 'off' && provider) out.dim('Turn it back on once the IdP works: crane sso enforce on (or Settings).');
    } catch (e) {
      out.err(`Failed: ${e.message}`);
      out.dim('Make sure you run this from the appCrane directory.');
      process.exit(1);
    }
  });

sso
  .command('confirm-idp')
  .description('Let the sign-in provider an IT setup link set sign in platform admins too')
  .action(async () => {
    try {
      const { dirname, join } = await import('path');
      const { fileURLToPath } = await import('url');
      const root = join(dirname(fileURLToPath(import.meta.url)), '..', 'server');
      const { openDb, getDb, pendingMigrationNames } = await import(join(root, 'db.js'));
      const { HOLD_KEYS, clearAdminHold } = await import(join(root, 'services', 'ssoAdminHold.js'));
      openDb();
      refuseIfBehind(pendingMigrationNames());
      const kinds = Object.keys(HOLD_KEYS).filter((k) => clearAdminHold(getDb(), k));
      if (!kinds.length) return out.ok('No sign-in provider is waiting to be confirmed.');
      const { logAudit } = await import(join(root, 'middleware', 'audit.js'));
      try { logAudit(null, null, 'it-setup.confirm-idp', { scopes: kinds, via: 'crane sso confirm-idp' }, 'system'); } catch (_) {}
      out.ok(`Platform admins can now sign in with ${kinds.map((k) => k.toUpperCase()).join(' and ')}.`);
    } catch (e) {
      out.err(`Failed: ${e.message}`);
      out.dim('Make sure you run this from the appCrane directory.');
      process.exit(1);
    }
  });

// ── Update (git pull + systemctl restart) ──────────────────────────────
program
  .command('update')
  .description('Pull latest code from GitHub, patch Node and Caddy, restart AppCrane, and reboot the server if an installed update needs it')
  .option('--no-reboot', 'Never reboot the server; only say when a reboot is needed')
  .action(async (opts) => {
    try {
      const { execSync, execFileSync } = await import('child_process');
      const { dirname, join } = await import('path');
      const { fileURLToPath } = await import('url');
      const { existsSync, readFileSync } = await import('fs');
      const __dirname = dirname(fileURLToPath(import.meta.url));
      const projectDir = join(__dirname, '..');
      const pkgPath = join(projectDir, 'package.json');
      const readVersion = () => {
        try { return JSON.parse(readFileSync(pkgPath, 'utf8')).version; }
        catch (_) { return 'unknown'; }
      };

      // Only the checkout appcrane.service runs may be updated: a retired copy
      // with the CLI still on PATH would otherwise be reset instead.
      const { serviceInstall, wrongCheckout, rootOnOthersCheckout } = await import('../server/services/serviceInstall.js');
      const svc = serviceInstall();
      const wrong = wrongCheckout(projectDir, svc);
      if (wrong) { out.err(wrong); process.exit(1); }
      const asRoot = rootOnOthersCheckout(projectDir);
      if (asRoot) { out.err(asRoot); process.exit(1); }

      const fromVersion = readVersion();
      out.info(`Current version: v${fromVersion}`);

      out.info('Fetching latest from GitHub...');
      execFileSync('git', ['fetch', 'origin'], { cwd: projectDir, stdio: 'pipe' });

      // The runtime comes first, before the tree moves: a refusal here leaves
      // the host exactly as it was. Same policy and commands as self-update.
      const { planNodeUpgrade, verifyUpgrade, verifySecurityUpgrade } = await import('../server/services/nodeUpgrade.js');
      const { serviceNode, rebuildEnv, ensureNativeModules, withAddonAside } = await import('../server/services/nativeModules.js');
      // The running server's own Node, so a second Node earlier on this shell's
      // PATH (a unit that starts safe-boot.sh picks one itself) is not used.
      const svcNode = svc?.node || serviceNode();
      const svcEnv = rebuildEnv(svcNode);
      let floor = null;
      try {
        const m = String(JSON.parse(execFileSync('git', ['show', 'origin/main:package.json'], { cwd: projectDir, stdio: 'pipe' }).toString())?.engines?.node || '').match(/(\d+)/);
        if (m) floor = Number(m[1]);
      } catch (_) {}
      if (floor) {
        const which = (bin) => { try { return execSync(`command -v ${bin}`, { stdio: 'pipe' }).toString().trim(); } catch (_) { return ''; } };
        const pathMajor = () => Number(execFileSync(svcNode, ['-v'], { stdio: 'pipe' }).toString().trim().replace(/^v/, '').split('.')[0]);
        const { latestSecurityRelease } = await import('../server/services/nodeSecurity.js');
        const nodeVersion = () => execFileSync(svcNode, ['-v'], { stdio: 'pipe' }).toString().trim().replace(/^v/, '');
        const securityRelease = await latestSecurityRelease(pathMajor());
        let hasSudo = false;
        try { execFileSync('sudo', ['-n', 'true'], { stdio: 'pipe', timeout: 10000 }); hasSudo = true; } catch (_) {}
        const plan = planNodeUpgrade({
          currentVersion: nodeVersion(), securityRelease, hasSudo,
          underSafeBoot: existsSync(join(projectDir, 'scripts', 'safe-boot.sh')) && !!svc?.safeBoot,
          currentMajor: pathMajor(), floor, platform: process.platform,
          isRoot: process.getuid?.() === 0, hasApt: !!which('apt-get'), nodePath: svcNode.includes('/') ? svcNode : which('node'),
          skipEnv: process.env.APPCRANE_SKIP_NODE_UPGRADE, arch: process.arch,
        });
        if (plan.upgrade && plan.security) {
          // Never fatal: the server already runs this Node, so a failed patch is reported.
          out.info(plan.message);
          try {
            if (plan.method === 'bundled') {
              const { installBundledNode } = await import('../server/services/bundledNode.js');
              const { version } = await installBundledNode({ major: plan.targetMajor, appcraneDir: projectDir, log: (m) => out.dim(m) });
              out.ok(`Node ${version} is installed; the restart picks it up.`);
            } else {
              for (const [bin, args] of plan.commands) {
                execFileSync(bin, args, { stdio: 'pipe', timeout: 300000, env: { ...process.env, DEBIAN_FRONTEND: 'noninteractive', NEEDRESTART_MODE: 'l' } });
              }
              const v = verifySecurityUpgrade(nodeVersion(), securityRelease);
              (v.ok ? out.ok : out.warn)(v.message);
            }
          } catch (e) { out.warn(`Node was not patched: ${e.message}`); }
        } else if (plan.security) {
          out.warn(plan.message);
        } else if (plan.upgrade && plan.commands) {
          out.info(plan.message);
          for (const [bin, args] of plan.commands) {
            execFileSync(bin, args, { stdio: 'pipe', timeout: 300000, env: { ...process.env, DEBIAN_FRONTEND: 'noninteractive' } });
          }
          const v = verifyUpgrade(pathMajor(), floor);
          if (!v.ok) { out.err(`Update stopped before anything changed: ${v.message}`); process.exit(1); }
          out.ok(v.message);
        } else if (plan.blocking) {
          out.err(`Update stopped before anything changed: ${plan.message}`);
          process.exit(1);
        }
      }

      const pullOutput = execSync('git reset --hard origin/main', { cwd: projectDir, stdio: 'pipe' }).toString().trim();
      console.log(pullOutput);

      const toVersion = readVersion();
      if (toVersion === fromVersion) {
        out.dim(`Already on latest (v${toVersion}) — no version change.`);
      } else {
        out.ok(`Updated v${fromVersion} → v${toVersion}`);
      }

      out.info('Installing dependencies...');
      try {
        // The server is still running: the live addon is renamed aside, never rewritten in place.
        withAddonAside(projectDir, () => execSync('npm install --omit=dev --prefer-offline', { cwd: projectDir, stdio: 'pipe', timeout: 600000, env: svcEnv }),
          { node: svcNode, onLog: (m) => out.info(m) });
        out.ok('Dependencies installed');
      } catch (e) {
        out.err('npm install failed, so AppCrane was not restarted (the running process still has the previous release): ' + e.message);
        process.exit(1);
      }

      const native = ensureNativeModules(projectDir, { node: svcNode, onLog: (m) => out.info(m) });
      if (!native.ok) {
        out.err(`AppCrane was not restarted: ${native.error}`);
        process.exit(1);
      }
      if (native.rebuilt) out.ok('Rebuilt better-sqlite3 for this Node');

      out.info('Restarting AppCrane...');
      const { restartService } = await import('./restartService.js');
      const restarted = restartService('appcrane', { log: out, version: toVersion });

      const { updateHost } = await import('./hostUpdate.js');
      await updateHost({ projectDir, allowReboot: restarted && opts.reboot });
    } catch (e) {
      out.err(`Update failed: ${e.message}`);
      process.exit(1);
    }
  });

program
  .command('host-update')
  .description('Upgrade Caddy, turn on Docker live-restore, patch Docker/containerd/runc from apt, and reboot the server if an installed update needs it')
  .option('--no-reboot', 'Never reboot the server; only say when a reboot is needed')
  .action(async (opts) => {
    const { dirname, join } = await import('path');
    const { fileURLToPath } = await import('url');
    const { updateHost } = await import('./hostUpdate.js');
    const r = await updateHost({ projectDir: join(dirname(fileURLToPath(import.meta.url)), '..'), allowReboot: opts.reboot });
    if ([r.caddy, r.liveRestore, r.containerRuntime].some((x) => x.status === 'failed') || ['failed', 'refused'].includes(r.reboot.status)) process.exit(1);
  });

// ── Caddy ──────────────────────────────
program
  .command('caddy')
  .description('Show or reload Caddy reverse proxy config')
  .option('--reload', 'Regenerate and reload Caddy config')
  .option('--show', 'Show current generated Caddyfile')
  .action(async (opts) => {
    if (opts.reload) {
      out.info('Regenerating Caddy config and reloading...');
      const data = await api('POST', '/api/caddy/reload');
      if (data.success) {
        out.ok('Caddy reloaded');
      } else {
        out.err(`Caddy reload failed: ${data.error || 'unknown'}`);
      }
      if (data.caddyfile) {
        console.log('');
        console.log(data.caddyfile);
      }
    } else {
      // Show generated config (plain text)
      const url = `${getApiUrl()}/api/caddy/config`;
      const key = getApiKey();
      const res = await fetch(url, { headers: { 'X-API-Key': key } });
      if (!res.ok) { out.err('Failed to get config'); process.exit(1); }
      console.log(await res.text());
    }
  });

// ── Setup HTTPS ──────────────────────────────
program
  .command('setup-https')
  .description('Install Caddy, configure HTTPS, set up firewall')
  .requiredOption('--domain <domain>', 'Domain for AppCrane (e.g., crane.example.com)')
  .action(async (opts) => {
    const { execSync } = await import('child_process');
    const { existsSync, readFileSync, writeFileSync } = await import('fs');
    const domain = opts.domain;

    // Check if running as root
    try {
      execSync('whoami', { stdio: 'pipe' });
    } catch (e) {}
    const isRoot = process.getuid?.() === 0;
    if (!isRoot) {
      out.err('setup-https must be run as root (use sudo)');
      process.exit(1);
    }

    // Step 1: Install Caddy
    out.header('Step 1: Installing Caddy');
    try {
      execSync('which caddy', { stdio: 'pipe' });
      out.ok('Caddy already installed');
    } catch (e) {
      out.info('Installing Caddy...');
      try {
        execSync('apt install -y debian-keyring debian-archive-keyring apt-transport-https curl', { stdio: 'inherit' });
        execSync("curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg", { stdio: 'inherit' });
        execSync("curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | tee /etc/apt/sources.list.d/caddy-stable.list", { stdio: 'inherit' });
        execSync('apt update', { stdio: 'inherit' });
        execSync('apt install -y caddy', { stdio: 'inherit' });
        out.ok('Caddy installed');
      } catch (e2) {
        out.err(`Caddy install failed: ${e2.message}`);
        out.dim('Install manually: https://caddyserver.com/docs/install');
        process.exit(1);
      }
    }

    // Step 2: Create Caddyfile (replaces default)
    out.header('Step 2: Configuring Caddy');
    const caddyfilePath = '/etc/caddy/Caddyfile';

    // Extract root domain (e.g., crane.example.com -> example.com)
    const parts = domain.split('.');
    const rootDomain = parts.length > 2 ? parts.slice(-2).join('.') : null;

    let caddyfile = `# Managed by AppCrane\n\n`;
    caddyfile += `${domain} {\n    reverse_proxy localhost:5001\n}\n`;

    if (rootDomain && rootDomain !== domain) {
      caddyfile += `\n${rootDomain} {\n    redir https://${domain}{uri} permanent\n}\n`;
      out.ok(`${domain} → AppCrane`);
      out.ok(`${rootDomain} → redirects to ${domain}`);
    } else {
      out.ok(`${domain} → AppCrane`);
    }

    writeFileSync(caddyfilePath, caddyfile);
    out.ok('Caddyfile written');

    // Step 3: Restart Caddy
    out.header('Step 3: Starting Caddy');
    try {
      execSync('systemctl restart caddy', { stdio: 'inherit' });
      execSync('systemctl enable caddy', { stdio: 'pipe' });
      out.ok('Caddy started (auto-HTTPS enabled)');
    } catch (e) {
      out.err(`Caddy start failed: ${e.message}`);
      out.dim('Check: systemctl status caddy');
      process.exit(1);
    }

    // Step 4: Configure firewall
    out.header('Step 4: Configuring firewall');
    try {
      // Check if ufw is available
      execSync('which ufw', { stdio: 'pipe' });
      execSync('ufw allow 22/tcp', { stdio: 'pipe' });
      execSync('ufw allow 80/tcp', { stdio: 'pipe' });
      execSync('ufw allow 443/tcp', { stdio: 'pipe' });
      execSync('ufw deny 5001', { stdio: 'pipe' });
      try {
        execSync('echo "y" | ufw enable', { stdio: 'pipe' });
      } catch (e) {
        // ufw may already be enabled
      }
      out.ok('Firewall configured (80, 443 open | 5001 blocked externally)');
    } catch (e) {
      out.warn('ufw not available. Configure firewall manually:');
      out.dim('  Allow ports 22, 80, 443. Deny port 5001.');
    }

    // Step 5: Update CLI config + .env
    out.header('Step 5: Updating config');
    const config = getConfig();
    config.api_url = `https://${domain}`;
    saveConfig(config);
    out.ok(`CLI URL set to https://${domain}`);

    // Save CRANE_DOMAIN to .env so Caddy config includes AppCrane's route
    const { dirname: dn, join: jn } = await import('path');
    const { fileURLToPath: fu } = await import('url');
    const projDir = jn(dn(fu(import.meta.url)), '..');
    const envPath = jn(projDir, '.env');
    let envContent = '';
    try { envContent = readFileSync(envPath, 'utf8'); } catch (e) {}

    if (envContent.includes('CRANE_DOMAIN=')) {
      envContent = envContent.replace(/CRANE_DOMAIN=.*/g, `CRANE_DOMAIN=${domain}`);
    } else {
      envContent += `\nCRANE_DOMAIN=${domain}\n`;
    }

    // Also set BASE_DOMAIN from the domain (e.g., myapp.example.com -> example.com)
    const baseDomain = parts.slice(-2).join('.');
    if (envContent.includes('BASE_DOMAIN=')) {
      envContent = envContent.replace(/BASE_DOMAIN=.*/g, `BASE_DOMAIN=${baseDomain}`);
    } else {
      envContent += `BASE_DOMAIN=${baseDomain}\n`;
    }

    writeFileSync(envPath, envContent);
    out.ok(`CRANE_DOMAIN=${domain} saved to .env`);
    out.ok(`BASE_DOMAIN=${baseDomain} saved to .env`);

    // Step 6: Verify
    out.header('Step 6: Verifying');
    out.info(`Testing https://${domain}/api/info ...`);
    // Wait a moment for Caddy to provision cert
    await new Promise(r => setTimeout(r, 3000));
    try {
      const res = await fetch(`https://${domain}/api/info`);
      const data = await res.json();
      if (data.name === 'AppCrane') {
        out.ok(`HTTPS is working! https://${domain}`);
      } else {
        out.warn('Got a response but it may not be AppCrane');
      }
    } catch (e) {
      out.warn(`Could not verify yet: ${e.message}`);
      out.dim('DNS may need a few minutes to propagate. Try:');
      out.dim(`  curl -s https://${domain}/api/info`);
    }

    console.log('');
    out.header('Done!');
    out.keyValue({
      'Dashboard': `https://${domain}`,
      'API': `https://${domain}/api/info`,
      'Docs': `https://${domain}/docs`,
      'Agent guide': `https://${domain}/agent-guide`,
    });
    console.log('');
    out.dim('Make sure DNS A records point to this server:');
    try {
      const ip = execSync('curl -s ifconfig.me', { stdio: 'pipe', timeout: 5000 }).toString().trim();
      out.dim(`  ${domain}  →  ${ip}`);
      if (rootDomain && rootDomain !== domain) {
        out.dim(`  ${rootDomain}  →  ${ip}  (redirects to ${domain})`);
      }
      out.dim(`  *.${parts.slice(-2).join('.')}  →  ${ip}  (for app subdomains)`);
    } catch (e) {
      out.dim(`  ${domain}  →  YOUR_SERVER_IP`);
    }
  });

// ── Dev ─────────────────────────────
program
  .command('dev')
  .description('Run an app on this computer the way AppCrane runs it (crane dev --help)')
  .helpOption(false)
  .allowUnknownOption()
  .allowExcessArguments()
  .action(async () => {
    // Its own argument reader: everything after `dev`, the `--` included.
    const { main } = await import('../packages/dev/crane-dev.mjs');
    await main(process.argv.slice(process.argv.indexOf('dev') + 1));
  });

// ── Me ──────────────────────────────
program
  .command('me')
  .description('Show current user info')
  .action(async () => {
    const data = await api('GET', '/api/auth/me');
    out.header('Current User');
    out.keyValue({
      Name: data.user.name,
      Email: data.user.email || '-',
      Role: data.user.role,
      Apps: data.apps.map(a => a.slug).join(', ') || 'none',
    });
  });

// ── Server ──────────────────────────
program
  .command('status')
  .description('Show server health and all apps')
  .action(async () => {
    const data = await api('GET', '/api/server/health');
    const s = data.system;

    out.header('AppCrane Server');
    out.keyValue({
      Host: s.hostname,
      Platform: s.platform,
      CPU: `${s.cpu.percent}% (${s.cpu.count} cores)`,
      Memory: `${s.memory_formatted.used} / ${s.memory_formatted.total} (${s.memory.percent}%)`,
      Disk: `${s.disk_formatted.used} / ${s.disk_formatted.total} (${s.disk.percent}%)`,
    });

    console.log('');
    out.header('Apps');
    out.keyValue({
      Total: data.apps.total,
      Environments: data.apps.environments,
      Healthy: data.apps.healthy,
      Down: data.apps.down,
    });

    if (data.recent_deploys?.length) {
      console.log('');
      out.header('Recent Deploys');
      out.table(
        ['App', 'Env', 'Version', 'Status', 'When'],
        data.recent_deploys.slice(0, 5).map(d => [
          d.slug, d.env, d.version || '-', d.status, d.finished_at || d.started_at
        ])
      );
    }
  });

// ── Reconcile ──────────────────────────────────────────────────────────────
program
  .command('reconcile')
  .description('Register orphaned filesystem apps into AppCrane DB and reload Caddy')
  .option('--dry-run', 'Preview what would be registered without making changes')
  .action(async (opts) => {
    try {
      const { dirname, join } = await import('path');
      const { fileURLToPath } = await import('url');
      const __dirname = dirname(fileURLToPath(import.meta.url));

      const { openDb, pendingMigrationNames } = await import(join(__dirname, '..', 'server', 'db.js'));
      openDb();
      refuseIfBehind(pendingMigrationNames());

      const { reconcileOrphanedApps } = await import(join(__dirname, '..', 'server', 'services', 'reconcile.js'));

      if (opts.dryRun) {
        out.info('Dry run — no changes will be made.');
      }

      out.info('Scanning data/apps/ directory...');
      const result = await reconcileOrphanedApps({ dryRun: opts.dryRun });

      if (result.orphaned === 0) {
        out.ok('No orphaned apps found. Everything is in sync.');
        return;
      }

      if (result.registered.length > 0) {
        out.header(opts.dryRun ? `Would register ${result.registered.length} app(s)` : `Registered ${result.registered.length} app(s)`);
        for (const app of result.registered) {
          out.keyValue({
            'App': `${app.name} (${app.slug})`,
            'Slot': app.slot,
            'Prod port': app.ports.prod_be,
            'Sandbox port': app.ports.sand_be,
          });
          console.log('');
        }
      }

      if (result.skipped.length > 0) {
        out.warn(`Skipped ${result.skipped.length} app(s) due to errors:`);
        for (const s of result.skipped) {
          out.err(`  ${s.slug}: ${s.error}`);
        }
      }

      if (!opts.dryRun) {
        if (result.caddy?.success) {
          out.ok('Caddy reloaded — app routes are now active.');
        } else if (result.caddy) {
          out.warn('Caddy reload failed: ' + (result.caddy.error || 'unknown'));
          out.dim('Run: crane caddy --reload');
        }

        const hasNeedsRestart = result.registered.some(a => a.needs_restart);
        if (hasNeedsRestart) {
          out.warn('Some apps have no running container. Redeploy them from the dashboard.');
        }
      }
    } catch (e) {
      out.err(`Reconcile failed: ${e.message}`);
      process.exit(1);
    }
  });

const { registerRotateKey } = await import('./rotateKey.js');
registerRotateKey(program, out);
const { registerSecrets } = await import('./secrets.js');
registerSecrets(program, out);
const { registerSignin } = await import('./signin.js');
registerSignin(program, out);
const { registerAddress } = await import('./address.js');
registerAddress(program, out);

program.parse();
