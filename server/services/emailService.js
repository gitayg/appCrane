import log from '../utils/logger.js';
import { withServerName } from './mailServerName.js';
import { brandedFromText } from './mail/brandedLayout.js';
import { dashboardBaseUrl } from './vulnRequests.js';

const appPageUrl = (slug) => `${dashboardBaseUrl()}/app?slug=${encodeURIComponent(slug)}`;

let transporter = null;

async function getTransporter() {
  if (transporter) return transporter;

  if (!process.env.SMTP_HOST) {
    log.debug('SMTP not configured. Emails will be logged only.');
    return null;
  }

  try {
    const nodemailer = await import('nodemailer');
    transporter = nodemailer.default.createTransport({
      host: process.env.SMTP_HOST,
      port: parseInt(process.env.SMTP_PORT) || 587,
      secure: parseInt(process.env.SMTP_PORT) === 465,
      auth: {
        user: process.env.SMTP_USER,
        pass: process.env.SMTP_PASS,
      },
    });
    return transporter;
  } catch (e) {
    log.error(`Failed to create email transporter: ${e.message}`);
    return null;
  }
}

/**
 * Send one email. Transport precedence: Microsoft Graph (if configured) →
 * SMTP (if configured) → mock log. `fromName` sets only the display name; the
 * address is always the platform-configured sender. `replyTo` is optional.
 */
export async function sendEmail({ to, subject, text, html, fromName, replyTo, attachments }) {
  ({ subject, text, html } = withServerName({ subject, text, html }));
  // 1. Microsoft Graph — the production transport (sends as the shared mailbox).
  try {
    const { isGraphConfigured, sendViaGraph } = await import('./graphMailer.js');
    if (isGraphConfigured()) {
      const result = await sendViaGraph({ to, subject, text, html, fromName, replyTo, attachments });
      log.info(`Email sent to ${to} via Graph: ${subject}`);
      return result;
    }
  } catch (e) {
    // A configured-but-failing Graph send must propagate so the queue retries.
    if (String(e.message) !== 'Graph not configured') throw e;
  }

  // 2. SMTP fallback.
  const transport = await getTransporter();
  if (!transport) {
    log.info(`[EMAIL mock] To: ${to} | Subject: ${subject}`);
    log.debug(`[EMAIL mock] Body: ${text?.slice(0, 200)}`);
    return { mock: true };
  }

  const { getDb } = await import('../db.js');
  const addr = getDb().prepare("SELECT value FROM settings WHERE key='email_from_address'").get()?.value
    || process.env.SMTP_FROM || 'appcrane@example.com';
  const from = fromName ? `${JSON.stringify(fromName)} <${addr}>` : addr;

  const result = await transport.sendMail({
    from, to, subject, text, html,
    ...(replyTo && { replyTo }),
    ...(attachments?.length && {
      attachments: attachments.map(a => ({
        filename: a.filename,
        content: a.content,
        encoding: 'base64',
        contentType: a.contentType || 'application/octet-stream',
      })),
    }),
  });
  log.info(`Email sent to ${to} via SMTP: ${subject}`);
  return result;
}

/**
 * Recipients for an app-scoped SECURITY notice (v2.44.0).
 *
 * Deliberately NOT notification_configs: those are per-user opt-ins for deploy
 * and health noise, and a security notice must not be something the person
 * being alerted about can quietly switch off. Deliberately not "every platform
 * admin" either — on a box with dozens of apps that trains admins to filter the
 * alert away, and the people who can actually judge "should this key have been
 * read?" are the app's owners.
 *
 * Falls back to platform admins only when the app has NO active owner, because
 * the alternative is an app whose secrets can be read with nobody told at all.
 */
function securityRecipients(db, appId) {
  const owners = db.prepare(`
    SELECT DISTINCT u.email FROM app_user_roles r
    JOIN users u ON u.id = r.user_id
    WHERE r.app_id = ? AND r.app_role = 'owner'
      AND u.active = 1 AND u.email IS NOT NULL AND u.email != ''
  `).all(appId).map(r => r.email);
  if (owners.length) return owners;
  return db.prepare(`
    SELECT email FROM users
    WHERE role = 'platform_admin' AND active = 1 AND email IS NOT NULL AND email != ''
  `).all().map(r => r.email);
}

// Cap the key list in the body. The subject already carries the true count, and
// a 400-key env would otherwise produce an unreadable mail that some gateways
// truncate mid-list — which reads as if fewer keys were taken than really were.
const MAX_KEYS_LISTED = 40;

/**
 * Tell an app's owners that someone read their secrets in plaintext (v2.44.0).
 *
 * v2.43.0 added the `env-reveal` audit event and the MCP path already logged
 * `secret-reveal`, so the RECORD existed — but nobody was told, which makes it
 * forensics rather than detection: you learn who took the keys only once you
 * already know to go looking. This is the "new sign-in on your account" mail —
 * its whole value is that it reaches a human unprompted.
 *
 * ONE mail per reveal event, listing every key. A reveal of 20 keys is one
 * decision by one person at one moment; 20 mails would be the same information
 * shaped so nobody reads it.
 *
 * The actor is NOT excluded from the recipients. If an owner reveals their own
 * app's secrets the mail is redundant to them — but a stolen owner session is
 * exactly the case this must catch, and the account holder is the only person
 * who can say "that was not me". The caller is responsible for coalescing
 * repeats so ordinary work does not become a mail storm.
 */
export async function notifySecretReveal(app, env, actor, keys) {
  const { getDb } = await import('../db.js');
  const db = getDb();

  const recipients = securityRecipients(db, app.id);
  if (!recipients.length) {
    log.error(`SECRET REVEAL on ${app.slug}/${env} could not be notified: no owner and no platform admin has an email address`);
    return;
  }

  const subject = `[AppCrane] SECRET REVEAL - ${app.slug} ${env} (${keys.length} key(s))`;

  const who = actor?.email || `user id ${actor?.id ?? 'unknown'}`;
  let body = `Someone read the PLAINTEXT values of environment variables.\n\n`;
  body += `App: ${app.name} (${app.slug})\n`;
  body += `Environment: ${env}\n`;
  body += `Read by: ${who}\n`;
  body += `Time: ${new Date().toISOString()}\n`;
  body += `Keys revealed (${keys.length}):\n`;
  for (const k of keys.slice(0, MAX_KEYS_LISTED)) body += `  - ${k}\n`;
  if (keys.length > MAX_KEYS_LISTED) body += `  ... and ${keys.length - MAX_KEYS_LISTED} more\n`;
  body += `\nIf this was expected, no action is needed.\n`;
  body += `If it was not, treat every key listed above as exposed and rotate it.\n`;
  body += `The full record is in the app's audit log (action: env-reveal).\n`;
  const html = brandedFromText({
    text: body,
    preheader: `${who} read ${keys.length} secret value(s) of ${app.slug} ${env}.`,
    cta: { label: 'Open the app', url: appPageUrl(app.slug) },
    footer: `You get this because you own ${app.slug}, or administer this AppCrane and the app has no owner.`,
  });

  for (const to of recipients) {
    // Platform identity, not app.name: a notice ABOUT an app must not look like
    // it came FROM that app, or a compromised app could pass off forgeries as
    // AppCrane security mail.
    await sendEmail({ to, subject, text: body, html, fromName: 'AppCrane Security' }).catch(e => {
      log.error(`Failed to send secret-reveal notification to ${to}: ${e.message}`);
    });
  }
}

const MB = (n) => `${(n / 1024 / 1024).toFixed(1)} MB`;

/**
 * Subject and body of a disk-limit notice (services/appDisk/sweep.js). kind is
 * the audit action: disk-soft-limit, disk-hard-limit-near, disk-not-mounted,
 * disk-layer-soft-limit, disk-layer-hard-limit or disk-layer-hard-limit-stop.
 */
function diskLimitText(app, env, kind, d) {
  const head = `App: ${app.name} (${app.slug})\nEnvironment: ${env}\n`;
  const time = `Time: ${new Date().toISOString()}\n`;
  if (kind === 'disk-soft-limit') {
    let text = `An app's data is over its disk soft limit.\n\n${head}`;
    text += `Used: ${MB(d.used_bytes)}\n`;
    if (d.peak_used_bytes != null) text += `Peak in the last 24 h: ${MB(d.peak_used_bytes)} at ${d.peak_used_at}\n`;
    text += `Soft limit: ${MB(d.soft_bytes)}\nHard limit: ${MB(d.hard_bytes)}\n${time}`;
    text += `\nUsage is measured every 5 minutes, so a short-lived burst shows in this mail and in the\n24 h peak on the app page, not necessarily in its current value.\n`;
    text += d.enforced
      ? `\nThe hard limit is enforced: this env's /data is a fixed-size disk image, and a write past\n${MB(d.hard_bytes)} fails with "no space left on device" in this app only.\n`
      : `\nThe hard limit is NOT enforced (advisory): this env is not on a disk image yet, so nothing\nstops the app from writing more. The host filesystem is shared, so an app that keeps\ngrowing can fill the disk and take every other app on this box down with it.\n`;
    text += `\nACTION: reclaim space in the app's /data, or raise the soft and hard limits\n(app page > Resources > Disk) if this usage is legitimate.\n`;
    if (!d.enforced) text += `A platform admin can enforce the hard limit with "Convert to a disk image" there.\n`;
    return { subject: `[AppCrane] DISK SOFT LIMIT - ${app.slug} ${env} (${MB(d.used_bytes)} of ${MB(d.soft_bytes)})`, text };
  }
  if (kind === 'disk-hard-limit-near') {
    let text = `An app's disk image is nearly full.\n\n${head}`;
    text += `Used: ${MB(d.used_bytes)}\nFree: ${MB(d.avail_bytes)}\nFilesystem size: ${MB(d.fs_bytes)}\nHard limit: ${MB(d.hard_bytes)}\n${time}`;
    text += `\nWhen the image is full, every write the app makes to /data fails with\n"no space left on device". Other apps are not affected.\n`;
    text += `\nACTION: reclaim space in the app's /data, or have a platform admin raise the\nhard limit (app page > Resources > Disk), which grows the image while it runs.\n`;
    return { subject: `[AppCrane] DISK NEARLY FULL - ${app.slug} ${env} (${MB(d.used_bytes)} of ${MB(d.fs_bytes)})`, text };
  }
  if (kind === 'disk-not-mounted') {
    let text = `An app's disk image is NOT MOUNTED at its data directory.\n\n${head}`;
    text += `Image file present: ${d.image ? 'yes' : 'no'}\nMount unit present: ${d.unit ? 'yes' : 'no'}\nHard limit: ${MB(d.hard_bytes)}\n${time}`;
    text += `\nAppCrane refuses to start this env's container until the image is mounted, so the app\ndoes not write into the empty directory underneath. If it is running now, its /data\nis not its real data.\n`;
    text += `\nACTION: deploy again or use Restart on the app page: both mount the image first.\nIf that fails, a platform admin checks the mount unit on the server (systemctl status).\n`;
    return { subject: `[AppCrane] DISK IMAGE NOT MOUNTED - ${app.slug} ${env}`, text };
  }
  if (kind === 'disk-layer-hard-limit') {
    let text = `An app container's writable layer is over its HARD limit and was not stopped yet.\n\n${head}`;
    text += `Writable layer: ${MB(d.layer_bytes)}\nLayer hard limit: ${MB(d.layer_hard_bytes)}\nNot stopped because: ${d.not_stopped_because}\n${time}`;
    text += `\nAppCrane stops the container at the next disk sweep (every 5 minutes) once that has cleared.\n`;
    text += `\nACTION: make the app write its files under /data, or raise the layer limits.\n`;
    return { subject: `[AppCrane] CONTAINER LAYER HARD LIMIT - ${app.slug} ${env} (${MB(d.layer_bytes)})`, text };
  }
  if (kind === 'disk-layer-soft-limit') {
    let text = `An app container's writable layer is over its soft limit.\n\n${head}`;
    text += `Writable layer: ${MB(d.layer_bytes)}\nLayer soft limit: ${MB(d.layer_soft_bytes)}\nLayer hard limit: ${MB(d.layer_hard_bytes)}\n${time}`;
    text += `\nThe app is writing outside /data (and outside its declared volumes), into the\ncontainer's own filesystem. That space is lost at the next deploy or restart.\n`;
    text += `At the hard limit AppCrane stops the container.\n`;
    text += `\nACTION: make the app write its files under /data, or clear its temporary files.\n`;
    return { subject: `[AppCrane] CONTAINER LAYER SOFT LIMIT - ${app.slug} ${env} (${MB(d.layer_bytes)})`, text };
  }
  let text = `An app container was STOPPED: its writable layer reached the hard limit.\n\n${head}`;
  text += `Writable layer: ${MB(d.layer_bytes)}\nLayer hard limit: ${MB(d.layer_hard_bytes)}\n${time}`;
  text += `\nThe app was writing outside /data, into the container's own filesystem, which is\non the shared host disk. It stays stopped until it is recreated.\n`;
  text += `\nACTION: deploy again or use Restart on the app page: both recreate the container with a\nfresh layer. Then make the app write its files under /data, or raise the layer limits.\n`;
  return { subject: `[AppCrane] CONTAINER STOPPED (LAYER HARD LIMIT) - ${app.slug} ${env}`, text };
}

export function diskLimitMail(app, env, kind, d) {
  const { subject, text } = diskLimitText(app, env, kind, d);
  return {
    subject,
    text,
    html: brandedFromText({
      text,
      preheader: `${text.split('\n')[0]} ${app.slug} ${env}.`,
      cta: { label: 'Open the app', url: appPageUrl(app.slug) },
      footer: `You get this because you own ${app.slug} or are a platform admin of this AppCrane.`,
    }),
  };
}

/**
 * Tell an app's owners AND the platform admins that an app env crossed a disk
 * limit. Platform admins are on it because an unenforced limit or a writable
 * layer is space taken from the shared host filesystem.
 */
export async function notifyDiskLimit(app, env, kind, detail) {
  const { getDb } = await import('../db.js');
  const db = getDb();

  const admins = db.prepare(`
    SELECT email FROM users
    WHERE role = 'platform_admin' AND active = 1 AND email IS NOT NULL AND email != ''
  `).all().map(r => r.email);
  const { filterRecipients } = await import('./alertPrefs.js');
  const recipients = filterRecipients(db, [...new Set([...securityRecipients(db, app.id), ...admins])], app.id, 'disk');
  if (!recipients.length) return;

  const { subject, text, html } = diskLimitMail(app, env, kind, detail);
  for (const to of recipients) {
    await sendEmail({ to, subject, text, html, fromName: 'AppCrane Security' }).catch(e => {
      log.error(`Failed to send ${kind} notification to ${to}: ${e.message}`);
    });
  }
}

export async function notifyDeploy(app, env, version, status, errorMsg) {
  const { getDb } = await import('../db.js');
  const db = getDb();

  if (status === 'failed') {
    const { previewOf } = await import('./previews/store.js');
    const { sendPlatformAlert, appLabel, appPageUrl: pageUrl } = await import('./platformChat.js');
    // Not the reason: it comes from the deploy log, which is the owner's.
    if (!previewOf(app.id, db)) {
      sendPlatformAlert(`deploy_failed_${env === 'production' ? 'production' : 'sandbox'}`, {
        key: `${app.id}:${env}`, title: `${appLabel(app)}: ${env} deploy failed`,
        lines: ['The app owner can see why in the deploy log.'],
        url: pageUrl(app.slug), button: 'Open the app',
      }, { db });
    }
  }

  const eventCol = status === 'success' ? 'on_deploy_success' : 'on_deploy_fail';

  const configs = db.prepare(`
    SELECT nc.email, nc.user_id, u.role FROM notification_configs nc LEFT JOIN users u ON u.id = nc.user_id
    WHERE nc.app_id = ? AND nc.${eventCol} = 1
  `).all(app.id);

  const icon = status === 'success' ? 'OK' : 'FAILED';
  const subject = `[AppCrane] ${app.slug} ${env} deploy ${icon}`;

  let body = `App: ${app.name} (${app.slug})\n`;
  body += `Environment: ${env}\n`;
  body += `Version: ${version}\n`;
  body += `Status: ${status.toUpperCase()}\n`;
  body += `Time: ${new Date().toISOString()}\n`;

  // The failure text comes from the deploy log, which is the app owner's and
  // platform admins'. An address someone else once saved still hears that the
  // deploy failed, not why.
  const { isAppOwnerOrPlatformAdmin } = await import('./permissions.js');
  let why = '';
  if (errorMsg && status === 'failed') {
    const { explainDeployFailure } = await import('./deployFailure.js');
    const last = db.prepare('SELECT status, failure_reason, log FROM deployments WHERE app_id = ? AND env = ? ORDER BY id DESC LIMIT 1').get(app.id, env);
    const mine = last?.status === 'failed' && last.failure_reason && errorMsg.startsWith(last.failure_reason.slice(0, 200));
    const f = explainDeployFailure(mine ? last : { status: 'failed', failure_reason: errorMsg, log: '' });
    if (f.code !== 'unknown') why = `${f.title}. ${f.detail}\n\nWhat to do:\n\n${f.fixes.map((x) => `- ${x}`).join('\n')}\n\n`;
  }
  const message = (config) => {
    const full = !errorMsg || isAppOwnerOrPlatformAdmin({ id: config.user_id, role: config.role }, app);
    const text = errorMsg ? `${body}\n${full ? `${why}Error: ${errorMsg.slice(0, 1500)}` : 'The app owner can see why in the deploy log.'}\n` : body;
    return { text, html: brandedFromText({
      text,
      preheader: `${app.slug} ${env} deploy of ${version}: ${status}.`,
      cta: { label: 'Open the app', url: appPageUrl(app.slug) },
      footer: `You get this because ${app.slug}'s deploy notifications are sent to this address.`,
    }) };
  };

  for (const config of configs) {
    // v2.21.29: send as the app's own name ("AgentClub <appcrane@example.com>").
    // Without fromName the transport emits no display name and the recipient's
    // client falls back to the shared mailbox's directory name ("AIMI"), so
    // every app's notifications looked identical. The address stays
    // platform-controlled — only the display name is per-app.
    const { text, html } = message(config);
    await sendEmail({ to: config.email, subject, text, html, fromName: app.name }).catch(e => {
      log.error(`Failed to send deploy notification to ${config.email}: ${e.message}`);
    });
  }
}

export async function notifyHealthChange(appId, env, status) {
  const { getDb } = await import('../db.js');
  const db = getDb();

  const eventCol = status === 'down' ? 'on_app_down' : 'on_app_recovered';

  const { filterRecipients } = await import('./alertPrefs.js');
  const configs = filterRecipients(db, db.prepare(`
    SELECT nc.email FROM notification_configs nc
    WHERE nc.app_id = ? AND nc.${eventCol} = 1
  `).all(appId), appId, 'outage');

  const app = db.prepare('SELECT * FROM apps WHERE id = ?').get(appId);
  if (!app) return;

  const icon = status === 'down' ? 'DOWN' : 'RECOVERED';
  const { sendPlatformAlert, appLabel } = await import('./platformChat.js');
  sendPlatformAlert('app_down', {
    // No key: this runs once per change, and a second "down" must not be dropped after a "back up".
    title: `${appLabel(app)} (${env}) is ${status === 'down' ? 'down' : 'back up'}`,
    url: appPageUrl(app.slug), button: 'Open the app',
  }, { db });
  const subject = `[AppCrane] ${app.slug} ${env} is ${icon}`;

  let body = `App: ${app.name} (${app.slug})\n`;
  body += `Environment: ${env}\n`;
  body += `Status: ${icon}\n`;
  body += `Time: ${new Date().toISOString()}\n`;

  if (status === 'down') {
    body += `\nACTION REQUIRED: Check app logs and consider rollback.\n`;
  }
  const html = brandedFromText({
    text: body,
    preheader: `${app.slug} ${env} is ${icon}.`,
    cta: { label: 'Open the app', url: appPageUrl(app.slug) },
    footer: `You get this because ${app.slug}'s health notifications are sent to this address.`,
  });

  for (const config of configs) {
    // v2.21.29: send as the app's own name ("AgentClub <appcrane@example.com>").
    // Without fromName the transport emits no display name and the recipient's
    // client falls back to the shared mailbox's directory name ("AIMI"), so
    // every app's notifications looked identical. The address stays
    // platform-controlled — only the display name is per-app.
    await sendEmail({ to: config.email, subject, text: body, html, fromName: app.name }).catch(e => {
      log.error(`Failed to send health notification to ${config.email}: ${e.message}`);
    });
  }
}

export const RESTART_LOOP_MAIL_SOURCE = 'restart-loop';

/**
 * Tell an app's owners that one of its environments is in a restart loop
 * (restartIncidents.js). Platform admins instead when the app has no owner, as
 * securityRecipients does. One mail per loop episode per recipient: the
 * idempotency key carries the episode, so a retry or a second trip inside the
 * same episode never mails again.
 */
export async function notifyRestartLoop({ db, appId, env, episode, rule, restarts, lastSummary, lastAt, nextRestartAt }) {
  const { enqueueEmail } = await import('./emailQueue.js');
  const { appOwners, platformAdmins } = await import('./memoryAdmissionMail.js');
  const { dashboardBaseUrl } = await import('./vulnRequests.js');
  const app = db.prepare('SELECT id, name, slug FROM apps WHERE id = ?').get(appId);
  if (!app) return [];
  const { sendPlatformAlert, appLabel } = await import('./platformChat.js');
  sendPlatformAlert('app_down', {
    key: `loop:${appId}:${env}:${episode}`, title: `${appLabel(app)} (${env}) is restarting in a loop`,
    lines: [`AppCrane restarted it ${restarts} times recently and now waits longer between restarts.`],
    url: appPageUrl(app.slug), button: 'Open the app',
  }, { db });
  const owners = appOwners(db, appId);
  const seen = new Set();
  const people = (owners.length ? owners : platformAdmins(db)).filter(u => {
    const k = u.email.trim().toLowerCase();
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  if (!people.length) {
    log.error(`RESTART LOOP on ${app.slug}/${env} could not be notified: no owner and no platform admin has an email address`);
    return [];
  }
  const { filterRecipients } = await import('./alertPrefs.js');
  const wanted = filterRecipients(db, people, appId, 'outage');
  const subject = `[AppCrane] ${app.slug} (${env}) is restarting in a loop`;
  let body = `AppCrane restarted ${app.name} (${app.slug}, ${env}) ${restarts} times recently, which trips the rule "${rule}".\n\n`;
  body += `Last restart: ${lastAt || 'unknown'} UTC\n`;
  body += `Cause: ${lastSummary || 'not recorded'}\n\n`;
  body += `AppCrane marked this environment unstable and stopped restarting it right away. The next automatic restart is not before ${nextRestartAt} UTC, and each one after that waits twice as long.\n`;
  body += `A deploy or a manual restart clears this, and so does an hour with the app healthy and no restarts.\n\n`;
  body += `Restart history with memory, exit state and the last log lines: ${dashboardBaseUrl()}/app?slug=${encodeURIComponent(app.slug)}\n`;
  const sent = [];
  for (const u of wanted) {
    try {
      const why = `You get this because you ${owners.length ? 'own' : 'administer the AppCrane that runs'} ${app.slug}.`;
      enqueueEmail({
        appId, env, to: u.email, source: RESTART_LOOP_MAIL_SOURCE, fromName: 'AppCrane',
        subject, text: `Hi${u.name ? ` ${u.name}` : ''},\n\n${body}\n${why}\n`,
        html: brandedFromText({
          text: `Hi${u.name ? ` ${u.name}` : ''},\n\n${body}`,
          preheader: `${app.slug} (${env}) restarted ${restarts} times; automatic restarts are slowed down.`,
          cta: { label: 'Open restart history', url: appPageUrl(app.slug) },
          footer: why,
        }),
        idempotencyKey: `${RESTART_LOOP_MAIL_SOURCE}:${env}:${episode}:${u.email.trim().toLowerCase()}`,
      });
      sent.push(u.email);
    } catch (e) {
      log.warn(`[restart-loop] mail to ${u.email} skipped: ${e.message}`);
    }
  }
  return sent;
}
