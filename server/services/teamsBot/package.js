// The Teams app a Teams admin uploads: a manifest that names this server's bot,
// and two icons. Rebuilding it changes nothing on this server.

import { readFileSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';
import AdmZip from 'adm-zip';
import { serverName } from '../mailServerName.js';

const ASSETS = join(dirname(fileURLToPath(import.meta.url)), '../../assets/teams');

export function teamsManifest(appId, version = '1.0.0') {
  return {
    $schema: 'https://developer.microsoft.com/en-us/json-schemas/teams/v1.16/MicrosoftTeams.schema.json',
    manifestVersion: '1.16', version, id: appId, packageName: 'dev.appcrane.teams',
    developer: { name: 'AppCrane', websiteUrl: 'https://appcrane.dev', privacyUrl: 'https://appcrane.dev/privacy.html', termsOfUseUrl: 'https://appcrane.dev/licence-terms.html' },
    icons: { color: 'color.png', outline: 'outline.png' },
    name: { short: 'AppCrane', full: 'AppCrane approvals and alerts' },
    description: {
      short: 'Approve releases and access, and hear when an app needs you.',
      full: `Posts alerts from the AppCrane server ${serverName()} to the channels a platform admin chooses, and lets people approve or reject from the message. It reads only messages that mention it.`,
    },
    accentColor: '#2563EB',
    bots: [{ botId: appId, scopes: ['team'], supportsFiles: false, isNotificationOnly: false }],
    permissions: ['identity', 'messageTeamMembers'],
  };
}

export function teamsPackage(appId) {
  const zip = new AdmZip();
  zip.addFile('manifest.json', Buffer.from(JSON.stringify(teamsManifest(appId), null, 2)));
  for (const f of ['color.png', 'outline.png']) zip.addFile(f, readFileSync(join(ASSETS, f)));
  return zip.toBuffer();
}
