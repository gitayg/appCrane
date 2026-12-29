// Which door an AI agent uses. An agent without the MCP connection sees an app's
// address, opens the server, gets the sign-in page and a 401 from /api, and starts
// guessing at the API. The 401, GET /api/mcp and /llms.txt say what to do instead.
// Nothing here names an app, a person or a version.
import { craneBaseUrl } from './stepUp.js';
import { errorPageBrand } from './branding.js';
import { agentAccessOn } from './agentKey.js';

export const mcpUrl = () => `${craneBaseUrl()}/api/mcp`;

// An agent cannot add an MCP server to a session that is already running: only the
// person can, and most clients load it when a session starts. So both texts are steps
// to hand to the person, not something for the agent to try.
const steps = (url) => [
  `claude.ai (web, desktop, mobile, and Claude Code on the web): Settings, Connectors, Add custom connector, ${url}, then sign in.`,
  `Claude Code on a computer: run \`claude mcp add --transport http appcrane ${url}\`, then /mcp to sign in.`,
  `Any other AI client: add ${url} as a remote (HTTP) MCP server.`,
];

const askCommand = () => `curl -sS -X POST ${craneBaseUrl()}/api/agent-access/requests -H "content-type: application/json" -d '{"agent":"<your name>","app":"<the app, if you know it>"}'`;

const asking = () => { try { return agentAccessOn(); } catch (_) { return false; } };

export const agentHint = () => (asking()
  ? `AI agents: ask for access and carry on in this session. Run: ${askCommand()} The answer has a link for the person to approve and says what to do next. If you already have the appcrane_* tools of the MCP server at ${mcpUrl()}, use those instead.`
  : connectorHint());

const connectorHint = () =>
  `AI agents: this is not the way in. Apps here are read, changed and deployed with the appcrane_* tools of the MCP server at ${mcpUrl()}. If you have those tools, use them. If you do not, you cannot add them yourself: stop probing this server and give the person these steps. ${steps(mcpUrl()).map((s, i) => `(${i + 1}) ${s}`).join(' ')} Then they start a new session, which has the tools.`;

export function llmsTxt() {
  const name = errorPageBrand()?.name || 'AppCrane';
  return `# ${name}

> This server runs an organization's internal apps. Each app has its own address below this one, behind the organization's sign-in.

## If you are an AI agent working on an app that is hosted here

Apps are read, changed and deployed with the appcrane_* tools of this MCP server: ${mcpUrl()}

If you have those tools, start with \`appcrane_list_apps\` and \`appcrane_get_guide\`. Deploy to sandbox first, and to production when the person asks.

${asking() ? `If you do not have them, ask for access. You need no connector and no new session:

    ${askCommand()}

The answer has a link to show the person, and the steps after it. They approve in their browser, and you get access to one app's sandbox for a few hours. Do not probe this server's pages or its /api instead.

## The lasting way

For the appcrane_* tools in every session, the person adds a connector once. You` : 'If you do not have them, you'} cannot add them to a running session. Do not probe this server's pages or its /api: they answer with a sign-in page or a 401. Give the person these steps, then ask them to start a new session:

${steps(mcpUrl()).map((s) => `- ${s}`).join('\n')}

The person signs in with their browser. No API key is needed, and an agent sees only what that person may see.
`;
}
