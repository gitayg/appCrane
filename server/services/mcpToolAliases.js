// Old tool names kept working after the v2.11.0 rename so existing agents and
// saved scripts don't break — accepted on call, no longer advertised.
// callTool (mcpTools.js) and the behaviour detector (mcpBehaviour/index.js)
// both resolve through this one table, so an alias is judged as the tool it runs.
export const TOOL_NAME_ALIASES = Object.freeze({
  appcrane_set_env:       'appcrane_set_secret',
  appcrane_get_env:       'appcrane_get_secret',
  appcrane_set_data_blob: 'appcrane_cp',
  appcrane_upload:        'appcrane_cp',
});

/** The tool an AppCrane tool name runs: the canonical name for an alias, else the name. */
export function canonicalToolName(name) {
  return Object.hasOwn(TOOL_NAME_ALIASES, name) ? TOOL_NAME_ALIASES[name] : name;
}
