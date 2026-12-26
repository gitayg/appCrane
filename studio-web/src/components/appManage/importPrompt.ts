import type { DataImport } from './importTypes'

/** What a coding tool needs to know to point the app at the imported data. */
export function importPrompt(slug: string, imp: DataImport): string {
  const r = imp.report
  const out = [
    `This app (${slug} on AppCrane) has moved off its old platform. Its data is now in a Postgres database that AppCrane runs. Change the code to use it.`,
    '',
    '1. In deployhub.json add "database": { "engine": "postgres" }. AppCrane then sets DATABASE_URL in the container. It uses TLS with a client certificate that is already in the URL.',
    '2. Read and write data only in the server, with the "pg" package and DATABASE_URL. Never send DATABASE_URL to the browser.',
  ]
  if (r?.source === 'supabase') out.push('3. The pages used supabase-js from the browser. Replace each supabase.from(...) call with a call to a route on this app\'s own server. Replace supabase.storage links with files served from /data/imported.')
  if (r?.source === 'anything') out.push('3. If the code uses @neondatabase/serverless, replace it with "pg": that package only talks to Neon.')
  if (r?.source === 'postgres') out.push('3. Remove the old database address from the code and the settings.')
  out.push(
    `4. AppCrane signs people in before they reach the app. Take the person from the X-AppCrane-User-Email header, not from a login page, and match it to the email column${r?.users ? ` in ${r.users.table}` : ''}.`,
    '5. Use relative links and paths: the app is served under its own path.',
  )
  if (r?.policies?.count) {
    out.push('', '6. IMPORTANT: the old database had rules for who may see which rows. They were not copied. Enforce the same rules in the server routes, where auth.uid() means the id of the signed-in person:', '', r.policies.text.trim())
  }
  out.push('', `Tables: ${(imp.result?.tables || []).map(t => t.name).join(', ')}`, '', 'Deploy to the sandbox and check each page there first.')
  return out.join('\n')
}
