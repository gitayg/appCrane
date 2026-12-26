import { useSyncExternalStore } from 'react'

/**
 * The customer's own name, logo and colour (GET /api/branding, open to all:
 * the sign-in page needs it before anyone has signed in). All null without a
 * licence, and AppCrane's own look applies. The last answer is kept in
 * localStorage so a reload does not flash AppCrane's look first.
 */
export type Branding = { name: string | null; accent: { light: string; dark: string } | null; logo_url: string | null }

const NONE: Branding = { name: null, accent: null, logo_url: null }
const KEY = 'cc_branding'
const HEX = /^#[0-9a-f]{6}$/i

/** Only values this page can use safely: a stored or answered value is never put in CSS or a URL unchecked. */
export function cleanBranding(v: unknown): Branding {
  const b = (v && typeof v === 'object' ? v : {}) as Partial<Branding>
  const a = b.accent
  return {
    name: typeof b.name === 'string' && b.name.trim() ? b.name.trim().slice(0, 40) : null,
    accent: a && HEX.test(String(a.light)) && HEX.test(String(a.dark)) ? { light: a.light, dark: a.dark } : null,
    logo_url: typeof b.logo_url === 'string' && /^\/api\/branding\/logo(\?v=[0-9a-f]+)?$/.test(b.logo_url) ? b.logo_url : null,
  }
}

function stored(): Branding {
  try { return cleanBranding(JSON.parse(localStorage.getItem(KEY) || 'null')) } catch { return NONE }
}

let current: Branding = NONE
const listeners = new Set<() => void>()

function apply(b: Branding) {
  current = b
  let el = document.getElementById('cc-branding') as HTMLStyleElement | null
  if (!el) {
    el = document.createElement('style')
    el.id = 'cc-branding'
    document.head.appendChild(el)
  }
  // Twice :root, to win over admin.css and styles.css whatever the load order.
  el.textContent = b.accent ? `:root:root{--accent:${b.accent.dark}}:root:root[data-theme='light']{--accent:${b.accent.light}}` : ''
  // The tab says which AppCrane this is: several instances look identical otherwise.
  document.title = `${window.location.hostname} - ${b.name || 'AppCrane'}`
  listeners.forEach(l => l())
}

export async function refreshBranding() {
  try {
    const r = await fetch('/api/branding', { credentials: 'same-origin' })
    if (!r.ok) return
    const b = cleanBranding(await r.json())
    try { localStorage.setItem(KEY, JSON.stringify(b)) } catch { /* private window */ }
    apply(b)
  } catch { /* offline: keep what is shown */ }
}

/** main.tsx, before the first render. */
export function startBranding() {
  apply(stored())
  void refreshBranding()
}

const subscribe = (l: () => void) => { listeners.add(l); return () => { listeners.delete(l) } }
export const useBranding = () => useSyncExternalStore(subscribe, () => current)
