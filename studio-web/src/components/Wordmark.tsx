import { useBranding } from '../lib/branding'

/** The name in the dashboard's corner: the customer's logo and name when set, else AppCrane. */
export function Wordmark({ compact = false }: { compact?: boolean }) {
  const { name, logo_url } = useBranding()
  if (!name && !logo_url) return <>App<span style={{ color: 'var(--accent)' }}>Crane</span></>
  return (
    <span className="wordmark" title={name || undefined}>
      {logo_url && <img src={logo_url} alt={name ? '' : 'Home'} />}
      {name && !(compact && logo_url) && <span className="wordmark-name">{compact ? name.slice(0, 2) : name}</span>}
    </span>
  )
}
