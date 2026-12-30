import { useCallback, useState } from 'react'
import { AppFrame } from './AppFrame'
import { AppPicker } from '../components/AppPicker'

/**
 * v2.15.0: multi-app tabs. Renders a tab strip plus one <AppFrame> per open app,
 * all kept mounted (hidden except the active one) so switching tabs is instant
 * and never reloads. Mounted persistently in Layout, so the iframes stay alive
 * even while you're on other dashboard pages.
 */

export interface OpenApp { slug: string; name: string; hasIcon?: boolean }

interface Props {
  tabs: OpenApp[]
  activeSlug: string | null
  onSelect: (slug: string) => void
  onClose: (slug: string) => void
  /** Opens the launcher tab (bare /launch). */
  onLaunch: () => void
}

export function AppTabs({ tabs, activeSlug, onSelect, onClose, onLaunch }: Props) {
  // Apps whose own topbar is hidden. The tab strip hides with it while that app
  // is the one shown; "Show topbar" in the app's thin strip brings back both.
  const [folded, setFolded] = useState<string[]>([])
  const onFoldChange = useCallback((slug: string, on: boolean) => {
    setFolded(f => (on ? [...f.filter(s => s !== slug), slug] : f.filter(s => s !== slug)))
  }, [])
  const close = (slug: string) => { onFoldChange(slug, false); onClose(slug) }
  const stripHidden = activeSlug !== null && folded.includes(activeSlug)

  // v2.32.0: with nothing open, show the apps this user can actually open as
  // tiles instead of telling them to go find the sidebar. `onSelect` already
  // navigates to /launch/<slug>, which opens the tab.
  if (tabs.length === 0) {
    return <AppPicker onOpen={onSelect} />
  }
  return (
    <div className="app-tabs">
      <div className="app-tabs-bar" role="tablist" style={stripHidden ? { display: 'none' } : undefined}>
        {activeSlug === null ? (
          <div role="tab" aria-selected className="app-tab active" title="Applications">
            <span className="app-tab-name">Applications</span>
            <button
              className="app-tab-close"
              onClick={() => onSelect(tabs[tabs.length - 1].slug)}
              aria-label="Close Applications"
              title="Close Applications"
            >×</button>
          </div>
        ) : (
          <button className="app-tab app-tab-new" onClick={onLaunch} aria-label="Open Applications" title="Open Applications">+</button>
        )}
        {tabs.map(t => (
          <div
            key={t.slug}
            role="tab"
            aria-selected={t.slug === activeSlug}
            className={'app-tab' + (t.slug === activeSlug ? ' active' : '')}
            onClick={() => onSelect(t.slug)}
            title={t.name}
          >
            {t.hasIcon && <img className="app-tab-ico" src={`/api/apps/${t.slug}/icon`} alt="" />}
            <span className="app-tab-name">{t.name}</span>
            <button
              className="app-tab-close"
              onClick={e => { e.stopPropagation(); close(t.slug) }}
              aria-label={`Close ${t.name}`}
              title={`Close ${t.name}`}
            >×</button>
          </div>
        ))}
      </div>
      <div className="app-tabs-body">
        {tabs.map(t => (
          <AppFrame key={t.slug} slug={t.slug} active={t.slug === activeSlug} onClose={() => close(t.slug)} onFoldChange={onFoldChange} />
        ))}
        {activeSlug === null && (
          <div className="app-tabs-launch"><AppPicker onOpen={onSelect} /></div>
        )}
      </div>
    </div>
  )
}
