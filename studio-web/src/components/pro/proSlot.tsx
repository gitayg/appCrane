/// <reference types="vite/client" />
import { lazy, Suspense, type ComponentType } from 'react'

// AppCrane Pro UI. The Pro package installs these files at their own paths
// (the "AppCrane Pro overlay" block of .gitignore); a public build has none of
// them. import.meta.glob lists only the ones present, so the SPA builds either
// way and a missing one renders "Requires AppCrane Pro" in its place. Never
// import an overlay file directly: the build fails without the package.

const OVERLAY = import.meta.glob<Record<string, ComponentType<never>>>([
  '../siem/SiemSinks.tsx',
  '../appAudit/AppAuditStreams.tsx',
  '../containerRuntime/ContainerRuntimeCard.tsx',
  '../egress/CoderEgressCard.tsx',
  '../egress/AppEgressCard.tsx',
  '../coder/CoderPanel.tsx',
  '../ClaudeTokenCard.tsx',
  '../PlatformAnthropicKeyCard.tsx',
])

const CONTACT = 'https://appcrane.dev/contact.html'

export function RequiresPro({ title, what }: { title: string; what: string }) {
  return (
    <div className="card" data-testid="requires-pro">
      <h3 style={{ marginTop: 0 }}>{title}</h3>
      <p style={{ fontSize: '.85rem', color: 'var(--text-dim)', margin: 0 }}>
        Requires AppCrane Pro. {what}{' '}
        <a href={CONTACT} target="_blank" rel="noopener noreferrer">Request a licence key</a>
      </p>
    </div>
  )
}

/**
 * The overlay component `name` exported by `path`, or, when it is not
 * installed, `fallback` (a component taking the same props) or else the
 * RequiresPro notice.
 */
export function proSlot<P extends object>(path: string, name: string, title: string, what: string, fallback?: ComponentType<P>): ComponentType<P> {
  const load = OVERLAY[path]
  if (!load) return fallback ?? (() => <RequiresPro title={title} what={what} />)
  type Loose = ComponentType<Record<string, unknown>>
  const Lazy = lazy(() => load().then(m => ({ default: m[name] as unknown as Loose })))
  return (props: P) => <Suspense fallback={null}><Lazy {...(props as Record<string, unknown>)} /></Suspense>
}
