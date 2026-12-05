import type { RefObject } from 'react'
import { proSlot, RequiresPro } from './proSlot'
import type { PeekCtx } from '../../hooks/usePeek'
import type { CoderAvailability } from '../coder/api'

// Every AppCrane Pro component the public SPA places, by overlay path.

export const SiemSinks = proSlot<Record<string, never>>('../siem/SiemSinks.tsx', 'SiemSinks', 'SIEM and log streaming',
  'Stream AppCrane\'s audit events to a SIEM (Splunk, Elastic, Datadog, Sentinel, syslog over TLS, S3). Existing destinations and their positions are kept; delivery is stopped until Pro is installed.')

export const AppAuditStreams = proSlot<{ slug: string; onMsg: (m: { text: string; ok: boolean }) => void }>(
  '../appAudit/AppAuditStreams.tsx', 'AppAuditStreams', 'Streams to your SIEM',
  'Send this app\'s audit events to your own SIEM. Existing streams are kept; delivery is stopped until Pro is installed.')

export const ContainerRuntimeCard = proSlot<Record<string, never>>('../containerRuntime/ContainerRuntimeCard.tsx', 'ContainerRuntimeCard', 'Container runtime (gVisor)',
  'Run apps under gVisor (runsc), a user-space kernel between each app and the host. Without Pro apps run under runc; an app set to runsc (platform default, app override or plan floor) is refused at its next start, never run on runc.')

export const CoderEgressCard = proSlot<Record<string, never>>('../egress/CoderEgressCard.tsx', 'CoderEgressCard', 'Coder and helper outbound access',
  'Log or restrict where the coder and other AI helper containers connect. Without Pro there is no egress proxy: helpers start without it, and while the coder egress mode is enforce they are refused.')

export const AppEgressCard = proSlot<{ slug: string; isPlatformAdmin: boolean; reload: number; onMsg: (m: { text: string; ok: boolean }) => void }>(
  '../egress/AppEgressCard.tsx', 'AppEgressCard', 'Outbound access (egress)',
  'Limit this app\'s outbound connections to the hosts its egress grants name. Without Pro an app with enforcement on is refused at its next start, never started open; the running container is left alone.')

export const ClaudeTokenCard = proSlot<Record<string, never>>('../ClaudeTokenCard.tsx', 'ClaudeTokenCard', 'Claude subscription token',
  'Let the coder, Ask and AppStudio bill your own Claude subscription. A token you saved is kept; nothing uses it until Pro is installed.')

export const PlatformAnthropicKeyCard = proSlot<Record<string, never>>('../PlatformAnthropicKeyCard.tsx', 'PlatformAnthropicKeyCard', 'Anthropic API key',
  'The platform key the coder, Ask and AppStudio fall back to. A stored key is kept (encrypted) and still moved out of .env at boot; nothing uses it until Pro is installed.')

/** The props AppFrame passes the coder panel (its own Props in the overlay's coder/CoderPanel.tsx). */
export interface CoderPanelProps {
  slug: string
  appName: string
  open: boolean
  onClose: () => void
  top: number
  width?: number
  canRelease: boolean
  availability: CoderAvailability | null
  peekActive: boolean
  peekCtx: PeekCtx | null
  onPickStart: () => void
  onPickStop: () => void
  onPeekConsumed: () => void
  iframeRef?: RefObject<HTMLIFrameElement | null>
  frameKey?: string
  sessionId?: string | null
  viewerId?: number | null
}

const CODER_WHAT = 'The coder edits this app\'s code in a container beside it and releases the result. Sessions and their saved work are kept until Pro is installed.'

/** Without Pro: the docked panel, when opened, says the coder needs Pro instead of starting a session. */
function CoderPanelRequiresPro({ open, onClose, top, width = 460 }: CoderPanelProps) {
  if (!open) return null
  return (
    <aside className="coder-panel" style={{ width, top }} data-testid="coder-requires-pro">
      <header className="coder-head">
        <span className="coder-title">Coder</span>
        <span className="coder-head-right">
          <button type="button" className="coder-close" onClick={onClose} title="Close">×</button>
        </span>
      </header>
      <RequiresPro title="Coder" what={CODER_WHAT} />
    </aside>
  )
}

export const CoderPanel = proSlot<CoderPanelProps>('../coder/CoderPanel.tsx', 'CoderPanel', 'Coder', CODER_WHAT, CoderPanelRequiresPro)
