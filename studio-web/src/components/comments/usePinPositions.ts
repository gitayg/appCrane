import { useEffect, useRef, useState } from 'react'
import { setVisibleInterval } from '../../utils/visibleInterval'

type Rect = { left: number; top: number; width: number; height: number } | null
/** `path`: the page the frame shows, null while unknown. `rects`: by selector, in the frame's own coordinates. */
export interface FrameLook { path: string | null; rects: Record<string, Rect> }

const EVERY_MS = 200
const EMPTY: FrameLook = { path: null, rects: {} }

/**
 * Where each selector is in the app's frame right now, so pins follow scrolling
 * and re-rendering. An app under the dashboard's own host is read directly; one
 * on its own host answers through the picker page AppCrane serves there
 * (server/assets/app-picker.js), which reports positions only.
 */
export function usePinPositions(iframeRef: React.RefObject<HTMLIFrameElement | null>, selectors: string[], on: boolean, frameKey: string): FrameLook {
  const [look, setLook] = useState<FrameLook>(EMPTY)
  const wanted = useRef(selectors)
  wanted.current = selectors

  useEffect(() => {
    if (!on) { setLook(EMPTY); return }
    let last = ''
    const put = (next: FrameLook) => {
      const s = JSON.stringify(next)
      if (s !== last) { last = s; setLook(next) }
    }
    let helper: HTMLIFrameElement | null = null
    let ready = false
    let origin = ''

    const readDirect = (doc: Document) => {
      const rects: FrameLook['rects'] = {}
      for (const sel of wanted.current) {
        rects[sel] = null
        try {
          const r = doc.querySelector(sel)?.getBoundingClientRect()
          if (r && (r.width || r.height)) rects[sel] = { left: r.left, top: r.top, width: r.width, height: r.height }
        } catch { /* a selector the browser cannot parse: listed, not pinned */ }
      }
      put({ path: doc.location?.pathname ?? null, rects })
    }
    const onMessage = (e: MessageEvent) => {
      if (!helper || e.origin !== origin || e.source !== helper.contentWindow) return
      const m = e.data || {}
      if (m.type === 'appcrane-picker-ready') ready = true
      if (m.type !== 'appcrane-located' || !Array.isArray(m.rects)) return
      const rects: FrameLook['rects'] = {}
      const n = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : 0)
      ;(Array.isArray(m.selectors) ? m.selectors : []).forEach((sel: unknown, i: number) => {
        const r = m.rects[i]
        rects[String(sel)] = r ? { left: n(r.left), top: n(r.top), width: n(r.width), height: n(r.height) } : null
      })
      put({ path: typeof m.path === 'string' ? m.path.slice(0, 2000) : null, rects })
    }
    window.addEventListener('message', onMessage)

    const tick = () => {
      const iframe = iframeRef.current
      if (!iframe) return
      let doc: Document | null = null
      try { doc = iframe.contentDocument } catch { doc = null }
      if (doc?.body) { readDirect(doc); return }
      if (!helper) {
        try { origin = new URL(iframe.src, location.href).origin } catch { return }
        if (origin === location.origin) return
        helper = document.createElement('iframe')
        helper.src = origin + '/__appcrane/picker'
        helper.hidden = true
        helper.tabIndex = -1
        helper.setAttribute('aria-hidden', 'true')
        document.body.appendChild(helper)
        return
      }
      if (!ready) return
      let frame = -1
      for (let i = 0; i < window.frames.length; i++) if (window.frames[i] === iframe.contentWindow) frame = i
      helper.contentWindow?.postMessage({ type: 'appcrane-locate', frame, selectors: wanted.current }, origin)
    }
    tick()
    const stop = setVisibleInterval(tick, EVERY_MS)
    return () => { stop(); window.removeEventListener('message', onMessage); helper?.remove() }
  }, [on, frameKey, iframeRef])

  return look
}
