import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { PeekCtx } from '../../hooks/usePeek'
import { setVisibleInterval } from '../../utils/visibleInterval'
import { useKeepFocusFromIframe } from '../../hooks/useKeepFocusFromIframe'
import { errText, relTime } from '../appManage/format'
import { commentsApi, type CommentItem, type Thread } from './api'
import { usePinPositions } from './usePinPositions'

// Comments on the page itself: numbered pins over the app's frame, and a panel
// beside it with the threads. Shown on Sandbox and on previews, to everyone who
// can open the app. The panel is docked, so the app stays visible and usable.

export const COMMENTS_DOCK_WIDTH = 340

interface Props {
  slug: string
  open: boolean
  active: boolean
  top: number
  iframeRef: React.RefObject<HTMLIFrameElement | null>
  /** The frame's URL: a new one means a new page to look at. */
  frameKey: string
  /** The address the app is opened at; page paths are relative to it. */
  appUrl: string
  picking: boolean
  /** The element just clicked, waiting for its comment. */
  picked: PeekCtx | null
  onPick: () => void
  onPickStop: () => void
  onPickedDone: () => void
  onClose: () => void
  onGoTo: (page: string) => void
  onCount: (open: number) => void
  /** A thread to open first (?comment=<id>). */
  focusId: number | null
}

const basePath = (appUrl: string) => {
  try { return new URL(appUrl, location.href).pathname.replace(/\/+$/, '') } catch { return '' }
}
const inApp = (pathname: string, base: string) => {
  const p = pathname.startsWith(base) ? pathname.slice(base.length) : pathname
  return p.startsWith('/') ? p : `/${p}`
}
const samePage = (a: string, b: string) => a.replace(/\/+$/, '') === b.replace(/\/+$/, '')
const clamp = (n: number) => Math.min(1, Math.max(0, n))

export function CommentsLayer(p: Props) {
  const { slug, open, active, iframeRef } = p
  const [threads, setThreads] = useState<Thread[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [selected, setSelected] = useState<number | null>(null)
  const [showResolved, setShowResolved] = useState(false)
  const base = basePath(p.appUrl)

  const load = useCallback(() => commentsApi.list(slug)
    .then(r => { setThreads(r.threads); setError(null) })
    .catch(e => setError(errText(e))), [slug])
  useEffect(() => {
    if (!active) return
    void load()
    return setVisibleInterval(load, 20_000)
  }, [active, load])

  const openThreads = useMemo(() => (threads ?? []).filter(t => !t.resolved_at), [threads])
  const { onCount } = p
  useEffect(() => { onCount(openThreads.length) }, [openThreads.length, onCount])

  // Numbers follow age, so one keeps its number while newer ones arrive.
  const numbers = useMemo(() => new Map([...openThreads].sort((a, b) => a.id - b.id).map((t, i) => [t.id, i + 1])), [openThreads])
  const pinned = openThreads.filter(t => t.selector)
  const selectors = useMemo(() => [...new Set(pinned.map(t => t.selector))], [pinned.map(t => t.selector).join('\n')]) // eslint-disable-line react-hooks/exhaustive-deps
  const look = usePinPositions(iframeRef, selectors, open && active, p.frameKey)
  const page = look.path === null ? null : inApp(look.path, base)

  // ?comment=<id>: select it, and open the page it is on.
  const { focusId, onGoTo } = p
  const focused = useRef<number | null>(null)
  useEffect(() => {
    if (!focusId || !threads || focused.current === focusId) return
    focused.current = focusId
    const t = threads.find(x => x.id === focusId)
    if (!t) { setError('That comment is not here any more.'); return }
    setSelected(t.id)
    if (t.resolved_at) setShowResolved(true)
    if (!samePage(t.page, '/')) onGoTo(t.page)
  }, [focusId, threads, onGoTo])

  const put = (t: Thread) => setThreads(list => {
    const rest = (list ?? []).filter(x => x.id !== t.id)
    return [t, ...rest].sort((a, b) => Number(!!a.resolved_at) - Number(!!b.resolved_at) || b.id - a.id)
  })

  if (!open) return null
  const frame = iframeRef.current
  const list = (threads ?? []).filter(t => showResolved || !t.resolved_at)
  const resolvedCount = (threads ?? []).length - openThreads.length

  return (
    <>
      {frame && (
        <div className="cmt-pins" style={{ left: frame.offsetLeft, top: frame.offsetTop, width: frame.offsetWidth, height: frame.offsetHeight }}>
          {pinned.map(t => {
            const r = look.rects[t.selector]
            if (!r || !page || !samePage(t.page, page)) return null
            const x = r.left + r.width * (t.off_x ?? 1), y = r.top + r.height * (t.off_y ?? 0)
            if (x < 0 || y < 0 || x > frame.offsetWidth || y > frame.offsetHeight) return null
            return (
              <button key={t.id} type="button" className={'cmt-pin' + (selected === t.id ? ' on' : '')} style={{ left: x, top: y }}
                title={`${t.author.name}: ${t.body.slice(0, 120)}`} aria-label={`Comment ${numbers.get(t.id)} by ${t.author.name}`}
                onClick={() => setSelected(t.id)}>{numbers.get(t.id)}</button>
            )
          })}
        </div>
      )}
      <aside className="coder-panel cmt-panel" style={{ top: p.top, width: COMMENTS_DOCK_WIDTH }} aria-label="Comments">
        <div className="coder-head">
          <span className="coder-title">Comments</span>
          <span className="coder-app">{openThreads.length} open</span>
          <span className="coder-head-right">
            <button type="button" className="coder-close" onClick={p.onClose} aria-label="Close comments">×</button>
          </span>
        </div>
        <div className="cmt-body">
          <button type="button" className={'btn btn-sm ' + (p.picking ? 'btn-ghost' : 'btn-accent')} onClick={p.picking ? p.onPickStop : p.onPick}>
            {p.picking ? 'Click something on the page. Esc to cancel.' : 'Comment on the page'}
          </button>
          {error && <div className="coder-error" role="alert">{error}</div>}
          {threads && !list.length && !error && <p className="coder-note">No open comments. Click the button, then the part of the page you want to talk about. Everyone who can open this app sees them.</p>}
          {list.map(t => (
            <ThreadCard key={t.id} slug={slug} t={t} n={numbers.get(t.id)} selected={selected === t.id} iframeRef={iframeRef}
              elsewhere={page !== null && !samePage(t.page, page)}
              gone={page !== null && samePage(t.page, page) && !!t.selector && look.rects[t.selector] === null}
              onSelect={() => setSelected(t.id)} onGoTo={() => { setSelected(t.id); p.onGoTo(t.page) }}
              onChange={put} onReload={load} />
          ))}
          {resolvedCount > 0 && (
            <button type="button" className="btn btn-xs btn-ghost" onClick={() => setShowResolved(s => !s)}>
              {showResolved ? 'Hide resolved' : `Show ${resolvedCount} resolved`}
            </button>
          )}
        </div>
      </aside>
      {p.picked && (
        <Composer picked={p.picked} page={inApp(p.picked.path.startsWith('/') ? p.picked.path : (look.path ?? base), base)} slug={slug} iframeRef={iframeRef}
          onDone={t => { p.onPickedDone(); if (t) { put(t); setSelected(t.id) } }} />
      )}
    </>
  )
}

function ThreadCard({ slug, t, n, selected, elsewhere, gone, iframeRef, onSelect, onGoTo, onChange, onReload }: {
  slug: string; t: Thread; n?: number; selected: boolean; elsewhere: boolean; gone: boolean
  iframeRef: Props['iframeRef']
  onSelect: () => void; onGoTo: () => void; onChange: (t: Thread) => void; onReload: () => void
}) {
  const [text, setText] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const ref = useRef<HTMLDivElement>(null)
  const ta = useRef<HTMLTextAreaElement>(null)
  const { onBlur } = useKeepFocusFromIframe(iframeRef, ta)
  useEffect(() => { if (selected) ref.current?.scrollIntoView({ block: 'nearest' }) }, [selected])

  const run = async (fn: () => Promise<unknown>) => {
    setBusy(true); setError(null)
    try { await fn() } catch (e) { setError(errText(e)) } finally { setBusy(false) }
  }
  const send = () => text.trim() && run(async () => { onChange((await commentsApi.reply(slug, t.id, text.trim())).thread); setText('') })
  const remove = (c: CommentItem) => {
    if (!window.confirm(c.id === t.id && t.replies.length ? 'Delete this comment and its replies?' : 'Delete this comment?')) return
    void run(async () => { await commentsApi.remove(slug, c.id); onReload() })
  }

  return (
    <div ref={ref} className={'cmt-card' + (selected ? ' on' : '') + (t.resolved_at ? ' done' : '')} onClick={onSelect}>
      <div className="cmt-where">
        {n !== undefined && <span className="cmt-num">{n}</span>}
        <span className="cmt-page" title={t.selector || t.page}>{t.page}{t.element ? ` · ${t.element}` : ''}</span>
        {elsewhere && <button type="button" className="btn btn-xs btn-ghost" onClick={onGoTo}>Open page</button>}
      </div>
      {gone && !t.resolved_at && <div className="cmt-gone">This part of the page is not on screen now, or has changed.</div>}
      {[t, ...t.replies].map(c => (
        <div key={c.id} className="cmt-item">
          <div className="cmt-by">
            <strong>{c.author.name}</strong>{c.via_agent && <span title="Written by an agent for this person"> via agent</span>} · {relTime(c.created_at)}
            {c.can_delete && selected && <button type="button" className="cmt-del" onClick={() => remove(c)} disabled={busy}>Delete</button>}
          </div>
          <div className="cmt-text">{c.body}</div>
        </div>
      ))}
      {t.resolved_at && <div className="cmt-by">Resolved by {t.resolved_by} {relTime(t.resolved_at)}</div>}
      {error && <div className="coder-error" role="alert">{error}</div>}
      {selected && (
        <div className="cmt-reply">
          <textarea ref={ta} rows={2} value={text} placeholder="Reply" aria-label="Reply" maxLength={4000} onBlur={onBlur}
            onChange={e => setText(e.target.value)}
            onKeyDown={e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); void send() } }} />
          <div className="cmt-actions">
            <button type="button" className="btn btn-xs btn-accent" disabled={busy || !text.trim()} onClick={() => void send()}>Reply</button>
            <button type="button" className="btn btn-xs" disabled={busy} onClick={() => void run(async () => onChange((await commentsApi.resolve(slug, t.id, !t.resolved_at)).thread))}>
              {t.resolved_at ? 'Reopen' : 'Resolve'}
            </button>
          </div>
        </div>
      )}
    </div>
  )
}

const BOX_W = 300, BOX_H = 150, GAP = 12

function Composer({ picked, page, slug, iframeRef, onDone }: {
  picked: PeekCtx; page: string; slug: string; iframeRef: Props['iframeRef']; onDone: (t: Thread | null) => void
}) {
  const [text, setText] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const ta = useRef<HTMLTextAreaElement>(null)
  const { onBlur } = useKeepFocusFromIframe(iframeRef, ta)
  useEffect(() => { ta.current?.focus() }, [])

  const r = picked.rect
  const at = picked.clickX !== undefined && picked.clickY !== undefined
    ? { left: picked.clickX + GAP, top: picked.clickY + GAP }
    : { left: (window.innerWidth - BOX_W) / 2, top: (window.innerHeight - BOX_H) / 2 }
  const left = Math.max(GAP, Math.min(at.left, window.innerWidth - BOX_W - GAP))
  const top = Math.max(GAP, Math.min(at.top, window.innerHeight - BOX_H - GAP))

  const send = async () => {
    if (!text.trim() || busy) return
    setBusy(true); setError(null)
    const pinned = !!picked.selector && !!r && picked.clickX !== undefined && picked.clickY !== undefined
    try {
      onDone((await commentsApi.add(slug, {
        body: text.trim(), page, selector: picked.selector.slice(0, 2000),
        element: picked.selector ? (picked.text.split('\n')[0].trim().slice(0, 80) || `<${picked.tag}>`) : 'whole page',
        off_x: pinned && r.width ? clamp((picked.clickX! - r.left) / r.width) : null,
        off_y: pinned && r.height ? clamp((picked.clickY! - r.top) / r.height) : null,
      })).thread)
    } catch (e) { setError(errText(e)); setBusy(false) }
  }
  return (
    <div className="cmt-compose" style={{ left, top, width: BOX_W }} role="dialog" aria-label="New comment"
      onKeyDown={e => { if (e.key === 'Escape' && !busy) onDone(null) }}>
      {error && <div className="coder-error" role="alert">{error}</div>}
      <textarea ref={ta} rows={3} value={text} placeholder="What should change here?" aria-label="Comment" maxLength={4000} onBlur={onBlur}
        onChange={e => setText(e.target.value)}
        onKeyDown={e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); void send() } }} />
      <div className="cmt-actions">
        <button type="button" className="btn btn-xs btn-accent" disabled={busy || !text.trim()} onClick={() => void send()}>{busy ? 'Posting…' : 'Post'}</button>
        <button type="button" className="btn btn-xs btn-ghost" disabled={busy} onClick={() => onDone(null)}>Cancel</button>
      </div>
    </div>
  )
}
