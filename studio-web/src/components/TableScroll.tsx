import type { CSSProperties, ReactNode } from 'react'

/**
 * The shared table scroller (responsive.css `.table-scroll`). A table wider
 * than its card scrolls sideways inside it, so on a phone it never widens the
 * page. Every table element in the SPA sits in one of these or in a wrapper class the
 * guard test (test/spa-responsive.test.js) lists as scrolling.
 */
export function TableScroll({ children, className, style }: { children: ReactNode; className?: string; style?: CSSProperties }) {
  return <div className={'table-scroll' + (className ? ' ' + className : '')} style={style}>{children}</div>
}
