import { serverDate } from './serverDate'

// The API stores 'YYYY-MM-DD HH:MM:SSZ'; Safari reads it only with a T.
const at2date = (at: string) => serverDate(at.replace(' ', 'T'))

/** A day picked in a date field ('YYYY-MM-DD') -> the end of that day where the person is, as ISO. */
export function endOfDay(day: string): string {
  const [y, m, d] = day.split('-').map(Number)
  return new Date(y, m - 1, d, 23, 59, 59).toISOString()
}

/** A stored end time -> the day it falls on here, for a date field. */
export function dayOf(at: string | null): string {
  if (!at) return ''
  const t = at2date(at)
  return `${t.getFullYear()}-${String(t.getMonth() + 1).padStart(2, '0')}-${String(t.getDate()).padStart(2, '0')}`
}

export const dayFromNow = (days: number) => dayOf(new Date(Date.now() + days * 86_400_000).toISOString())
export const showDay = (at: string) => at2date(at).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })
