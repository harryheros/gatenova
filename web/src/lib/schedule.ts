import type { Schedule } from './types'

/** Days in the order they are shown, Monday first. */
export const weekDays: [string, string][] = [['mon', 'Mon'], ['tue', 'Tue'], ['wed', 'Wed'], ['thu', 'Thu'], ['fri', 'Fri'], ['sat', 'Sat'], ['sun', 'Sun']]

/** "Every day", "Weekdays", "Weekends", "Sun–Thu" or "Mon, Wed, Fri". */
export function daysLabel(days?: string[]): string {
  const on = weekDays.map(([d]) => !days?.length || days.includes(d))
  if (on.every(Boolean)) return 'Every day'
  const key = on.map(Number).join('')
  if (key === '1111100') return 'Weekdays'
  if (key === '0000011') return 'Weekends'
  // Runs of days, starting after a day off so that Sun–Thu stays one run.
  const first = (on.indexOf(false) + 1) % 7
  const runs: string[] = []
  for (let k = 0; k < 7; k++) {
    const i = (first + k) % 7
    if (!on[i]) continue
    let n = 0
    while (k + n + 1 < 7 && on[(first + k + n + 1) % 7]) n++
    const run = Array.from({ length: n + 1 }, (_, x) => weekDays[(i + x) % 7][1])
    runs.push(n >= 2 ? `${run[0]}–${run[n]}` : run.join(', '))
    k += n
  }
  return runs.join(', ')
}

const minutes = (hm: string) => Number(hm.slice(0, 2)) * 60 + Number(hm.slice(3, 5))

/** A time of day as this browser writes it, like its time fields do. */
const clock = (hm: string) => new Date(2000, 0, 1, Number(hm.slice(0, 2)), Number(hm.slice(3, 5))).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })

/** One line for a schedule, e.g. "Weekdays 10:00 PM–7:00 AM (next day)";
 *  short leaves out "(next day)". */
export function scheduleLabel(s: Schedule, short = false): string {
  const allDay = s.start === '00:00' && s.end === '24:00'
  if (allDay) return `${daysLabel(s.days)}, all day`
  const next = !short && minutes(s.end) < minutes(s.start) ? ' (next day)' : ''
  return `${daysLabel(s.days)} ${clock(s.start)}–${clock(s.end)}${next}`
}
