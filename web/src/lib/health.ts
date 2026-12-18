import type { HealthCheck, HealthLevel, HealthSummary } from './types'

const rank: Record<HealthLevel, number> = { healthy: 0, warning: 1, critical: 2 }

/** The checks that need attention, worst first. */
export function problems(h: HealthSummary | undefined | null): HealthCheck[] {
  return (h?.checks ?? []).filter(c => c.level !== 'healthy').sort((a, b) => rank[b.level] - rank[a.level])
}

/**
 * One line for the whole router: a status in the title, the worst problem
 * in the subtitle. 'unknown' until the first status arrives: nothing is
 * shown as healthy before it has been checked. Offline only when the
 * internet check itself fails (no line enabled or none answering), never
 * because another check, such as DNS, has a problem.
 */
export function headline(h: HealthSummary | undefined | null): { level: HealthLevel | 'unknown'; title: string; sub: string; page: string } {
  if (!h) return { level: 'unknown', title: 'Checking…', sub: '', page: '/' }
  const p = problems(h)
  if (!p.length) return { level: 'healthy', title: 'Network is healthy', sub: 'No issues detected', page: '/routing/gateways' }
  const offline = p.find(c => c.id === 'internet' && c.level === 'critical')
  const worst = offline ?? p[0]
  const more = p.length > 1 ? ` · ${p.length - 1} more` : ''
  const [title, fallback] = offline ? ['Network is offline', 'Internet connectivity is unavailable']
    : worst.level === 'critical' ? ['Network issues detected', 'One or more services are affected']
      : ['Network needs attention', 'Some issues require attention']
  // Offline: the title already says so, the subtitle says why.
  const why = offline ? offline.detail || offline.title : worst.title
  return { level: worst.level, title, sub: (why || fallback) + more, page: worst.page ?? '/' }
}
