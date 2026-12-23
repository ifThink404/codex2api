export type Selection = {
  filters: Record<string, string>
  window: string
  from: string
  until: string
  first: string
  second: string
  samples: boolean
  snapshot?: number
}
export const defaults = (): Selection => ({
  filters: {},
  window: '24h',
  from: '',
  until: '',
  first: '',
  second: '',
  samples: false,
})
export function reportParams(s: Selection) {
  const p = new URLSearchParams(s.filters)
  if (s.from && s.until) {
    // Drilldowns and the return trip use the server's UTC bounds verbatim.
    // Date.toISOString() drops sub-millisecond precision at both edges.
    const bound = (v: string) => (v.endsWith('Z') ? v : new Date(v).toISOString())
    p.set('from', bound(s.from))
    p.set('until', bound(s.until))
  } else p.set('window', s.window)
  if (s.first) {
    p.set('group_by', [s.first, s.second].filter(Boolean).join(','))
    if (s.samples) p.set('sample_per_group', '3')
  }
  if (s.snapshot !== undefined) p.set('snapshot_id', String(s.snapshot))
  p.set('limit', '20')
  return p
}
