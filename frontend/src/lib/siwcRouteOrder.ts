export interface AgentLine {
  id: string
  name: string
  enabled: boolean
  available: boolean
  endpoint?: string
  url?: string
}
export interface RouteMember {
  account_id: number
  account: string
  id: string
  label?: string
  index: number
  gateway?: number
  current: string
  legacy: string
}
export interface RouteProbe {
  account_id?: number
  success: boolean
  ip?: string
  location?: string
  region?: string
  latency_ms?: number
  probe_checked_at: number
}
export interface AgentRouteConfig {
  revision: number
  enabled: boolean
  lines: AgentLine[]
  members: RouteMember[]
  probes: Record<string, RouteProbe>
}
export function partitionLines(lines: AgentLine[]) {
  return [...lines.filter((l) => l.enabled), ...lines.filter((l) => !l.enabled)]
}
// Move into the target slot. Hidden rows keep their relative order.
export function moveLine(lines: AgentLine[], id: string, target: string) {
  const a = lines.findIndex((l) => l.id === id)
  const b = lines.findIndex((l) => l.id === target)
  if (a < 0 || b < 0 || a === b || lines[a].enabled !== lines[b].enabled) return lines
  const next = [...lines]
  next.splice(b, 0, next.splice(a, 1)[0])
  return next
}
export function previewAssignments(members: RouteMember[], enabled: boolean, lines: AgentLine[]) {
  const active = lines.filter((l) => l.enabled)
  return members.map((member) => ({
    ...member,
    next: enabled ? (active[member.index % active.length]?.id ?? '') : member.legacy,
  }))
}

export function routeOrderChanged(saved: AgentRouteConfig, enabled: boolean, lines: AgentLine[]) {
  return (
    enabled !== saved.enabled ||
    saved.lines.length !== lines.length ||
    lines.some((l, i) => {
      const old = saved.lines[i]
      return !!l.url || l.id !== old.id || l.name !== old.name || l.enabled !== old.enabled
    })
  )
}

// Once PUT succeeds the old revision cannot be resubmitted. Keep a safe,
// usable view even if the subsequent GET is interrupted.
export function appliedRouteOrder(
  saved: AgentRouteConfig,
  revision: number,
  enabled: boolean,
  lines: AgentLine[],
): AgentRouteConfig {
  const probes: AgentRouteConfig['probes'] = {}
  const clean = partitionLines(lines).map(({ url, ...line }) => {
    if (!url && saved.probes[line.id]) probes[line.id] = saved.probes[line.id]
    return line
  })
  return {
    revision,
    enabled,
    lines: clean,
    probes,
    members: previewAssignments(saved.members, enabled, clean).map(({ next, ...member }) => ({
      ...member,
      current: next,
    })),
  }
}
