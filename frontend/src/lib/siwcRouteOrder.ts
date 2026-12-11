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
