export type SIWCProxyPool = 'normal' | 'local'
export interface SIWCProxyReassignment {
  registration_id: string
  account_id: number
  pool_type: SIWCProxyPool
  proxy_ids: number[]
  changed: boolean
  stale?: boolean
}
export interface SIWCProxyBindings {
  proxy_id?: number; local_proxy_id?: number
  proxy_ids?: number[]; local_proxy_ids?: number[]
}
export interface SIWCProxyAssignment {
  mode: 'manual' | 'automatic' | 'inherit'
  ids: number[]
}

// Count the saved assignment, not the pool's target. A manual pin wins over
// any retained automatic group. Do not confuse node IDs with quantities.
export function siwcProxyAssignment(binding: SIWCProxyBindings, pool: SIWCProxyPool, childPoolEnabled = true): SIWCProxyAssignment {
  if (!childPoolEnabled) return { mode: 'inherit', ids: [] }
  const manual = pool === 'normal' ? binding.proxy_id : binding.local_proxy_id
  if (Number.isSafeInteger(manual) && manual! > 0) return { mode: 'manual', ids: [manual!] }
  const group = pool === 'normal' ? binding.proxy_ids : binding.local_proxy_ids
  return { mode: 'automatic', ids: [...new Set((group ?? []).filter(id => Number.isSafeInteger(id) && id > 0))] }
}

export function applySIWCProxyReassignment<T extends SIWCProxyBindings & { id: string }>(
  agent: T, result: SIWCProxyReassignment, childPoolEnabled: boolean,
): T {
  if (agent.id !== result.registration_id || siwcProxyAssignment(agent, result.pool_type, childPoolEnabled).mode !== 'automatic') return agent
  const field = result.pool_type === 'normal' ? 'proxy_ids' : 'local_proxy_ids'
  return { ...agent, [field]: result.proxy_ids }
}
