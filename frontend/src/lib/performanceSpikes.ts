export interface SpikeStage {
  name: string
  calls_per_second: number
  bytes_per_second: number
  wall_ms_per_second: number
  active: number
}

export interface SpikePoint {
  at: string
  interval_seconds: number
  gap: boolean
  host_available: boolean
  host_cpus: number
  host_busy_percent: number
  host_non_idle_percent: number
  host_iowait_percent: number
  host_steal_percent: number
  process_available: boolean
  process_share_available: boolean
  process_cores: number
  process_host_percent: number
  gc_estimated_cores: number
  gc_cycles: number
  alloc_bytes_per_second: number
  mutex_wait_seconds_per_second: number
  goroutines: number
  requests_per_second: number
  active_requests: number
  diagnostics_active: boolean
  collection_ms: number
  stages: SpikeStage[]
}

export type SpikeBaseline = Pick<SpikePoint, 'host_cpus' | 'host_busy_percent' | 'host_non_idle_percent' | 'host_iowait_percent' | 'host_steal_percent' | 'process_share_available' | 'process_host_percent' | 'process_cores' | 'gc_estimated_cores' | 'requests_per_second' | 'alloc_bytes_per_second' | 'mutex_wait_seconds_per_second'> & {
  from: string
  to: string
  stages: Omit<SpikeStage, 'active'>[]
}

export interface SpikeEvent {
  id: string
  triggered_at: string
  last_at: string
  active: boolean
  truncated: boolean
  baseline: SpikeBaseline
  peak: SpikePoint
  signals: string[]
  samples?: SpikePoint[]
}

export interface SpikeSnapshot {
  instance_id: string
  running: boolean
  stale: boolean
  sample_age_seconds: number
  interval_seconds: number
  retention_seconds: number
  event_capacity: number
  trigger_rise_percent: number
  trigger_minimum_percent: number
  trigger_high_percent: number
  cooldown_seconds: number
  events: SpikeEvent[]
  samples: SpikePoint[]
}

export function mergeSpikes(previous: SpikeSnapshot | null, incoming: SpikeSnapshot): SpikeSnapshot {
  const points = new Map<string, SpikePoint>()
  if (previous?.instance_id === incoming.instance_id) for (const p of previous.samples) points.set(p.at, p)
  for (const p of incoming.samples) points.set(p.at, p)
  const sorted = [...points.values()].sort((a, b) => Date.parse(a.at) - Date.parse(b.at))
  const cutoff = sorted.length ? Date.parse(sorted[sorted.length - 1].at) - incoming.retention_seconds * 1000 : 0
  return { ...incoming, samples: sorted.filter(p => Date.parse(p.at) > cutoff).slice(-600) }
}

export function spikeChartPoints(points: SpikePoint[]) {
  return points.map(p => ({
    at: Date.parse(p.at),
    host: !p.gap && p.host_available ? p.host_non_idle_percent : null,
    busy: !p.gap && p.host_available ? p.host_busy_percent : null,
    process: !p.gap && p.process_share_available ? p.process_host_percent : null,
  }))
}
