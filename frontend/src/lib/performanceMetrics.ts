export interface PerformanceStage {
  name: string
  calls: number
  wall_nanos: number
  input_bytes: number
  active: number
  active_input_bytes: number
}

export interface SIWCTransportPerformance {
  max_connections_per_host: number
  queue_timeout_seconds: number
  active_requests: number
  waiting_requests: number
  dialing: number
  requests: number
  reused: number
  queue_timeouts: number
  wait_mean_ms: number
  wait_max_ms: number
}

export interface PerformanceMemory {
  available: boolean
  go_managed_bytes: number
  go_memory_limit_bytes: number
  heap_free_bytes: number
  heap_unused_bytes: number
  heap_objects: number
  rates_available: boolean
  freed_bytes_per_second: number
  alloc_objects_per_second: number
  gc_assist_cores: number
  scheduler_p99_ms?: number
  scheduler_samples?: number
}

export interface PerformanceCPU {
  rates_available: boolean
  user_cores: number
  system_cores: number
  go_classes: Array<{ name: string; available: boolean; rates_available: boolean; estimated_cores: number }>
  throttle_rates_available: boolean
  throttled_seconds_per_second: number
  pressure_rates_available: boolean
  pressure_some_percent: number
  system: { scope: string; pressure_scope?: string }
}

export interface ResponseWork {
  capture_id: number
  enabled: boolean
  name: string
  calls: number
  input_bytes: number
  size_buckets: number[]
}

interface SIWCRoutingPerformance {
  capacity_http?: number
  supplemented_session_http?: number
  stateless_http?: number
  ws_opened: number
  ws_reused: number
  upgrade_attempts?: number
  upgrades_in_flight?: number
  edge_denials?: number
  edge_retry_sent?: number
  edge_retry_completed?: number
  edge_retry_waiting?: number
  recovery_probes?: number
  cooldown_compatibility_dials?: number
  cooldown_compatibility_completed?: number
}

export interface PerformancePoint {
  delivery?: {
    sw_route_429: number
    sw_quota_429: number
    parent_lock_503: number
    sw_first_text_ms: number
    sw_first_text_samples: number
  }
  redis?: import('./redisPersistence').RedisPersistenceSample
  account_lists?: { full:number; page:number; lite:number }
  full_list_window_queries?: number
  full_list_window_nanos?: number
	 retry_replay?: { active: number; memory_bytes: number; file_backed: number }
  cpu_detail?: PerformanceCPU
  response_work?: ResponseWork[]
  mutex_wait_seconds_per_second?: number
  memory?: PerformanceMemory
  request_bodies?: Array<{ route: string; active: number; bytes: number; capacity_bytes: number }>
  system_memory?: { scope: string; cgroup?: Record<string, number>; pressure?: Record<string, number>; events?: Record<string, number>; unavailable?: string[] }

  siwc?: { routing?: SIWCRoutingPerformance; http?: SIWCTransportPerformance; ws_handshake?: SIWCTransportPerformance; connections: number; pool_available?: boolean; connected?: number; idle_connections?: number; disconnected?: number; reused_connections?: number; unreused_connections?: number; idle_unreused?: number; closed_reclaims?: number; unreused_reclaims?: number; connection_limit?: number; idle_timeout_seconds?: number; idle_reclaims?: number; capacity_reclaims?: number; active_leases: number; waiting_requests: number; history_items: number; response_bindings: number; partial: boolean; spill_available: boolean; spill_entries: number; spill_bytes: number; spill_limit_bytes: number }
  at: string
  cpu_available: boolean
  cpu_percent: number
  cpu_cores: number
  cpu_capacity: number
  gomaxprocs: number
  rss_available: boolean
  rss_bytes: number
  container_available: boolean
  container_bytes: number
  container_limit_bytes: number
  heap_bytes: number
  heap_live_bytes: number
  heap_goal_bytes: number
  heap_free_bytes: number
  heap_released_bytes: number
  go_memory_bytes: number
  stack_bytes: number
  alloc_bytes_total: number
  alloc_bytes_per_second: number
  gc_cycles: number
  gc_per_minute: number
  gc_cpu_percent: number
  gc_pause_p99_ms: number
  goroutines: number
  active_requests: number
  requests_per_second: number
  db_in_use: number
  db_wait_count: number
  db_wait_nanos: number
  throttle_available: boolean
  throttled_period_percent: number
  collection_ms: number
  cache: { available?: boolean; entries: number; logical_bytes: number; shared_payload_bytes: number; limit_bytes: number; evictions: number }
  websocket: { connections: number; connected: number; active_leases: number; read_queue_bytes: number; read_queue_items: number; history_items: number; response_bindings: number; partial: boolean }
  logs: { mode: string; usage_pending: number; usage_capacity: number; usage_queue_available: boolean; service_errors: { pending: number; dropped: number; write_failures: number }; session_errors: { pending: number; dropped: number; write_failures: number }; audit_pending: number; audit_bytes: number; audit_dropped: number }
  stages: PerformanceStage[]
}

export function responseWorkRates(current: PerformancePoint, previous?: PerformancePoint) {
  const seconds = previous ? (Date.parse(current.at) - Date.parse(previous.at)) / 1000 : 0
  return (current.response_work ?? []).map(item => {
    const before = previous?.response_work?.find(v => v.name === item.name)
    const valid = seconds > 0 && item.enabled && before?.enabled === true && item.capture_id === before.capture_id && item.calls >= before.calls && item.input_bytes >= before.input_bytes
    return { name: item.name, calls: valid ? (item.calls - before.calls) / seconds : null, bytes: valid ? (item.input_bytes - before.input_bytes) / seconds : null }
  })
}

// Rates use the actual sample interval, never startup totals. A missing/busy
// pool sample or a reset counter is unavailable rather than a negative spike.
export function siwcConnectionRates(current: PerformancePoint, previous?: PerformancePoint) {
  const seconds = previous ? (Date.parse(current.at) - Date.parse(previous.at)) / 1000 : 0
  const rate = (after?: number, before?: number) => seconds > 0 && Number.isFinite(seconds) && after != null && before != null && after >= before ? (after - before) * 60 / seconds : null
  const after = current.siwc, before = previous?.siwc
  const cur = current.delivery, prev = previous?.delivery
  const samples = cur && prev ? cur.sw_first_text_samples - prev.sw_first_text_samples : 0
  const millis = cur && prev ? cur.sw_first_text_ms - prev.sw_first_text_ms : 0
  return {
    firstTextMs: seconds > 0 && samples > 0 && millis >= 0 ? millis / samples : null,
    capacityHTTP: rate(after?.routing?.capacity_http, before?.routing?.capacity_http),
    route429: rate(cur?.sw_route_429, prev?.sw_route_429),
    quota429: rate(cur?.sw_quota_429, prev?.sw_quota_429),
    parentLock503: rate(cur?.parent_lock_503, prev?.parent_lock_503),
    attempts: rate(after?.routing?.upgrade_attempts, before?.routing?.upgrade_attempts),
    probes: rate(after?.routing?.recovery_probes, before?.routing?.recovery_probes),
    edgeDenials: rate(after?.routing?.edge_denials, before?.routing?.edge_denials),
    compatibility: rate(after?.routing?.cooldown_compatibility_dials, before?.routing?.cooldown_compatibility_dials),
    compatibilityCompleted: rate(after?.routing?.cooldown_compatibility_completed, before?.routing?.cooldown_compatibility_completed),
    wsOpened: rate(after?.routing?.ws_opened, before?.routing?.ws_opened),
    wsReused: rate(after?.routing?.ws_reused, before?.routing?.ws_reused),
    statelessHTTP: rate(after?.routing?.supplemented_session_http ?? after?.routing?.stateless_http, before?.routing?.supplemented_session_http ?? before?.routing?.stateless_http),
    httpReused: rate(after?.http?.reused, before?.http?.reused),
    reclaimed: after?.pool_available !== false && before?.pool_available !== false ? rate(after?.capacity_reclaims, before?.capacity_reclaims) : null,
  }
}

export interface PerformanceSnapshot {
  sample_age_seconds?: number
  stale?: boolean
  collecting_stage?: string
  collecting_ms?: number
  version: number
  instance_id: string
  started_at: string
  revision?: string
  go_version: string
  os: string
  arch: string
  running: boolean
  interval_seconds: number
  retention_seconds: number
  samples: PerformancePoint[]
}

export function mergePerformance(previous: PerformanceSnapshot | null, next: PerformanceSnapshot): PerformanceSnapshot {
  if (!previous || previous.instance_id !== next.instance_id) return { ...next, samples: next.samples.slice(-720) }
  if (next.samples.length === 0) return { ...next, samples: previous.samples }
  const points = new Map(previous.samples.map(point => [point.at, point]))
  for (const point of next.samples) points.set(point.at, point)
  const latest = Math.max(...[...points.values()].map(point => Date.parse(point.at)))
  const cutoff = latest - next.retention_seconds * 1000
  return { ...next, samples: [...points.values()].filter(point => Date.parse(point.at) >= cutoff).sort((a, b) => Date.parse(a.at) - Date.parse(b.at)).slice(-720) }
}

export function stageRates(current: PerformancePoint, previous?: PerformancePoint) {
  const seconds = previous ? (Date.parse(current.at) - Date.parse(previous.at)) / 1000 : 0
  return current.stages.map(stage => {
    const before = previous?.stages.find(item => item.name === stage.name)
    const count = before ? Math.max(0, stage.calls - before.calls) : 0
    return {
      ...stage,
      calls_per_second: seconds > 0 ? count / seconds : null,
      bytes_per_second: before && seconds > 0 ? Math.max(0, stage.input_bytes - before.input_bytes) / seconds : null,
      wall_ms_per_call: before && count > 0 ? Math.max(0, stage.wall_nanos - before.wall_nanos) / count / 1e6 : null,
    }
  })
}
