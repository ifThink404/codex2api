export const SERVICE_ERROR_STAGES = ['authentication', 'rate_limit', 'root_binding', 'window', 'policy', 'dispatch', 'validation', 'internal', 'stream', 'connection'] as const

export interface ServiceErrorEvent {
  diagnostic_version?: number
  diagnostic_cause?: string
  search_input?: { reason: string; action: string; item_index: number; item_type: string; field?: string; content_type?: string; opaque_parts_omitted?: number }
  group?: { key: string; count: number; first_seen: string; last_seen: string }
  id: string
  created_at: string
  request_id: string
  newapi_request_id?: string
  newapi_identity_verified?: boolean
  newapi_user_id?: string
  newapi_user_name?: string
  status_code: number
  http_status?: number
  status_source?: string
  attempt_index?: number
  code: string
  error_type: string
  message: string
  stage: string
  method: string
  endpoint: string
  transport: string
  model?: string
  duration_ms: number
  api_key_id?: number
  api_key_name?: string
  request_type: string
  thread_source?: string
  request_kind?: string
  subagent_kind?: string
  thread_id?: string
  session_id_prefix?: string
  window_id?: string
  root_fingerprint?: string
  scope_hash?: string
  root_account_lookup?: string
  root_account_wait?: string
  root_account_wait_ms?: number
  candidate_rejections?: string[]
  client_info?: Record<string, string>
  upstream?: {
    account_id?: number
    transport?: string
    egress_kind?: string
    error_stage?: string
    connection_acquisition?: { phase: string; wait_ms: number; timeout_ms: number; pool_limit?: number; pool_requests?: number }
    siwc?: { connection_queue?: {
      result?: string; lookup_source?: string; wait_ms?: number; timeout_ms?: number
      active_requests?: number; waiting_requests?: number
      holder?: { request_id?: string; phase?: string; held_ms?: number }
      initial_holder?: { request_id?: string; phase?: string; held_ms?: number }
    } }
  }
}

export interface ServiceErrorPage {
  grouped?: boolean
  items: ServiceErrorEvent[]
  next_cursor?: string
  summary: { total: number; status_429: number; status_4xx: number; status_5xx: number; groups?: number; grouping_pending?: number }
  collector: { pending: number; written: number; dropped: number; write_failures: number; capacity: number; retention_days: number; max_rows: number }
}

export interface ServiceErrorQuery {
  grouped?: boolean
  group_key?: string
  start: string
  end: string
  status?: string
  exclude_status?: string
  stage?: string
  request_id?: string
  cursor?: string
}

export function serviceErrorCollectorHasLoss(collector: ServiceErrorPage['collector']): boolean {
  return collector.dropped > 0 || collector.write_failures > 0
}

export function serviceErrorNewAPIUserLabel(event: ServiceErrorEvent): string {
  if (!event.newapi_identity_verified) return ''
  const name = event.newapi_user_name?.trim() || ''
  const userID = event.newapi_user_id?.trim() || ''
  return [name, userID ? `#${userID}` : ''].filter(Boolean).join(' ')
}
