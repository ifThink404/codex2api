export interface SIWCAgent {
  proxy_id?: number; local_proxy_id?: number
  proxy_ids?: number[]; local_proxy_ids?: number[]
  id: string; revision: number; label: string; enabled: boolean
  route_group?: string
  ordered_route?: boolean
  route_label?: string
  model_egress?: { kind: 'proxy' | 'direct' | 'pool' | 'unavailable'; label?: string; country?: string; region?: string }
  last_gateway?: { host: string; server_number: number; observed_at: string; transport: string }
  status: string; inflight: number; limit: number; waiting_ws: number
  models: string[] | null; allowed_models: string[] | null
  expires_at: string; cooldown_until: string; failure?: string
  refresh_retry_after?: string; refresh_attempted_at?: string
  refresh_error?: string; refresh_egress?: string
  warmup?: boolean; warmup_pending?: boolean; warmup_until?: string
  requests_5m: number; successes_5m: number; last_first_ms: number
  requests: { id: string; model: string; phase: string; started_at: string }[]
}
export interface SIWCAgentList {
  gateway_observations_unavailable?: boolean
  child_proxy_pools?: Record<'normal' | 'local', boolean>
  agents: SIWCAgent[]; waiting: number; sampled_at: string
  concurrency_limit?: number; default_concurrency?: number
  connections: Record<string, { connected: number; busy: number }>
  credit_enabled: boolean; credit_skip_usage_window: boolean
  account_available: boolean; account_enabled: boolean; siwc_enabled: boolean
  account_status?: string
}
export interface SIWCAgentDeleteResult {
  results: { id: string; success: boolean; error?: string; warning?: string }[]
  deleted: number; failed: number
}
export const siwcAgentStatus: Record<string, string> = { ready: '可调度', busy: '已满载', disabled: '已停用', cooldown: '冷却中', credential_expired: 'AT 到期 · 等待刷新', reauthorization_required: '需要授权' }
export const siwcAgentPhase: Record<string, string> = { credentials: '准备凭据', waiting_ws: '等待 WS', websocket: 'WS 请求', http: 'HTTP 请求', streaming: '正在输出' }
