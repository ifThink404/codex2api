import type { ServiceErrorEvent } from './serviceErrors'
import { USAGE_SEARCH_SCOPES, type UsageSearchScope } from './usageSearchScope.ts'

export function serviceErrorSessionPrefix(event: ServiceErrorEvent): string {
  const prefix = event.session_id_prefix?.trim()
  if (prefix && /^[0-9a-f]{8}$/i.test(prefix)) return prefix.toLowerCase()
  // Older error records only contain the thread/window UUID. Never use a
  // scope hash or request ID as though it were a session ID.
  const thread = event.thread_id?.trim() || event.window_id?.split(':')[0]?.trim() || ''
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(thread)
    ? thread.slice(0, 8).toLowerCase() : ''
}

export function serviceErrorUsageLink(event: ServiceErrorEvent): string | null {
  const prefix = serviceErrorSessionPrefix(event)
  const at = Date.parse(event.created_at)
  if (!prefix || !Number.isFinite(at)) return null
  const duration = Math.min(24 * 3600_000, Math.max(0, Number(event.duration_ms) || 0))
  const params = new URLSearchParams({
    source: 'service_error', q: prefix, search_scope: 'session', range: 'custom',
    start: new Date(at - duration - 3600_000).toISOString(),
    end: new Date(at + 3600_000).toISOString(),
  })
  return `/usage?${params}`
}

export function usageLogLinkFilters(params: URLSearchParams) {
  const query = (params.get('q') || '').trim().slice(0, 160)
  const rawScope = params.get('search_scope') || 'all'
  const scope: UsageSearchScope = USAGE_SEARCH_SCOPES.includes(rawScope as UsageSearchScope)
    ? rawScope as UsageSearchScope : 'all'
  const start = Date.parse(params.get('start') || '')
  const end = Date.parse(params.get('end') || '')
  const customRange = params.get('range') === 'custom' && Number.isFinite(start) && Number.isFinite(end)
    && end > start && end - start <= 90 * 24 * 3600_000
    ? { start: new Date(start).toISOString(), end: new Date(end).toISOString() } : null
  return { query, scope, customRange }
}
