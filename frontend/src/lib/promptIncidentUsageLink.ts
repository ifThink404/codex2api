import type { PromptPolicyIncident, PromptPolicyIncidentDetailResponse } from '../types'

export function promptIncidentUsageLink(incident: Pick<PromptPolicyIncident, 'created_at' | 'request_correlation_id'>, correlation?: PromptPolicyIncidentDetailResponse['usage_correlation']) {
  const at = Date.parse(incident.created_at)
  if (!Number.isFinite(at)) return null
  const prefix = correlation?.session_id_prefix?.trim() || ''
  const session = /^[0-9a-f]{8}$/i.test(prefix) && correlation?.session_id_prefix_source !== 'request'
  const query = session ? prefix.toLowerCase() : incident.request_correlation_id?.trim()
  if (!query) return null
  const params = new URLSearchParams({
    source: 'cyb_incident', q: query, search_scope: session ? 'session' : 'request', range: 'custom',
    start: new Date(at - 3600_000).toISOString(), end: new Date(at + 3600_000).toISOString(),
  })
  return { href: `/usage?${params}`, session }
}
