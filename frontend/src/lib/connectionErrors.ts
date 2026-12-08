import type { ServiceErrorEvent } from './serviceErrors'

export function connectionErrorEvidence(event: ServiceErrorEvent) {
  const acquisition = event.upstream?.connection_acquisition
  const queue = event.upstream?.siwc?.connection_queue
  const holder = queue?.holder || queue?.initial_holder
  const phase = acquisition?.phase || (queue ? 'conversation_queue'
    : event.code === 'session_connection_busy' ? 'conversation_queue'
    : ['session_capacity_busy', 'siwc_agent_unavailable'].includes(event.code) ? 'agent_capacity' : 'unknown')
  return {
    phase,
    waitMS: acquisition?.wait_ms ?? queue?.wait_ms,
    timeoutMS: acquisition?.timeout_ms ?? queue?.timeout_ms,
    poolLimit: acquisition?.pool_limit,
    poolRequests: acquisition?.pool_requests,
    queueWaiters: queue?.waiting_requests,
    holderID: holder?.request_id,
    holderPhase: holder?.phase,
    accountID: event.upstream?.account_id,
    egress: event.upstream?.egress_kind,
    transport: event.upstream?.transport,
  }
}
