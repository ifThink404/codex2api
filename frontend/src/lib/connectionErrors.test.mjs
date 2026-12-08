import assert from 'node:assert/strict'
import test from 'node:test'
import { connectionErrorEvidence } from './connectionErrors.ts'
import { serviceErrorSearchParams } from '../api.ts'
import { buildServiceErrorPageExport } from './serviceErrorExport.ts'

test('network and conversation evidence are distinct, including zero waiters', () => {
  const network = connectionErrorEvidence({ code: 'siwc_connection_queue_timeout', upstream: { connection_acquisition: { phase: 'tls_handshake', wait_ms: 10001, timeout_ms: 10000, pool_limit: 512, pool_requests: 0 } } })
  assert.equal(network.phase, 'tls_handshake')
  assert.equal(network.waitMS, 10001)
  assert.equal(network.poolRequests, 0)
  const queue = connectionErrorEvidence({ code: 'session_connection_busy', upstream: { siwc: { connection_queue: { wait_ms: 10000, timeout_ms: 10000, waiting_requests: 0, initial_holder: { request_id: 'holder', phase: 'downstream_write' } } } } })
  assert.equal(queue.phase, 'conversation_queue')
  assert.equal(queue.holderID, 'holder')
  assert.equal(queue.queueWaiters, 0)
  const capacity = connectionErrorEvidence({ code: 'session_capacity_busy' })
  assert.equal(capacity.phase, 'agent_capacity')
  assert.equal(capacity.timeoutMS, undefined)
  assert.equal(connectionErrorEvidence({ code: 'siwc_connection_queue_timeout' }).phase, 'unknown')
})

test('connection query, group details and export retain indexed scope and diagnostics', async () => {
  const query = { start: '2026-10-15T00:00:00Z', end: '2026-10-15T01:00:00Z', stage: 'connection', request_id: 'exact-id', grouped: false, group_key: 'a'.repeat(64) }
  const params = new URLSearchParams(serviceErrorSearchParams(query))
  assert.equal(params.get('stage'), 'connection')
  assert.equal(params.get('request_id'), 'exact-id')
  assert.equal(params.get('group_key'), query.group_key)
  const item = { code: 'siwc_connection_queue_timeout', upstream: { connection_acquisition: { phase: 'tcp_connect', wait_ms: 10000, timeout_ms: 10000 } } }
  const result = buildServiceErrorPageExport({ items: [item], summary: { total: 1 }, collector: {} }, query, 1)
  const payload = JSON.parse(await result.blob.text())
  assert.equal(payload.query.stage, 'connection')
  assert.deepEqual(payload.items[0], item)
})
