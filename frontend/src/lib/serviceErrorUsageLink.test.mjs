import assert from 'node:assert/strict'
import test from 'node:test'
import { serviceErrorUsageLink, serviceErrorSessionPrefix, usageLogLinkFilters } from './serviceErrorUsageLink.ts'

const event = { created_at: '2026-10-14T14:08:35.716Z', duration_ms: 60031, thread_id: '01a13916-776a-73c1-bcab-e20406d27b92', request_id: 'different-request', status_code: 409 }

test('error link initializes the existing session search with all statuses around the incident', () => {
  const url = new URL(serviceErrorUsageLink(event), 'https://example.test')
  assert.equal(url.pathname, '/usage')
  const filters = usageLogLinkFilters(url.searchParams)
  assert.equal(filters.query, '01a13916')
  assert.equal(filters.scope, 'session')
  assert.deepEqual(filters.customRange, { start: '2026-10-14T13:07:35.685Z', end: '2026-10-14T15:08:35.716Z' })
  for (const field of ['status', 'account_id', 'request_type', 'model']) assert.equal(url.searchParams.has(field), false)
  assert.equal(url.searchParams.get('source'), 'service_error')
})

test('recorded usage prefix wins over a different child thread; old window IDs still work', () => {
  assert.equal(serviceErrorSessionPrefix({ ...event, session_id_prefix: 'ABCDEF12' }), 'abcdef12')
  assert.equal(serviceErrorSessionPrefix({ window_id: `${event.thread_id}:4` }), '01a13916')
  assert.equal(serviceErrorSessionPrefix({ request_id: event.thread_id, scope_hash: event.thread_id }), '')
  assert.equal(serviceErrorUsageLink({ ...event, thread_id: undefined }), null)
  assert.equal(serviceErrorUsageLink({ ...event, created_at: 'invalid' }), null)
})

test('invalid or excessive ranges and scopes cannot initialize unbounded queries', () => {
  assert.deepEqual(usageLogLinkFilters(new URLSearchParams()), { query: '', scope: 'all', customRange: null })
  const bad = new URLSearchParams({ range: 'custom', start: '2020-01-01', end: '2026-01-01', search_scope: 'bad' })
  assert.equal(usageLogLinkFilters(bad).customRange, null)
  assert.equal(usageLogLinkFilters(bad).scope, 'all')
  bad.set('start', '2026-02-01')
  assert.equal(usageLogLinkFilters(bad).customRange, null)
})
