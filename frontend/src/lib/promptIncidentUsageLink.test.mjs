import assert from 'node:assert/strict'
import test from 'node:test'
import { promptIncidentUsageLink } from './promptIncidentUsageLink.ts'
import { usageLogLinkFilters } from './serviceErrorUsageLink.ts'

const incident = { created_at: '2026-10-15T12:47:11Z', request_correlation_id: 'request-123' }
test('CYB incident links use the actual matched usage prefix, including old upstream-filled IDs', () => {
  for (const source of ['upstream', 'generated', '']) {
    const link = promptIncidentUsageLink(incident, { log_id: 3, session_id_prefix: 'ABCDEF12', session_id_prefix_source: source })
    assert.equal(link.session, true)
    const filters = usageLogLinkFilters(new URL(link.href, 'https://example.test').searchParams)
    assert.equal(filters.query, 'abcdef12')
    assert.equal(filters.scope, 'session')
    assert.deepEqual(filters.customRange, { start: '2026-10-15T11:47:11.000Z', end: '2026-10-15T13:47:11.000Z' })
  }
})
test('missing logs and request-only IDs use request search without fabricating a session', () => {
  for (const correlation of [undefined, { session_id_prefix: 'abcdef12', session_id_prefix_source: 'request' }, { session_id_prefix: 'not-an-id' }]) {
    const link = promptIncidentUsageLink(incident, correlation)
    assert.equal(link.session, false)
    const filters = usageLogLinkFilters(new URL(link.href, 'https://example.test').searchParams)
    assert.equal(filters.query, 'request-123')
    assert.equal(filters.scope, 'request')
  }
  assert.equal(promptIncidentUsageLink({ created_at: 'bad' }), null)
  assert.equal(promptIncidentUsageLink({ created_at: incident.created_at }), null)
})
