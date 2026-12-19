import assert from 'node:assert/strict'
import test from 'node:test'
import { buildOpsErrorSearchParams, buildUsageLogSearchParams, serviceErrorSearchParams } from '../api.ts'

test('forwarded request ID and exact status persist through all log query builders', () => {
  const id = 'bf885d6a-ebbb-40e9-b6ef-f7467fa8ec70'
  const common = { start: '2026-10-13T00:00:00Z', end: '2026-10-13T01:00:00Z', status: '400' }
  const queries = [
    buildUsageLogSearchParams({ ...common, requestId: id }),
    buildOpsErrorSearchParams({ ...common, requestId: id, grouped: false, groupIds: [123], dedupe: false }),
    new URLSearchParams(serviceErrorSearchParams({ ...common, request_id: id, grouped: false })),
  ]
  for (const query of queries) {
    assert.equal(query.get('status'), '400')
    assert.equal(query.get('request_id'), id)
  }
  assert.equal(queries[1].get('group_ids'), '123')
  assert.equal(queries[1].get('dedupe'), 'false')
  assert.equal(buildUsageLogSearchParams({ ...common, q: id, searchScope: 'request' }).get('search_scope'), 'request')
})
