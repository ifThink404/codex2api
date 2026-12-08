import assert from 'node:assert/strict'
import test from 'node:test'
import { buildOpsErrorSearchParams } from '../api.ts'

test('group expansion and selected downloads preserve every active filter', () => {
  const query = buildOpsErrorSearchParams({ start: 'start', end: 'end', grouped: false, groupIds: [42, 7], status: '400', errorKind: 'client', apiKeyId: '2', endpoint: '/v1/responses', stream: 'true', q: 'input[7]+type&', dedupe: false })
  assert.equal(query.get('group_ids'), '42,7')
  assert.equal(query.get('grouped'), 'false')
  assert.equal(query.get('status'), '400')
  assert.equal(query.get('api_key_id'), '2')
  assert.equal(query.get('q'), 'input[7]+type&')
  assert.equal(query.get('dedupe'), 'false')
  assert.equal(query.has('ids'), false)
  assert.equal(query.has('exclude_status'), false)
})

test('empty selection is explicit so the backend rejects it rather than exporting everything', () => {
  const query = buildOpsErrorSearchParams({ start: 'start', end: 'end', ids: [] })
  assert.equal(query.has('ids'), true)
  assert.equal(query.get('ids'), '')
  const raw = buildOpsErrorSearchParams({ start: 'start', end: 'end', ids: [2, 9] })
  assert.equal(raw.get('ids'), '2,9')
  assert.equal(raw.has('group_ids'), false)
})
