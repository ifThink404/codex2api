import assert from 'node:assert/strict'
import test from 'node:test'
import { applySIWCProxyReassignment, siwcProxyAssignment } from './siwcProxyBindings.ts'

test('child counts come from actual independent pool assignments', () => {
  const child = { proxy_ids: [4001, 4002, 4003, 4004, 4005], local_proxy_ids: [7001, 7002] }
  assert.deepEqual(siwcProxyAssignment(child, 'normal'), { mode: 'automatic', ids: child.proxy_ids })
  assert.equal(siwcProxyAssignment(child, 'local').ids.length, 2)
  assert.deepEqual(siwcProxyAssignment({}, 'normal'), { mode: 'automatic', ids: [] })
})
test('manual pin stays one exit even if an automatic group is retained', () => {
  assert.deepEqual(siwcProxyAssignment({ proxy_id: 4012, proxy_ids: [1, 2, 3, 4, 5] }, 'normal'), { mode: 'manual', ids: [4012] })
})
test('counts do not include duplicate or invalid node IDs', () => {
  assert.deepEqual(siwcProxyAssignment({ proxy_ids: [1, 1, 0, -1, 2.5, 2, NaN] }, 'normal').ids, [1, 2])
})

test('turning a child pool off displays the parent and keeps its saved bindings', () => {
  const child = { proxy_id: 7, local_proxy_ids: [11, 12] }
  assert.deepEqual(siwcProxyAssignment(child, 'normal', false), { mode: 'inherit', ids: [] })
  assert.deepEqual(siwcProxyAssignment(child, 'local', true), { mode: 'automatic', ids: [11, 12] })
  assert.deepEqual(siwcProxyAssignment(child, 'local', false), { mode: 'inherit', ids: [] })
  assert.deepEqual(siwcProxyAssignment(child, 'normal', true), { mode: 'manual', ids: [7] })
})

test('a reassignment updates only its grant and pool, even if polling changed the binding', () => {
  const child = { id: 'a', proxy_ids: [1, 2], local_proxy_ids: [7] }
  const result = { registration_id: 'a', account_id: 3, pool_type: 'normal', proxy_ids: [4, 5], changed: true }
  assert.deepEqual(applySIWCProxyReassignment(child, result, true), { ...child, proxy_ids: [4, 5] })
  assert.deepEqual(applySIWCProxyReassignment(child, { ...result, pool_type: 'local' }, true), { ...child, local_proxy_ids: [4, 5] })
  assert.equal(applySIWCProxyReassignment(child, { ...result, registration_id: 'b' }, true), child)
  assert.equal(applySIWCProxyReassignment(child, result, false), child)
  const pinned = { ...child, proxy_id: 9 }
  assert.equal(applySIWCProxyReassignment(pinned, result, true), pinned)
})

test('a stale assignment uses the current group returned by the server without touching the other pool', () => {
  const child = { id: 'a', proxy_ids: [], local_proxy_ids: [8, 9] }
  const race = { registration_id: 'a', account_id: 3, pool_type: 'normal', proxy_ids: [66], changed: false, stale: true }
  assert.deepEqual(applySIWCProxyReassignment(child, race, true), { ...child, proxy_ids: [66] })
})
