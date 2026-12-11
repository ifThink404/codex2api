import test from 'node:test'
import assert from 'node:assert/strict'
import { moveLine, partitionLines, previewAssignments } from './siwcRouteOrder.ts'

test('ordered agent routes restart per parent, wrap and skip disabled routes', () => {
  const lines = ['primary', 'bhs', 'jp', 'us'].map((id) => ({ id, enabled: true }))
  const members = [0, 1, 2, 0, 1, 2, 3, 4].map((index) => ({
    index,
    legacy: index % 2 ? 'secondary' : 'primary',
  }))
  const picks = (ls, on = true) => previewAssignments(members, on, ls).map((m) => m.next)
  assert.deepEqual(picks(lines), ['primary', 'bhs', 'jp', 'primary', 'bhs', 'jp', 'us', 'primary'])
  const without = partitionLines(lines.map((l) => ({ ...l, enabled: l.id !== 'bhs' })))
  assert.deepEqual(
    without.map((l) => l.id),
    ['primary', 'jp', 'us', 'bhs'],
  )
  assert.deepEqual(picks(without).slice(0, 3), ['primary', 'jp', 'us'])
  assert.deepEqual(picks(moveLine(without, 'jp', 'primary')).slice(0, 3), ['jp', 'primary', 'us'])
  assert.deepEqual(
    picks(without, false),
    members.map((m) => m.legacy),
  )
  assert.equal(moveLine(without, 'bhs', 'primary'), without)
})
