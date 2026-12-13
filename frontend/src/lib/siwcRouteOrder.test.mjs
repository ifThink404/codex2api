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

test('successful save drops entered secrets and invalidates only replaced probe addresses', async () => {
  const { appliedRouteOrder, routeOrderChanged } = await import('./siwcRouteOrder.ts')
  const lines = [
    { id: 'primary', enabled: true },
    { id: 'line-jp', name: 'JP', enabled: true },
  ]
  const saved = {
    enabled: false,
    revision: 2,
    lines,
    members: [{ index: 0, legacy: 'primary', current: 'primary' }],
    probes: { primary: { success: true }, 'line-jp': { success: true } },
  }
  const changed = [{ ...lines[1], url: 'https://user:secret@proxy.test:443' }, lines[0]]
  assert.equal(
    routeOrderChanged(
      saved,
      false,
      lines.map((l) => ({ ...l })),
    ),
    false,
  )
  assert.equal(routeOrderChanged(saved, true, changed), true)
  const next = appliedRouteOrder(saved, 3, true, changed)
  assert.equal(next.members[0].current, 'line-jp')
  assert.equal(next.revision, 3)
  assert.equal(JSON.stringify(next).includes('secret'), false)
  assert.deepEqual(Object.keys(next.probes), ['primary'])
  assert.equal(routeOrderChanged(next, true, next.lines), false)
  assert.equal(saved.members[0].current, 'primary')
  assert.equal(previewAssignments(saved.members, true, [])[0].next, '')
})
