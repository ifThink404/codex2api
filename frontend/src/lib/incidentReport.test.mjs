import assert from 'node:assert/strict'
import test from 'node:test'
import { defaults, reportParams } from './incidentReport.ts'

test('report drilldown preserves exact bounds, snapshot and a missing group', () => {
  const from = '2026-12-10T14:00:00.000443Z'
  const until = '2026-12-11T14:00:00.001322456Z'
  const q = reportParams({ ...defaults(), from, until, snapshot: 0, filters: { device: '', model: 'alpha' } })
  assert.deepEqual(Object.fromEntries(q), {
    device: '',
    model: 'alpha',
    from,
    until,
    snapshot_id: '0',
    limit: '20',
  })
})

test('relative and local custom ranges do not mix, group sampling applies only to groups', () => {
  const selection = { ...defaults(), first: 'device', second: 'ua_family', samples: true }
  assert.deepEqual(Object.fromEntries(reportParams(selection)), {
    window: '24h',
    group_by: 'device,ua_family',
    sample_per_group: '3',
    limit: '20',
  })
  const from = '2026-09-07T16:01'
  const until = '2026-09-08T16:01'
  const q = reportParams({ ...selection, first: '', from, until, window: 'custom' })
  assert.deepEqual(Object.fromEntries(q), {
    from: new Date(from).toISOString(),
    until: new Date(until).toISOString(),
    limit: '20',
  })
})
