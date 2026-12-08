import test from 'node:test'
import assert from 'node:assert/strict'
import { mergeSpikes, spikeChartPoints } from './performanceSpikes.ts'

const point = (s, extra = {}) => ({ at: new Date(1800000000000 + s * 1000).toISOString(), gap: false, host_available: true, process_share_available: true, host_non_idle_percent: 50, host_busy_percent: 40, process_host_percent: 20, ...extra })
const snapshot = (points, id = 'a') => ({ samples: points, events: [], retention_seconds: 600, instance_id: id })

test('second-by-second history remains bounded and incremental while events are replaced', () => {
  const old = { ...snapshot(Array.from({ length: 600 }, (_, i) => point(i))), events: [{ id: 'expired' }] }
  const incoming = { ...snapshot([point(599, { host_busy_percent: 45 }), point(600), point(601)]), events: [{ id: 'new' }] }
  const merged = mergeSpikes(old, incoming)
  assert.equal(merged.samples.length, 600)
  assert.equal(merged.samples[0].at, point(2).at)
  assert.equal(merged.samples[597].host_busy_percent, 45)
  assert.deepEqual(merged.events, incoming.events)
  assert.deepEqual(mergeSpikes(merged, snapshot([])).samples, merged.samples)
  assert.deepEqual(mergeSpikes(merged, snapshot([point(1000)], 'b')).samples, [point(1000)])
  assert.deepEqual(mergeSpikes(merged, snapshot([point(2000)])).samples, [point(2000)])
})

test('chart uses the same host denominator and does not plot unavailable CPU as zero', () => {
  const chart = spikeChartPoints([point(1), point(2, { gap: true }), point(3, { host_available: false, process_share_available: false }), point(4, { process_share_available: false })])
  assert.deepEqual(chart[0], { at: Date.parse(point(1).at), host: 50, busy: 40, process: 20 })
  assert.deepEqual(chart[1], { at: Date.parse(point(2).at), host: null, busy: null, process: null })
  assert.equal(chart[2].host, null)
  assert.equal(chart[3].host, 50)
  assert.equal(chart[3].process, null)
})
