import assert from 'node:assert/strict'
import test from 'node:test'
import { mergePerformance, stageRates, responseWorkRates, siwcConnectionRates } from './performanceMetrics.ts'

const point = (seconds, calls = 0) => ({ at: new Date(Date.UTC(2026, 9, 9) + seconds * 1000).toISOString(), stages: [{ name: 'history_clone', calls, wall_nanos: calls * 2e6, input_bytes: calls * 4096, active: 3, active_input_bytes: 12345 }] })
const snapshot = (samples, instance = 'instance-a') => ({ instance_id: instance, retention_seconds: 3600, samples })

test('connection rates handle older servers, resets, busy pools and actual elapsed time', () => {
  const sample = (seconds, n) => ({ ...point(seconds), siwc: { pool_available: true, routing: { ws_opened: n, ws_reused: n * 2, stateless_http: n * 3 }, http: { reused: n * 4 }, capacity_reclaims: n * 5 } })
  const a = sample(0, 100), b = sample(10, 102)
  assert.deepEqual(siwcConnectionRates(b, a), { firstTextMs: null, capacityHTTP: null, route429: null, quota429: null, parentLock503: null, attempts: null, probes: null, edgeDenials: null, compatibility: null, compatibilityCompleted: null, wsOpened: 12, wsReused: 24, statelessHTTP: 36, httpReused: 48, reclaimed: 60 })
  assert.equal(siwcConnectionRates(b).wsOpened, null)
  assert.equal(siwcConnectionRates(sample(10, 0), a).wsOpened, null)
  assert.equal(siwcConnectionRates(a, a).statelessHTTP, null)
  assert.equal(siwcConnectionRates(point(10), point(5)).statelessHTTP, null)
  b.siwc.pool_available = false
  assert.equal(siwcConnectionRates(b, a).reclaimed, null)
  assert.equal(siwcConnectionRates(b, a).wsOpened, 12, 'atomic routing counters do not depend on the pool lock')
})

test('WS recovery rates measure dials and completed requests separately', () => {
  const p = (sec, n) => ({ ...point(sec), siwc: { routing: { upgrade_attempts: n * 5, recovery_probes: n, edge_denials: n * 2, cooldown_compatibility_dials: n * 3, cooldown_compatibility_completed: n * 2 } } })
  const rates = siwcConnectionRates(p(10, 5), p(0, 3))
  assert.equal(rates.attempts, 60)
  assert.equal(rates.probes, 12)
  assert.equal(rates.edgeDenials, 24)
  assert.equal(rates.compatibility, 36)
  assert.equal(rates.compatibilityCompleted, 24)
  assert.equal(siwcConnectionRates(p(10, 0), p(0, 3)).probes, null)
})

test('connection rates prefer the key-scoped supplemented-session counter', () => {
  const sample = (seconds, count) => ({ ...point(seconds), siwc: { routing: { supplemented_session_http: count, stateless_http: 999 } } })
  assert.equal(siwcConnectionRates(sample(10, 3), sample(0, 1)).statelessHTTP, 12)
  assert.equal(siwcConnectionRates(sample(10, 0), sample(0, 1)).statelessHTTP, null)
})

test('performance polling merges, deduplicates, orders and bounds the hour', () => {
  const initial = snapshot(Array.from({ length: 720 }, (_, i) => point(i * 5)))
  const merged = mergePerformance(initial, snapshot([point(3595, 1), point(3600), point(3605)]))
  assert.equal(merged.samples.length, 720)
  assert.equal(merged.samples[0].at, point(10).at)
  assert.equal(merged.samples[717].stages[0].calls, 1)
  assert.deepEqual(mergePerformance(merged, snapshot([])).samples, merged.samples)
  assert.deepEqual(mergePerformance(merged, snapshot([point(8000)])).samples, [point(8000)])
})

test('different process instance discards prior rates and history', () => {
  const merged = mergePerformance(snapshot([point(1)]), snapshot([point(2)], 'instance-b'))
  assert.deepEqual(merged.samples, [point(2)])
  assert.equal(stageRates(merged.samples[0])[0].calls_per_second, null)
})

test('rates are deltas, never cumulative averages or negative after resets', () => {
  const rate = stageRates(point(10, 15), point(5, 5))[0]
  assert.equal(rate.calls_per_second, 2)
  assert.equal(rate.bytes_per_second, 8192)
  assert.equal(rate.wall_ms_per_call, 2)
  assert.equal(rate.active_input_bytes, 12345)
  assert.equal(stageRates(point(15, 0), point(10, 15))[0].calls_per_second, 0)
  assert.equal(stageRates(point(10, 15), point(10, 5))[0].bytes_per_second, null)
})

test('response work uses aligned deltas, treats resets and old servers as unavailable', () => {
  const sample = (seconds, calls, bytes) => ({ ...point(seconds), response_work: [{ name: 'projection', enabled: true, capture_id: 1, calls, input_bytes: bytes, size_buckets: [calls, 0, 0] }] })
  assert.deepEqual(responseWorkRates(sample(10, 30, 5000), sample(5, 10, 1000)), [{ name: 'projection', calls: 4, bytes: 800 }])
  assert.equal(responseWorkRates(sample(10, 30, 5000))[0].calls, null)
  assert.equal(responseWorkRates(sample(10, 0, 0), sample(5, 10, 1000))[0].calls, null)
  assert.equal(responseWorkRates(sample(5, 30, 5000), sample(5, 10, 1000))[0].bytes, null)
  assert.deepEqual(responseWorkRates(point(5)), [])
  const idle = sample(10, 30, 5000); idle.response_work[0].enabled = false
  assert.equal(responseWorkRates(idle, sample(5, 10, 1000))[0].calls, null)
  idle.response_work[0].enabled = true; idle.response_work[0].capture_id = 2
  assert.equal(responseWorkRates(idle, sample(5, 10, 1000))[0].calls, null)
})

test('SW delivery uses actual time, independent causes and nonempty text samples', () => {
  const p = (sec, n) => ({
    ...point(sec), siwc: { pool_available: false, routing: { capacity_http: n * 7 } },
    delivery: { sw_route_429: n * 2, sw_quota_429: n, parent_lock_503: n * 5, sw_first_text_ms: n * 60, sw_first_text_samples: n * 3 },
  })
  const a = p(0, 4), b = p(20, 6)
  const r = siwcConnectionRates(b, a)
  assert.equal(r.capacityHTTP, 42)
  assert.equal(r.route429, 12)
  assert.equal(r.quota429, 6)
  assert.equal(r.parentLock503, 30)
  assert.equal(r.firstTextMs, 20)
  assert.equal(siwcConnectionRates(p(21, 6), b).firstTextMs, null)
  for (const q of [siwcConnectionRates(b), siwcConnectionRates(b, point(5)), siwcConnectionRates(p(25, 0), b), siwcConnectionRates(a, a)]) {
    for (const key of ['capacityHTTP', 'route429', 'quota429', 'parentLock503', 'firstTextMs']) assert.equal(q[key], null)
  }
})
