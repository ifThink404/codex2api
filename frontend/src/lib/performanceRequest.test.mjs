import assert from 'node:assert/strict'
import test from 'node:test'
import { withPerformanceDeadline, performanceTimeoutError, performanceOperation, performanceID, readPerformanceBlob } from './performanceRequest.ts'

test('a stuck monitoring request aborts and releases the slot for another poll', async () => {
  let signal
  await assert.rejects(withPerformanceDeadline(s => { signal = s; return new Promise(() => {}) }, undefined, 15), { message: performanceTimeoutError })
  assert.equal(signal.aborted, true)
  assert.equal(await withPerformanceDeadline(async () => 'recovered'), 'recovered')
})

test('operation failures retain request correlation, operation and actual wait', async () => {
  let requestID
  await assert.rejects(performanceOperation('download', (_signal, id) => { requestID = id; return new Promise(() => {}) }, undefined, 15), error => {
    assert.equal(error.operation, 'download')
    assert.equal(error.requestID, requestID)
    assert.equal(error.timeout, true)
    assert.ok(error.elapsedMS >= 10)
    return true
  })
  assert.match(performanceID(), /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/)
})

test('a slow progressing download can exceed a single idle window', async () => {
  let controller
  const stream = new ReadableStream({ start(c) { controller = c } })
  const pending = readPerformanceBlob(new Response(stream, { headers: { 'Content-Length': '5' } }), undefined, 100)
  for (let i = 0; i < 5; i++) {
    await new Promise(resolve => setTimeout(resolve, 35))
    controller.enqueue(new Uint8Array([65 + i]))
  }
  controller.close()
  assert.equal(await (await pending).text(), 'ABCDE')
})

test('stalled, canceled and truncated downloads release their readers', async () => {
  let cancellations = 0
  const stalled = () => new Response(new ReadableStream({ cancel() { cancellations++ } }))
  await assert.rejects(readPerformanceBlob(stalled(), undefined, 15), { message: performanceTimeoutError })
  const outer = new AbortController()
  const pending = readPerformanceBlob(stalled(), outer.signal)
  outer.abort()
  await assert.rejects(pending, { name: 'AbortError' })
  assert.equal(cancellations, 2)
  await assert.rejects(readPerformanceBlob(new Response('short', { headers: { 'Content-Length': '50' } })), /Incomplete/)
  await assert.rejects(readPerformanceBlob(new Response('x', { headers: { 'Content-Length': String(33 << 20) } })), /32 MiB/)
})

test('proxy content encoding does not compare wire length with decoded bytes', async () => {
  const response = new Response('decoded diagnostic', { headers: { 'Content-Encoding': 'gzip', 'Content-Length': '9' } })
  assert.equal(await (await readPerformanceBlob(response)).text(), 'decoded diagnostic')
})

test('unmount cancellation propagates without masquerading as a timeout', async () => {
  const outer = new AbortController()
  const request = withPerformanceDeadline(signal => new Promise((_, reject) => signal.addEventListener('abort', () => reject(new Error('cancelled')))), outer.signal)
  outer.abort()
  await assert.rejects(request, { name: 'AbortError' })
  await assert.rejects(withPerformanceDeadline(() => { throw new Error('must not start') }, outer.signal), { name: 'AbortError' })
})
