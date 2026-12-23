import assert from 'node:assert/strict'
import { test } from 'node:test'
import { api } from '../api.ts'

function serve(ctx, handler) {
  const storage = Object.getOwnPropertyDescriptor(globalThis, 'localStorage')
  Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: { getItem: () => '' } })
  ctx.after(() => {
    if (storage) Object.defineProperty(globalThis, 'localStorage', storage)
    else delete globalThis.localStorage
  })
  ctx.mock.method(globalThis, 'fetch', (url, init) => handler(new URL(url, 'http://localhost'), init))
}

test('basic admin displays request only the required projection', async ctx => {
  const requests = []
  serve(ctx, (url, init) => {
    requests.push(url)
    assert.equal(init.headers.get('X-Codex2API-Client'), 'admin-ui')
    return new Response('{}')
  })
  await api.getAPIKeyStatus()
  await api.getAPIKeyOptions()
  await api.getStats()
  await api.getAccountsPage({ page: 1, pageSize: 10 })
  await api.getAccountsPage({ page: 2, pageSize: 20, deferCounts: true, channel: 'codex' })
  const { signal } = new AbortController()
  await api.getAccountPageCounts([1, 3], signal, true)
  await api.getAccountPageCounts([1, 3], signal)
  await api.getAPIKeys()
  assert.equal(requests[0].pathname, '/api/admin/keys/status')
  assert.equal(requests[1].search, '?view=options')
  assert.equal(requests[2].search, '?view=display')
  assert.equal(requests[3].searchParams.get('counts'), null)
  assert.equal(requests[4].searchParams.get('counts'), 'deferred')
  assert.equal(requests[4].searchParams.get('channel'), 'codex')
  assert.equal(requests[5].pathname, '/api/admin/accounts/page-stats')
  assert.deepEqual(Object.fromEntries(requests[5].searchParams), { ids: '1,3', view: 'counts', fresh: '1' })
  assert.equal(requests[6].searchParams.get('fresh'), null)
  assert.equal(requests[7].search, '')
})

test('page deadline also releases a stalled response body and permits a later poll', async ctx => {
  ctx.mock.timers.enable({ apis: ['setTimeout'] })
  const signals = []
  let reading = false
  serve(ctx, (url, init) => {
    signals.push(init.signal)
    return signals.length === 1
      ? { ok: true, status: 200, text: () => { reading = true; return new Promise(() => {}) } }
      : new Response('{"configured":true}')
  })
  const pending = api.getAPIKeyStatus()
  await Promise.resolve()
  await Promise.resolve()
  assert.equal(reading, true)
  ctx.mock.timers.tick(5000)
  await assert.rejects(pending, /请求超时/)
  assert.equal(signals[0].aborted, true)
  assert.deepEqual(await api.getAPIKeyStatus(), { configured: true })
  ctx.mock.timers.tick(6000)
  assert.equal(signals[1].aborted, false)
})

test('navigation cancels pending stats and a pre-canceled read never reaches fetch', async ctx => {
  const signals = []
  serve(ctx, (url, init) => { signals.push(init.signal); return new Promise(() => {}) })
  const controller = new AbortController()
  const pending = api.getAccountPageCounts([2], controller.signal)
  controller.abort()
  await assert.rejects(pending, { name: 'AbortError' })
  assert.equal(signals[0].aborted, true)
  await assert.rejects(api.getStats(controller.signal), { name: 'AbortError' })
  assert.equal(signals.length, 1)
})

test('the account detail panel opts into combined reads and preserves explicit refresh', async ctx => {
  const requests = []
  serve(ctx, url => { requests.push(Object.fromEntries(url.searchParams)); return new Response('{"stats":{}}') })
  await api.getAccountPageStats([1, 3], undefined, 'display')
  await api.getAccountPageStats([2], undefined, 'fresh')
  await api.getAccountPageStats([2], undefined, 'official')
  await api.getAccountPageStats([1])
  assert.deepEqual(requests, [
    { ids: '1,3', view: 'display' },
    { ids: '2', view: 'display', fresh: '1' },
    { ids: '2', view: 'official' },
    { ids: '1' },
  ])
})
