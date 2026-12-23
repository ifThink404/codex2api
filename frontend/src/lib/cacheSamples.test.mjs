import assert from 'node:assert/strict'
import test from 'node:test'
import { cacheSampleRates, unreportedCacheReads } from './cacheSamples.ts'

test('request hits and token reads use independent measured denominators', () => {
  assert.deepEqual(cacheSampleRates({requests:2,hits:1,input_tokens:1000,read_tokens:80}), {requests:'50.0%',tokens:'8.0%'})
  assert.deepEqual(cacheSampleRates({requests:2,hits:0,input_tokens:1000,read_tokens:0}), {requests:'0.0%',tokens:'0.0%'})
})
test('missing, invalid and pre-upgrade samples do not display as misses', () => {
  for(const input of [undefined, {requests:0,hits:0,input_tokens:0,read_tokens:0}, {requests:1,hits:2,input_tokens:10,read_tokens:20}]){
    assert.deepEqual(cacheSampleRates(input),{requests:'—',tokens:'—'})
  }
})

test('no cache measurement is never a reported zero', () => {
  const unknown = { requests: 0, hits: 0, input_tokens: 0, read_tokens: 0, unreported: 4 }
  assert.deepEqual(cacheSampleRates(unknown), { requests: '—', tokens: '—' })
  assert.equal(unreportedCacheReads(unknown), 4)
  assert.equal(unreportedCacheReads({ ...unknown, unreported: 0 }), 0)
  assert.equal(unreportedCacheReads({ ...unknown, unreported: -1 }), null)
  assert.equal(unreportedCacheReads(undefined), null)
  assert.deepEqual(cacheSampleRates({ ...unknown, requests: 1, input_tokens: 1024 }), { requests: '0.0%', tokens: '0.0%' })
})
