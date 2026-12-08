import assert from 'node:assert/strict'
import { test } from 'node:test'
import { accountBillingWindowPending, currentAccountBillingValues, nextAccountBillingExpiry } from './accountBillingSnapshot.ts'

const now = Date.parse('2026-10-30T06:00:00Z')
const end = new Date(now + 3600000).toISOString()
const snapshot = { billed_7d: 1200, billed_7d_reset_at: end, billed_7d_start_at: new Date(Date.parse(end) - 604800000).toISOString() }
const account = { reset_7d_at: end, usage_window_7d_seconds: 604800 }

test('current snapshot preserves real zero and suppresses expired money', () => {
  assert.equal(currentAccountBillingValues(account, snapshot, now).billed_7d, 1200)
  assert.equal(currentAccountBillingValues(account, { ...snapshot, billed_7d: 0 }, now).billed_7d, 0)
  assert.equal(currentAccountBillingValues(account, snapshot, Date.parse(end)).billed_7d, undefined)
  assert.equal(accountBillingWindowPending(account, '7d', Date.parse(end)), true)
})

test('new period rejects old row and late page response, accepts new snapshot', () => {
  const nextEnd = new Date(Date.parse(end) + 604800000).toISOString()
  const nextNow = Date.parse(end) + 1000
  const row = { ...account, ...snapshot, reset_7d_at: nextEnd }
  assert.equal(currentAccountBillingValues(row, snapshot, nextNow).billed_7d, undefined)
  assert.equal(currentAccountBillingValues(row, { billed_7d: 3, billed_7d_reset_at: nextEnd, billed_7d_start_at: end }, nextNow).billed_7d, 3)
  assert.equal(row.billed_7d, 1200, 'original snapshot must not be mutated')
})

test('invalid boundaries and unversioned amounts do not masquerade as a current period', () => {
  for (const value of ['', 'invalid', undefined]) {
    assert.equal(currentAccountBillingValues({ reset_7d_at: value }, snapshot, now).billed_7d, undefined)
  }
  assert.equal(currentAccountBillingValues(account, { billed_7d: 9000 }, now).billed_7d, undefined)
  for (const value of [-1, Infinity, NaN]) {
    assert.equal(currentAccountBillingValues(account, { ...snapshot, billed_7d: value }, now).billed_7d, undefined)
  }
})

test('page timer picks one earliest active expiry and ignores expired windows', () => {
  const shortEnd = new Date(now + 1000).toISOString()
  const rows = [account, { reset_5h_at: shortEnd }]
  assert.equal(nextAccountBillingExpiry(rows, now), now + 1000)
  assert.equal(nextAccountBillingExpiry(rows, now + 1000), Date.parse(end))
  assert.equal(nextAccountBillingExpiry(rows, Date.parse(end)), undefined)
})

test('monthly and weekly amounts sharing a reset cannot be mixed', () => {
  const monthly = { ...snapshot, billed_7d: 4800, billed_7d_start_at: new Date(Date.parse(end) - 30*86400000).toISOString() }
  assert.equal(currentAccountBillingValues(account, monthly, now).billed_7d, undefined)
  assert.equal(currentAccountBillingValues({ ...account, usage_window_7d_seconds: 30*86400 }, monthly, now).billed_7d, 4800)
})
