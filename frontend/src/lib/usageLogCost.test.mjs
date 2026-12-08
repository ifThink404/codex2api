import assert from 'node:assert/strict'
import test from 'node:test'
import { usageLogDisplayCost } from './usageLogCost.ts'

test('a priced stream error is visible alongside successful usage', () => {
  const success = { status_code: 200, user_billed: 0.1, account_billed: 0.1 }
  const failed = { status_code: 598, user_billed: 0.2, account_billed: 0.2 }
  assert.equal(usageLogDisplayCost(success), 0.1)
  assert.equal(usageLogDisplayCost(failed), 0.2)
  assert.equal((usageLogDisplayCost(success) + usageLogDisplayCost(failed)).toFixed(2), '0.30')
  assert.equal(usageLogDisplayCost({ status_code: 403, total_cost: 1, output_tokens: 20 }), null)
})

test('cancellations and internal usage stay out of displayed billing', () => {
  assert.equal(usageLogDisplayCost({ status_code: 499, user_billed: 0.2 }), null)
  assert.equal(usageLogDisplayCost({ status_code: 200, internal_reason: 'probe', user_billed: 0.2 }), null)
})

test('explicit zero user billing is distinct from an older missing field', () => {
  assert.equal(usageLogDisplayCost({ status_code: 200, user_billed: 0, account_billed: 4 }), 0)
  assert.equal(usageLogDisplayCost({ status_code: 200, account_billed: 4 }), 4)
  assert.equal(usageLogDisplayCost({ status_code: 200, input_tokens: 1 }), 0)
})
