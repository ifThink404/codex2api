import assert from 'node:assert/strict'
import test from 'node:test'

import { buildModelPricingPreview } from './modelPricingPreview.ts'

test('single-tier models still receive a complete billing preview', () => {
  const preview = buildModelPricingPreview({
    input: 2.5,
    cached_input: 0.25,
    output: 15,
  })

  assert.equal(preview.mode, 'single')
  assert.deepEqual(preview.standard, { input: 2.5, cached: 0.25, output: 15 })
  assert.equal(preview.long, null)
  assert.equal(preview.priority, null)
  assert.match(preview.expression, /p \* 2\.5/)
})

test('long-context models expose threshold and both tier rates', () => {
  const preview = buildModelPricingPreview({
    input: 2.5,
    cached_input: 0.25,
    output: 15,
    input_long: 5,
    cached_input_long: 0.5,
    output_long: 22.5,
    long_context_threshold_tokens: 272000,
  })

  assert.equal(preview.mode, 'tiered')
  assert.equal(preview.threshold, 272000)
  assert.deepEqual(preview.long, { input: 5, cached: 0.5, output: 22.5 })
  assert.match(preview.expression, /len < 272000/)
  assert.match(preview.expression, /long_context/)
})

test('priority and flex conventions are represented for every supported tier', () => {
  const preview = buildModelPricingPreview({
    input: 5,
    cached_input: 0.5,
    output: 30,
    input_priority: 10,
    cached_input_priority: 1,
    output_priority: 60,
  })

  assert.deepEqual(preview.priority, { input: 10, cached: 1, output: 60 })
  assert.equal(preview.flexMultiplier, 0.5)
  assert.match(preview.expression, /service_tier.*flex/)
  assert.match(preview.expression, /service_tier.*priority/)
})

test('disabling long-context billing keeps saved prices and service tiers', () => {
  const pricing = Object.freeze({
    input: 2,
    cached_input: 0.1,
    output: 10,
    input_long: 4,
    cached_input_long: 0.2,
    output_long: 15,
    long_context_threshold_tokens: 272000,
  })
  const disabled = buildModelPricingPreview(pricing, false)
  assert.equal(disabled.mode, 'single')
  assert.equal(disabled.long, null)
  assert.doesNotMatch(disabled.expression, /long_context|len </)
  assert.deepEqual(disabled.standard, { input: 2, cached: 0.1, output: 10 })
  assert.equal(disabled.flexMultiplier, 0.5)
  assert.match(disabled.expression, /service_tier.*priority/)
  const restored = buildModelPricingPreview(pricing, true)
  assert.equal(restored.mode, 'tiered')
  assert.deepEqual(restored.long, { input: 4, cached: 0.2, output: 15 })
})

test('built-in long-context prices use the backend default threshold', () => {
  const pricing = { input: 2, output: 10, input_long: 4, output_long: 15 }
  const enabled = buildModelPricingPreview(pricing)
  assert.equal(enabled.threshold, 272000)
  assert.equal(enabled.mode, 'tiered')
  assert.match(enabled.expression, /len < 272000/)
  assert.equal(buildModelPricingPreview(pricing, false).mode, 'single')
})


test('image pricing preview splits text and image inputs without long-context multipliers', () => {
  const preview = buildModelPricingPreview({ input: 5, cached_input: 1.25, image_input: 8, cached_image_input: 2, output: 30 })
  assert.deepEqual(preview.image, { input: 8, cached: 2, output: 30 })
  assert.match(preview.expression, /text_input \* 5 \+ image_input \* 8/)
  assert.match(preview.expression, /cached_image \* 2 \+ image_output \* 30/)
  assert.equal(preview.long, null)
})
