import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const settings = readFileSync(new URL('../pages/Settings.tsx', import.meta.url), 'utf8')

test('admission and 403 retry have independent shared switches and persisted numeric fields', () => {
  for (const field of ['request_interval_enabled', 'forbidden_retry_enabled']) {
    assert.match(settings, new RegExp(`<Switch[\\s\\S]*?checked=\\{settingsForm\\.${field}\\}[\\s\\S]*?autoSaveBooleanField\\('${field}'`))
  }
  for (const field of ['request_interval_ms', 'siwc_warmup_concurrency', 'siwc_warmup_minutes']) {
    assert.match(settings, new RegExp(`<DraftNumberInput[\\s\\S]*?value=\\{settingsForm\\.${field}\\}`))
    assert.match(settings, new RegExp(`autoSaveSettingsPatch\\(\\{ ${field}: value \\}\\)`))
  }
  assert.match(settings, /disabled=\{!settingsForm\.request_interval_enabled\}/)
})

test('admission and warmup descriptions exist in all supported languages', () => {
  for (const locale of ['zh', 'zh-TW', 'en']) {
    const data = JSON.parse(readFileSync(new URL(`../locales/${locale}.json`, import.meta.url), 'utf8'))
    for (const key of ['requestInterval', 'requestIntervalDesc', 'requestIntervalMS', 'requestIntervalMSDesc', 'siwcWarmupConcurrency', 'siwcWarmupConcurrencyDesc', 'siwcWarmupMinutes', 'siwcWarmupMinutesDesc', 'forbiddenRetryEnabledDesc']) {
      assert.equal(typeof data.settings[key], 'string', `${locale}/${key}`)
      assert.ok(data.settings[key].length)
    }
  }
})
