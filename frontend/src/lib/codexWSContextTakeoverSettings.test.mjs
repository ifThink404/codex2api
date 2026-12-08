import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

import { buildWritableSettingsPayload } from './settingsPayload.ts'

test('legacy WS context takeover switch is typed, default-off, and auto-saved', () => {
  const types = readFileSync(new URL('../types.ts', import.meta.url), 'utf8')
  assert.match(types, /codex_ws_context_takeover: boolean/)
  const settings = readFileSync(new URL('../pages/Settings.tsx', import.meta.url), 'utf8')
  assert.match(settings, /codex_ws_context_takeover: false/)
  assert.match(settings, /codex_ws_context_takeover: cacheNormalized\.codex_ws_context_takeover \?\? false/)
  const cardStart = settings.indexOf("<SettingsCard title={t('settings.codexWebsocket')}")
  assert.ok(cardStart >= 0)
  const card = settings.slice(cardStart, settings.indexOf('</SettingsCard>', cardStart))
  const fieldStart = card.indexOf("<SettingField label={t('settings.codexWSContextTakeover')}")
  assert.ok(fieldStart >= 0)
  const field = card.slice(fieldStart, card.indexOf('</SettingField>', fieldStart))
  assert.match(field, /description=\{t\('settings\.codexWSContextTakeoverHint'\)\}/)
  assert.match(field, /channels=\{CHANNELS_CODEX_ONLY\}/)
  assert.match(field, /checked=\{settingsForm\.codex_ws_context_takeover\}/)
  assert.match(field, /autoSaveBooleanField\('codex_ws_context_takeover', checked\)/)
  assert.doesNotMatch(field, /disabled=/)
})

test('writable settings payload preserves both WS context takeover values without adding it to unrelated patches', () => {
  for (const enabled of [true, false]) {
    assert.deepEqual(buildWritableSettingsPayload({ codex_ws_context_takeover: enabled }), {
      codex_ws_context_takeover: enabled,
    })
  }
  assert.deepEqual(buildWritableSettingsPayload({ site_name: 'unchanged transport' }), {
    site_name: 'unchanged transport',
  })
})

test('WS translations distinguish the automatic default profile from legacy switches', () => {
  for (const locale of ['zh', 'en', 'zh-TW']) {
    const { settings } = JSON.parse(readFileSync(new URL(`../locales/${locale}.json`, import.meta.url), 'utf8'))
    assert.ok(settings.codexWSContextTakeover, locale)
    const hint = settings.codexWSContextTakeoverHint
    for (const constraint of [
      /默认传输模式会自动协商字典复用|預設傳輸模式會自動協商字典重用|default transport profile automatically negotiates dictionary reuse/,
      /此开关仅控制旧传输模式|此開關僅控制舊傳輸模式|this switch only controls legacy profiles/,
      /单消息单数据帧|單訊息單資料幀|one data frame per message/,
      /服务端仍可拒绝压缩|伺服器仍可拒絕壓縮|server may decline compression/,
      /要求独立压缩|要求獨立壓縮|require independent messages/,
      /32 KiB/,
      /压缩器按需复用|壓縮器按需重用|compressors are pooled/,
      /修改仅影响新建连接|修改僅影響新建連線|Changes affect new connections only/,
      /不中断已有连接或续链|不中斷既有連線或續接|preserving existing connections, continuation/,
      /不修改聊天上下文及会话 ID|不修改對話內容及會話 ID|preserving.*conversation IDs/,
    ]) {
      assert.match(hint, constraint, locale)
    }
    assert.doesNotMatch(hint, /client_max_window_bits/, locale)
    assert.doesNotMatch(hint, /每条连接占用更多内存|每條連線佔用更多記憶體|higher per-connection memory/, locale)
  }
})
