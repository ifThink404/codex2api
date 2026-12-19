// Render the shipping review component with each bundled locale, without
// needing a live settings server or collecting any user content.
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createInstance } from 'i18next'
import ts from 'typescript'

const require = createRequire(import.meta.url)
const { I18nextProvider } = require('react-i18next')
const file = new URL('../components/AntiDistillationReview.tsx', import.meta.url)
const compiled = ts.transpileModule(readFileSync(file, 'utf8'), {
  compilerOptions: { jsx: ts.JsxEmit.ReactJSX, module: ts.ModuleKind.CommonJS },
}).outputText
const exported = {}
new Function('exports', 'require', compiled)(exported, require)
const counts = { evaluated: 36, reconsider: 36, inherited: 35, reconsider_inherited: 35 }

for (const lang of ['zh', 'zh-TW', 'en']) {
  test(`anti-distillation policy review distinguishes inheritance and empty history (${lang})`, async () => {
    const i18n = createInstance()
    const translation = JSON.parse(readFileSync(new URL(`../locales/${lang}.json`, import.meta.url)))
    await i18n.init({ lng: lang, fallbackLng: false, resources: { [lang]: { translation } } })
    const labels = translation.settings.distillationReview
    const render = data => renderToStaticMarkup(React.createElement(I18nextProvider, { i18n },
      React.createElement(exported.default, { data }))).replace(/<[^>]*>/g, '')
    const empty = render({ evaluated: 0 })
    assert.ok(empty.includes(labels.empty))
    assert.ok(!empty.includes(labels.newReview))
    const populated = render({
      ...counts, first_contact: 36, by_identity: { gateway_fallback: counts }, by_stream: { stream: counts },
      by_reason: { metadata_only: 36 },
    })
    assert.ok(populated.includes(labels.newReview + '1'))
    assert.ok(populated.includes(labels.inheritedReview + '35'))
    assert.ok(populated.includes(labels.reasons.metadata_only))
    assert.ok(populated.includes(translation.settings.distillationRules.identities.gateway_fallback))
    assert.ok(populated.includes(labels.stream))
    assert.ok(!populated.includes('settings.'))
    for (const code of ['metadata_only', 'sparse_cache', 'isolated_output', 'shared_source', 'short_history', 'missing_origin', 'supported']) {
      assert.ok(labels.reasons[code]?.length > 0)
    }
  })
}
