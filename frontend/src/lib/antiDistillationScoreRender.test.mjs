// Render the same TSX used in both the ranking dialog and the recent-event
// disclosure. Node's built-in test runner has no JSX loader; transpile the
// single presentational component using the project's existing TypeScript.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import test from 'node:test'
import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createInstance } from 'i18next'
import ts from 'typescript'

const source = new URL('../components/AntiDistillationScoreDetails.tsx', import.meta.url)
const compiled = ts.transpileModule(readFileSync(source, 'utf8'), {
  compilerOptions: { jsx: ts.JsxEmit.ReactJSX, module: ts.ModuleKind.CommonJS },
}).outputText
// The compiled component resolves the CommonJS binding; use that same React context.
const require = createRequire(import.meta.url)
const { I18nextProvider } = require('react-i18next')
const exported = {}
new Function('exports', 'require', compiled)(exported, require)
const i18n = createInstance()
await i18n.init({
  lng: 'zh',
  resources: { zh: { translation: JSON.parse(readFileSync(new URL('../locales/zh.json', import.meta.url))) } },
})
function render(props) {
  const html = renderToStaticMarkup(React.createElement(I18nextProvider, { i18n },
    React.createElement(exported.default, props)))
  return html.replace(/<[^>]*>/g, '')
}

test('inherited score uses the threshold and floor adjustment from this event', () => {
  const text = render({ score: 85, threshold: 85, signals: ['virtual_pipeline_quarantine_active'],
    detail: { source: 'inherited', inherited_score: 75, threshold_floor_adjustment: 10 } })
  assert.match(text, /原隔离分数\+75/)
  assert.match(text, /当时阈值补差\+10/)
  assert.match(text, /85 \/ 85/)
  assert.doesNotMatch(text, /重复加重/)
})

test('new request and old unitemized score keep their respective explanations', () => {
  const request = render({ score: 75, threshold: 75, detail: { source: 'request',
    base_score: 75, base_weights: { virtual_pipeline_scraping: 75 }, duplicate_adjustment: 0, cache_adjustment: 0 } })
  assert.match(request, /\+75/)
  assert.match(request, /75 \/ 75/)
  assert.doesNotMatch(request, /当时阈值补差/)
  const legacy = render({ score: 70 })
  assert.match(legacy, /旧记录未保存评分分项/)
  assert.doesNotMatch(legacy, /70 \/ /)
})

test('pipeline observations distinguish missing measurements, zero weights and inherited scores', () => {
  const text = render({ score: 75, threshold: 75, detail: { source: 'inherited', inherited_score: 75,
    threshold_floor_adjustment: 0, pipeline_score_detail: { score: -10, threshold: 65, samples: 10,
      min_samples: 12, scoring_enabled: true, axis_allows_additive: false,
      strict_ready: false, additive_ready: false, mixed_veto: false, traits: [
        { id: 'session', unit: 'percent', observed: 8, denominator: 10, required: 50, known: true, matched: true, weight: -10, contribution: -10 },
        { id: 'zero_cache', unit: 'percent', observed: 0, denominator: 0, required: 95, known: false, matched: false, weight: 25, contribution: 0, min_input_tokens: 1024 },
        { id: 'burst', unit: 'count', observed: 10, required: 8, known: true, matched: true, weight: 0, contribution: 0 },
      ] } } })
  assert.match(text, /原隔离时的管线评分 · -10 \/ 65/)
  assert.match(text, /样本数 10 \/ 12/)
  assert.match(text, /仅能通过严格规则触发拦截/)
  assert.match(text, /未达到加权规则的最低要求/)
  assert.match(text, /8\/10 \(80%\)≥ 50%-10-10 命中/)
  assert.match(text, /未知≥ 95%输入 token ≥ 1024\+250/)
  assert.match(text, /≥ 800 命中/)
})

test('thread_source shows its recorded scoring contribution', () => {
  const text = render({ score: 70, detail: { source: 'request', pipeline_score_detail: {
    score: 70, threshold: 65, samples: 20, traits: [{ id: 'thread_source', unit: 'percent',
      observed: 20, denominator: 20, required: 60, known: true, matched: true, weight: -8, contribution: -8 }],
  } } })
  assert.match(text, /20\/20 \(100%\)≥ 60%-8-8 命中/)
})
