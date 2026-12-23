import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describeSubscription, buildSubscriptionTooltip, subscriptionDate } from './subscriptionPresentation.ts'

const messages = JSON.parse(readFileSync(new URL('../locales/zh.json', import.meta.url), 'utf8')).accounts
const t = (key, values = {}) => (messages[key.replace('accounts.', '')] || key).replace(/\{\{(\w+)\}\}/g, (_, field) => String(values[field] ?? ''))
const base = { business_status: 'active', billing_status: 'not_delinquent', auto_renew: 'enabled', sync_state: 'confirmed', days_remaining: 20, days_overdue: 0, timezone: 'Asia/Shanghai', expires_at: '2030-12-03T18:00:00Z', display_date: '2030-12-03T18:00:00Z', last_successful_at: '2030-11-12T07:00:00Z' }

test('subscription badges match the agreed compact status table', () => {
  const cases = [
    [{}, '2030-12-04 续订', 'neutral'],
    [{ auto_renew: 'disabled' }, '2030-12-04 到期', 'neutral'],
    [{ auto_renew: 'unknown' }, '权益至 2030-12-04', 'neutral'],
    [{ days_remaining: 2 }, '2030-12-04 续订', 'amber'],
    [{ business_status: 'grace_period', billing_status: 'delinquent', grace_until: '2030-11-13T19:00:00Z' }, '欠费宽限 · 至 11-14', 'orange'],
    [{ business_status: 'grace_ended' }, '宽限已结束 · 待复查', 'red'],
    [{ business_status: 'delinquent' }, '欠费 · 宽限未知', 'orange'],
    [{ business_status: 'inactive' }, '无活跃订阅', 'gray'],
    [{ business_status: 'expired' }, '日期已过 · 待复查', 'amber'],
    [{ business_status: 'active_unknown_date' }, '订阅有效 · 日期未知', 'blue'],
    [{ business_status: 'no_record' }, '未查到订阅记录', 'gray'],
    [{ business_status: 'conflict' }, '信息不一致 · 待复查', 'amber'],
  ]
  for (const [patch, label, tone] of cases) assert.deepEqual(describeSubscription({ ...base, ...patch }, t, true), { label, tone })
})

test('failed checks retain the known badge and never claim a payment', () => {
  const failed = { ...base, sync_state: 'failed', renewal_detected_at: '2030-11-11T00:00:00Z' }
  assert.deepEqual(describeSubscription(failed, t, true), describeSubscription(base, t, true))
  const tooltip = buildSubscriptionTooltip(failed, t, 'zh-CN')
  assert.match(tooltip, /查询失败/)
  assert.doesNotMatch(tooltip, /已续费|已付款|检测到续费/)
  const pending = describeSubscription({ ...base, business_status: 'unknown', sync_state: 'pending', renewal_detected_at: '2030-11-11T00:00:00Z' }, t, true)
  assert.equal(pending.label, '信息待复查')
})

test('unknown billing does not turn legacy grace metadata into a debt claim', () => {
  const status = describeSubscription({ ...base, business_status: 'grace_period', billing_status: 'unknown', grace_until: '2030-11-13T19:00:00Z' }, t, true)
  assert.equal(status.label, '宽限期 · 至 11-14')
  assert.deepEqual(describeSubscription(undefined, t, true), { label: '待查询', tone: 'gray' })
  assert.equal(describeSubscription(undefined, t, false), null)
})

test('date rendering follows the server business timezone', () => {
  assert.equal(subscriptionDate(base.expires_at, 'Asia/Shanghai'), '2030-12-04')
  assert.equal(subscriptionDate(base.expires_at, 'UTC'), '2030-12-03')
  assert.equal(subscriptionDate('bad date', 'UTC'), '—')
})
