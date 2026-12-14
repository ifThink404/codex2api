import test from 'node:test'
import assert from 'node:assert/strict'
import { deviceLockSettings, eventBasis, learningBreakdown, learningPause, observationFeedback, replaySummary } from './antiCyber.ts'

const strict = { enabled: true, mode: 'enforce', protection_level: 'strict', l2_enabled: true }

test('learning is unavailable while loading, disabled, in light or explicitly paused', () => {
  assert.ok(learningPause(null, null))
  for (const override of [{enabled: false}, {mode: 'off'}, {protection_level:'light'}, {l2_enabled:false}, {learning_enabled:false}]) {
    assert.ok(learningPause(strict, {...strict, ...override}))
  }
  assert.equal(learningPause(strict, strict), '')
  assert.equal(learningPause(strict, {...strict, protection_level:'standard'}), '')
  assert.ok(learningPause({...strict, l2_enabled:false}, {...strict, l2_enabled:undefined}))
})

test('manual samples need an accepted result and actual cluster keys, even with an HTTP success', () => {
  for (const result of [
    {accepted: false, cluster_keys: null, skip_reason: 'l2_disabled'},
    {accepted: false, cluster_keys: ['one']},
    {accepted: true, cluster_keys: []},
    {accepted: true, cluster_keys: null},
    {accepted: true, cluster_keys: ['']},
    undefined,
  ]) {
    assert.equal(observationFeedback({ok: true, result}).applied, false)
  }
  const rejection = observationFeedback({ok:false, result:{accepted:false, skip_reason:'light_mode'}})
  assert.match(rejection.message, /轻度/)
  const success = observationFeedback({ok:true, result:{accepted:true, cluster_keys:['key_a','key_b','key_a']}})
  assert.equal(success.applied, true)
  assert.match(success.message, /2 个/)
  assert.doesNotMatch(success.message, /key_a|key_b/)
})

test('replay status distinguishes no evidence, unchanged anchors, interruption and failure', () => {
  const sample = {trigger: 'activation', status: 'complete', candidates: 9, accepted: 1, unchanged: 2, skipped: 5, expired: 1}
  assert.equal(replaySummary(undefined), '')
  assert.match(replaySummary(sample), /复核 9 条.*采纳 1 条.*已覆盖 2 条.*5 条.*过期 1 条/)
  assert.match(replaySummary({...sample, trigger:'startup',candidates:0}), /启动补学.*没有/)
  assert.match(replaySummary({...sample,status:'running'}), /进行中/)
  assert.match(replaySummary({...sample,status:'interrupted'}), /中止/)
  assert.match(replaySummary({...sample,status:'failed'}), /未完成/)
})

test('device policy accepts only bounded positive integers', () => {
  for (const [threshold,hours] of [['2','2'],['1','1'],['1000','8760'],['3','12']]) {
    assert.deepEqual(deviceLockSettings(threshold,hours), {device_lock_threshold:Number(threshold),device_lock_hours:Number(hours)})
  }
  for (const bad of ['', '0', '-1', '1.1', '2e1', ' ', 'NaN', '8761']) {
    assert.equal(deviceLockSettings('2', bad), null)
    assert.equal(deviceLockSettings(bad, '2'), null)
  }
  assert.equal(deviceLockSettings('1001','2'), null)
})

test('a pending persistence retry never reports a durable save', () => {
  const result = observationFeedback({ok:true,result:{accepted:true,persistence_pending:true,cluster_keys:['k']}})
  assert.equal(result.applied,false)
  assert.match(result.message,/数据库/)
})

test('CY counters distinguish first observations, duplicates, skipped evidence and historical confirmations', () => {
  assert.deepEqual(learningBreakdown(undefined), [])
  const reasons = {incomplete_task: 1, awaiting_confirmation: 6, same_observation: 4, unknown: 3, allowlist: 0}
  const rows = learningBreakdown({reasons})
  assert.deepEqual(rows.map(({count}) => count), [6, 4, 3, 1])
  assert.deepEqual(rows.map(({label}) => label), ['首次候选', '同会话或同一请求', 'unknown', '正文截断'])
  assert.match(eventBasis({layer:'upstream_cyber_pending'}, {}), /不拦截/)
  assert.match(eventBasis({layer:'l2',cluster_key:'repeat:123'}, {}), /完整任务/)
  const history = {trigger:'startup',status:'complete',candidates:9,accepted:2,corroborated:2,pending:5,unchanged:1,skipped:1,expired:0}
  assert.match(replaySummary(history), /复核 9 条.*采纳 2 条.*跨会话确认 2 条.*确认流程 5 条/)
  assert.match(replaySummary({...history,cy_read:11,cy_candidates:8,cy_accepted:2}), /上游 CY 11 条，进入复核 8 条，采纳 2 条/)
  assert.match(replaySummary({...history,cy_read:6,candidates:0}), /CY 6 条，进入复核 0 条，采纳 0 条/)
})

test('local, learned and existing locks have distinct audit explanations', () => {
  const anchors = {exact:'精确指纹'}
  assert.equal(eventBasis({layer:'l1'}, anchors), '当前任务规则')
  assert.equal(eventBasis({layer:'l1',cluster_key:'legacy'}, anchors), '旧版本本地记录')
  assert.equal(eventBasis({layer:'l2',anchor:'exact'}, anchors), '精确指纹')
  assert.equal(eventBasis({layer:'l2',anchor:'history_taint'}, anchors), '关联历史消息')
  assert.equal(eventBasis({layer:'conversation_lock'}, anchors), '会话锁重复命中')
  assert.equal(eventBasis({layer:'device_lock'}, anchors), '已有设备锁')
  assert.equal(eventBasis({layer:'actor_cooldown'}, anchors), '用户处于冷却期')
  assert.match(observationFeedback({ok:false, result:{accepted:false, skip_reason:'local_decision'}}).message, /不参与自学习/)
})
