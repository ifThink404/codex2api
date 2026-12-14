import type { AntiCyberConfig, AntiCyberEvent, AntiCyberObservation, AntiCyberReplay, AntiCyberStats } from '../types'

const reasons: Record<string, string> = {
  protection_off: '反 Cyber 已关闭，学习与匹配已暂停。',
  l2_disabled: 'L2 已关闭。保留已有隔离簇，暂停学习和匹配。关闭期间的新事件仅供审计。',
  incomplete_task: '正文不完整，跳过自动学习。',
  local_decision: '本地识别结果仅记录本次事件，不参与自学习。',
  light_mode: '轻度档只检查当前用户消息。切换到标准或严格档后，系统会复核有效期内的上游事件。',
  config_changed: '配置已更新，请核对当前档位后重试。',
  no_eligible_content: '样本没有可学习的有效正文，或已在白名单中。',
}

export function learningPause(config: AntiCyberConfig | null, stats: AntiCyberStats | null): string {
  if (!config || !stats) return '正在读取自学习状态…'
  if (!stats.enabled || stats.mode === 'off') return reasons.protection_off
  if (!(stats.l2_enabled ?? config.l2_enabled)) return reasons.l2_disabled
  if ((stats.protection_level ?? config.protection_level) === 'light') return reasons.light_mode
  if (stats.learning_enabled === false) return '自学习已暂停，请核对当前配置。'
  return ''
}

export function observationFeedback(response: AntiCyberObservation) {
  const result = response.result
  const count = new Set(result?.cluster_keys?.filter(Boolean)).size
  if (result?.persistence_pending) {
    return { applied: false, message: '样本已在当前进程生效，写入数据库失败。请检查服务日志，确认保存后再重启。' }
  }
  if (response.ok && result?.accepted && count > 0) {
    return { applied: true, message: '已应用 ' + count + ' 个隔离指纹。' }
  }
  const reason = reasons[result?.skip_reason ?? ''] || '没有生成有效的隔离指纹，请核对样本和学习设置。'
  return { applied: false, message: '未应用样本。' + reason }
}

export function replaySummary(replay?: AntiCyberReplay): string {
  if (!replay) return ''
  const source = replay.trigger === 'startup' ? '启动补学' : '配置变更后补学'
  if (replay.status === 'running') return source + '进行中…'
  if (replay.status === 'failed') return source + '未完成，请检查服务日志。'
  if (replay.status === 'interrupted') return source + '因配置变化而中止。'
  if (!replay.candidates) return source + '时没有符合读取条件的审计记录。'
  return [
    source + '复核 ' + replay.candidates + ' 条',
    '采纳 ' + replay.accepted + ' 条',
    '已覆盖 ' + replay.unchanged + ' 条',
    '证据不足或已豁免 ' + replay.skipped + ' 条',
    '过期 ' + replay.expired + ' 条',
  ].join(' · ')
}

export function deviceLockSettings(threshold: string, hours: string) {
  if (!/^\d+$/.test(threshold) || !/^\d+$/.test(hours)) return null
  const count = Number(threshold)
  const duration = Number(hours)
  if (count < 1 || count > 1000 || duration < 1 || duration > 8760) return null
  return { device_lock_threshold: count, device_lock_hours: duration }
}

// Only show the basis stored with this event. The current protection level
// may differ from the setting that was active when the request was handled.
export function eventBasis(event: Pick<AntiCyberEvent, 'layer' | 'category' | 'anchor' | 'cluster_key'>, anchors: Record<string, string>): string {
  if (event.layer === 'device_lock') return '已有设备锁'
  if (event.layer === 'conversation_lock' || event.category === 'conversation_locked') return '会话锁重复命中'
  if (event.layer === 'actor_cooldown') return '用户处于冷却期'
  if (event.layer === 'l1') return event.cluster_key ? '旧版本本地记录' : '当前任务规则'
  if (event.anchor === 'history_taint') return '关联历史消息'
  return anchors[event.anchor ?? ''] || event.anchor || '—'
}
