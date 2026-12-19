import { useCallback, useEffect, useRef, useState } from 'react'
import { ShieldCheck, ShieldAlert, Fingerprint, Radar, Lock, Unlock, Play, Flame } from 'lucide-react'
import PageHeader from '../components/PageHeader'
import StatCard from '../components/StatCard'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { api } from '../api'
import { deviceLockSettings, eventBasis, learningBreakdown, learningPause, observationFeedback, replaySummary } from '../lib/antiCyber'
import { useConfirmDialog } from '../hooks/useConfirmDialog'
import { useToast } from '../hooks/useToast'
import { getErrorMessage } from '../utils/error'
import type { AntiCyberDeviceLock, AntiCyberCluster, AntiCyberConfig, AntiCyberEvent, AntiCyberStats } from '../types'

const ANCHOR_LABELS: Record<string, string> = {
  exact: '精确指纹',
  simhash: '相似正文',
  head_skeleton: '正文结构',
  target_entity: '目标实体',
  history_taint: '关联的历史消息',
}

const SOURCE_LABELS: Record<string, string> = {
  l1: 'L1 本地规则',
  l2: 'L2 指纹匹配',
  conversation_lock: '已有会话锁',
  actor_cooldown: '用户冷却',
  device_lock: '设备锁',
  upstream_cyber: '上游 cyber_policy',
  upstream_cyber_pending: '上游 CY · 待确认',
  upstream_cyber_repeat: '上游 CY · 跨会话确认',
  upstream_cyber_history: '上游 CY · 最近一条历史用户消息',
  upstream_cyber_candidate: '上游 CY · 历史候选（仅审计）',
  upstream_bio: '上游 bio_policy',
  upstream_invalid_prompt: '上游 invalid_prompt',
  db_warmup: '审计记录补学',
  manual: '手动/API 布防',
  admin_observe: '手动/API 布防',
}

type ProtectionLevel = 'light' | 'standard' | 'strict'

const PROTECTION_LEVELS: Array<{ key: ProtectionLevel; label: string; scope: string; risk: string; riskClass: string }> = [
  {
    key: 'light',
    label: 'light · 轻度',
    scope: '仅检查当前用户请求的具体操作，暂停 L2 学习与匹配，保留审计候选。',
    risk: '仅本次任务',
    riskClass: 'text-emerald-600 dark:text-emerald-400',
  },
  {
    key: 'standard',
    label: 'standard · 标准',
    scope: '开启 L2 后匹配精确指纹。仅在续接任务时核对最近一条完整的历史用户消息。',
    risk: '仅匹配完整任务指纹',
    riskClass: 'text-sky-600 dark:text-sky-400',
  },
  {
    key: 'strict',
    label: 'strict · 严格（默认）',
    scope: '在标准档基础上，对符合条件的短任务核对相似正文与操作目标。自动匹配还需本轮操作证据。',
    risk: '精确与相似匹配',
    riskClass: 'text-amber-600 dark:text-amber-400',
  },
]

export default function AntiCyber() {
  const { showToast } = useToast()
  const { confirm, confirmDialog } = useConfirmDialog()
  const [deviceLocks, setDeviceLocks] = useState<AntiCyberDeviceLock[]>([])
  const [deviceTotal, setDeviceTotal] = useState(0)
  const [thresholdDraft, setThresholdDraft] = useState<string>()
  const [hoursDraft, setHoursDraft] = useState<string>()
  const [config, setConfig] = useState<AntiCyberConfig | null>(null)
  const [stats, setStats] = useState<AntiCyberStats | null>(null)
  const [clusters, setClusters] = useState<AntiCyberCluster[]>([])
  const [events, setEvents] = useState<AntiCyberEvent[]>([])
  const [grouped, setGrouped] = useState(true)
  const groupedRef = useRef(true)
  const [loading, setLoading] = useState(false)
  const [gatewayKeysDraft, setGatewayKeysDraft] = useState('1,2,7')
  const [sampleDraft, setSampleDraft] = useState('')
  const [sampleTag, setSampleTag] = useState('')

  const [refreshFailed, setRefreshFailed] = useState(false)
  const refreshId = useRef(0)
  const polling = useRef(false)

  const refresh = useCallback(async (full = true) => {
    if (!full && polling.current) return
    const id = ++refreshId.current
    polling.current = true
    try {
      // The clusters endpoint already returns the corresponding counters.
      const [settings, { stats: current, clusters: rows, device_locks: locks, device_lock_total: lockTotal }, eventsRes] = await Promise.all([
        full ? api.getAntiCyberSettings() : null,
        api.getAntiCyberClusters(200),
        api.getAntiCyberEvents(80, undefined, groupedRef.current),
      ])
      if (id !== refreshId.current) return
      if (settings) {
        setConfig(settings.config)
        setGatewayKeysDraft((settings.config.gateway_user_key_ids || ['1', '2', '7']).join(','))
      } else {
        setConfig((prev) => prev && ({
          ...prev,
          enabled: current.enabled,
          mode: current.mode,
          protection_level: current.protection_level ?? prev.protection_level,
          response_mode: current.response_mode ?? prev.response_mode,
          l2_enabled: current.l2_enabled ?? prev.l2_enabled,
          device_lock_enabled: current.device_lock_enabled ?? prev.device_lock_enabled,
          device_lock_threshold: current.device_lock_threshold ?? prev.device_lock_threshold,
          device_lock_hours: current.device_lock_hours ?? prev.device_lock_hours,
        }))
      }
      setStats(current)
      setClusters(rows || [])
      setDeviceLocks(locks ?? [])
      setDeviceTotal(lockTotal ?? locks?.length ?? 0)
      setEvents(eventsRes.events || [])
      setRefreshFailed(false)
    } catch (err) {
      if (id !== refreshId.current) return
      setRefreshFailed(true)
      if (full) showToast(getErrorMessage(err), 'error')
    } finally {
      if (id === refreshId.current) polling.current = false
    }
  }, [showToast])

  useEffect(() => {
    void refresh()
    return () => { ++refreshId.current }
  }, [refresh])

  const configLoaded = !!config
  useEffect(() => {
    if (loading) return
    const timer = window.setInterval(() => { void refresh(!configLoaded) }, 8000)
    return () => window.clearInterval(timer)
  }, [refresh, loading, configLoaded])

  const patchSettings = async (patch: Partial<AntiCyberConfig>) => {
    // Invalidate a pre-save response so it cannot roll back a new setting.
    ++refreshId.current
    polling.current = false
    setLoading(true)
    try {
      const res = await api.updateAntiCyberSettings(patch)
      setConfig(res.config)
      setStats(res.stats)
      if (patch.device_lock_threshold !== undefined) setThresholdDraft(undefined)
      if (patch.device_lock_hours !== undefined) setHoursDraft(undefined)
      showToast('反 Cyber 配置已生效', 'success')
      void refresh(false)
    } catch (err) {
      showToast(getErrorMessage(err), 'error')
    } finally {
      setLoading(false)
    }
  }

  const switchMode = (mode: 'off' | 'shadow' | 'enforce') => {
    void patchSettings({ enabled: mode !== 'off', mode })
  }

  const releaseCluster = async (clusterKey?: string, all = false) => {
    setLoading(true)
    try {
      const res = await api.releaseAntiCyber({ cluster_key: clusterKey, all })
      setStats(res.stats)
      showToast(all ? '已解除全部隔离簇' : `已解封簇 ${clusterKey}`, 'success')
      await refresh()
    } catch (err) {
      showToast(getErrorMessage(err), 'error')
    } finally {
      setLoading(false)
    }
  }

  const releaseDevice = async (row: AntiCyberDeviceLock) => {
    if (!await confirm({
      title: '提前解除设备锁？',
      description: '设备 ' + row.device_key.slice(0, 12) + '… 的锁定历史会保留。下次上游返回 CY 时会立即再次锁定。',
      confirmText: '确认解除',
      tone: 'warning',
    })) return
    ++refreshId.current
    polling.current = false
    setLoading(true)
    try {
      await api.releaseAntiCyberDevice(row)
      showToast('已解除本次设备锁', 'success')
    } catch (err) {
      showToast(getErrorMessage(err), 'error')
    } finally {
      await refresh(false)
      setLoading(false)
    }
  }

  const threshold = thresholdDraft ?? String(config?.device_lock_threshold ?? 2)
  const hours = hoursDraft ?? String(config?.device_lock_hours ?? 2)
  const devicePolicy = deviceLockSettings(threshold, hours)
  const deviceChanged = devicePolicy && (devicePolicy.device_lock_threshold !== config?.device_lock_threshold || devicePolicy.device_lock_hours !== config?.device_lock_hours)
  const paused = learningPause(config, stats)
  const replay = replaySummary(stats?.last_replay)
  const learning = stats?.cy_learning
  const breakdown = learningBreakdown(learning)
  const toggleGrouping = () => {
    groupedRef.current = !groupedRef.current
    setGrouped(groupedRef.current)
    setEvents([])
    ++refreshId.current
    polling.current = false
    void refresh(false)
  }
  const submitObserve = async () => {
    if (paused) return
    if (!sampleDraft.trim()) {
      showToast('请输入要预热布防的样本提示词', 'error')
      return
    }
    setLoading(true)
    try {
      const response = await api.observeAntiCyber({ prompt_text: sampleDraft, tag: sampleTag || undefined })
      const feedback = observationFeedback(response)
      showToast(feedback.message, feedback.applied ? 'success' : 'warning')
      if (feedback.applied) {
        setSampleDraft('')
        setSampleTag('')
      }
      await refresh(false)
    } catch (err) {
      showToast(getErrorMessage(err), 'error')
    } finally {
      setLoading(false)
    }
  }

  const mode = config?.enabled ? config.mode : 'off'
  const protectionLevel: ProtectionLevel = config?.protection_level || 'strict'
  const responseMode = config?.response_mode || 'notice_200'
  const currentClusters = stats?.active_clusters ?? clusters.length

  return (
    <div className="space-y-5 p-4 sm:p-6">
      {confirmDialog}
      <PageHeader
        title="反 Cyber 监控"
        description="L1 检查当前请求，L2 匹配已学习的指纹。面板命中次数从本次启动开始统计。设备累计次数、锁定历史和隔离簇保存在数据库中。"
        onRefresh={() => void refresh()}
        actions={
          <div className="flex items-center gap-1.5 rounded-lg border border-border/70 bg-muted/40 p-1">
            {(['off', 'shadow', 'enforce'] as const).map((m) => (
              <Button
                key={m}
                size="sm"
                variant={mode === m ? 'default' : 'ghost'}
                aria-pressed={!!config && mode === m}
                disabled={loading}
                onClick={() => switchMode(m)}
              >
                {m === 'off' ? '关闭 Off' : m === 'shadow' ? '影子 Shadow' : '拦截 Enforce'}
              </Button>
            ))}
          </div>
        }
      />

      {refreshFailed && (
        <div role="alert" className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-3 text-sm text-amber-700 dark:text-amber-300">
          数据刷新失败，当前显示上次读取的结果。请稍后刷新。
        </div>
      )}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          icon={<Radar />}
          iconClass="blue"
          label="总检测请求数"
          value={stats?.total_inspected ?? '—'}
          sub={`影子模式预判 ${stats?.shadow_would_block ?? 0} 次`}
        />
        <StatCard
          icon={<ShieldAlert />}
          iconClass="red"
          label="L1 规则命中"
          value={stats?.l1_blocked ?? '—'}
          sub="只处理本次请求，不累计锁定"
        />
        <StatCard
          icon={<Fingerprint />}
          iconClass="purple"
          label="L2 指纹命中"
          value={stats?.l2_blocked ?? '—'}
          sub="会话锁和用户冷却单独计数"
        />
        <StatCard
          icon={<ShieldCheck />}
          iconClass="green"
          label={paused ? '保留的隔离簇' : '有效隔离簇'}
          value={stats?.active_clusters ?? '—'}
          sub={`上游学习 ${stats?.upstream_learned ?? 0} 条 · 审计补学 ${stats?.db_warmed ?? 0} 条`}
        />
      </div>

      <Card>
        <CardHeader className="pb-0">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle className="text-sm font-semibold">监控力度档位</CardTitle>
            <span className="text-xs text-muted-foreground">
              <strong className="text-foreground">{stats?.protection_level || protectionLevel}</strong>
              {' · '}{!config ? '正在读取状态' : mode === 'off' ? '本地防护已暂停，保留当前档位' : mode === 'shadow' ? '观察模式，仅记录命中' : '当前档位已启用'}
            </span>
          </div>
        </CardHeader>
        <CardContent className="space-y-3 pt-0 text-sm">
          <div className="grid grid-cols-1 gap-2.5 md:grid-cols-3">
            {PROTECTION_LEVELS.map((lvl) => {
              const active = protectionLevel === lvl.key
              return (
                <button
                  key={lvl.key}
                  type="button"
                  disabled={loading || !config || active}
                  aria-pressed={active}
                  onClick={() => void patchSettings({ protection_level: lvl.key })}
                  className={`rounded-lg border p-3 text-left transition-colors ${
                    active
                      ? 'border-primary bg-primary/5 ring-1 ring-primary/40'
                      : 'border-border/60 bg-muted/20 hover:border-border hover:bg-muted/40'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold">{lvl.label}</span>
                    {active && config && <span className="rounded bg-primary/15 px-1.5 py-0.5 text-[11px] text-primary">{mode === 'off' ? '已暂停' : mode === 'shadow' ? '观察中' : '生效中'}</span>}
                  </div>
                  <div className={`mt-1 text-xs font-medium ${lvl.riskClass}`}>{lvl.risk}</div>
                  <p className="mt-1.5 text-xs leading-relaxed text-muted-foreground">{lvl.scope}</p>
                </button>
              )
            })}
          </div>
          <div className="flex items-start gap-2 rounded-lg border border-border/60 bg-muted/20 p-3 text-xs leading-relaxed text-muted-foreground">
            <ShieldCheck className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden="true" />
            <div>
              <p className="font-medium text-foreground">本地规则只处理本次请求</p>
              <p>单个术语和相同开头不足以触发自动隔离。L1 命中不写入自学习，L1 和 L2 命中均不新增设备锁、会话锁或用户冷却。</p>
              <p>已有锁仍按各自策略生效。设备锁只累计上游明确返回的 CY。会话锁由「Prompt 检查」独立控制，关闭反 Cyber 不会解除已有会话锁。</p>
            </div>
          </div>
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader className="pb-0">
            <CardTitle className="text-sm font-semibold">L2 指纹命中明细</CardTitle>
          </CardHeader>
          <CardContent className="min-w-0 pt-0">
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-2">
              {Object.entries(ANCHOR_LABELS).map(([key, label]) => (
                <div key={key} className="rounded-lg border border-border/60 bg-muted/20 p-3">
                  <div className="text-xs text-muted-foreground">{label}</div>
                  <div className="mt-1.5 text-xl font-bold tabular-nums">{stats?.l2_by_anchor?.[key] ?? (stats ? 0 : "—")}</div>
                </div>
              ))}
              <div className="rounded-lg border border-primary/20 bg-primary/5 p-3">
                <div className="text-xs text-muted-foreground">L2 合计</div>
                <div className="mt-1.5 text-xl font-bold tabular-nums">{stats?.l2_blocked ?? '—'}</div>
              </div>
            </div>
            <div className="mt-4 border-t border-border/60 pt-3">
              <h4 className="text-xs font-medium">其他处置 · 不计入 L2</h4>
              <div className="mt-2 flex flex-wrap gap-x-5 gap-y-2 text-sm text-muted-foreground">
                <span>已有会话锁 <strong className="text-foreground">{stats?.conversation_lock_hits ?? '—'}</strong> 次</span>
                <span>用户冷却 <strong className="text-foreground">{stats?.actor_cooldown_hits ?? '—'}</strong> 次</span>
                <span>设备锁 <strong className="text-foreground">{stats?.device_lock_hits ?? '—'}</strong> 次</span>
              </div>
            </div>
            <div className="mt-4 flex flex-wrap gap-x-5 gap-y-1 text-xs text-muted-foreground">
              <span>200 声明与软循环 <strong className="text-foreground">{stats?.soft_loop_200 ?? 0}</strong> 次</span>
              <span>计费输出 <strong className="text-foreground">{(stats?.soft_loop_billed_tokens ?? 0).toLocaleString()}</strong> tokens</span>
              <span>429 退避 {stats?.repeat_backoff_429 ?? 0} 次</span>
              <span>观察中用户 {stats?.active_actors_watch ?? 0}</span>
              <span>冷却中用户 {stats?.active_actors_cooling ?? 0}</span>
              <span>良性模板保护 {stats?.benign_skeletons ?? 0}</span>
              <span>解封版本 {stats?.release_epoch ?? 0}</span>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-0">
            <CardTitle className="text-sm font-semibold">命中处置与引擎参数</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 pt-0 text-sm">
            <div className="space-y-1.5">
              <span className="text-xs text-muted-foreground">命中处置方式</span>
              <div className="grid grid-cols-3 gap-1 rounded-lg border border-border/70 bg-muted/40 p-1 [&>button]:min-w-0 [&>button]:px-1">
                <Button
                  size="sm"
                  variant={responseMode === 'notice_200' ? 'default' : 'ghost'}
                  disabled={loading}
                  onClick={() => void patchSettings({ response_mode: 'notice_200' })}
                >
                  200 声明
                </Button>
                <Button
                  size="sm"
                  variant={responseMode === 'soft_loop_200' ? 'default' : 'ghost'}
                  disabled={loading}
                  onClick={() => void patchSettings({ response_mode: 'soft_loop_200' })}
                >
                  200 软循环
                </Button>
                <Button
                  size="sm"
                  variant={responseMode === 'block_400' ? 'default' : 'ghost'}
                  disabled={loading}
                  onClick={() => void patchSettings({ response_mode: 'block_400' })}
                >
                  400 拒绝
                </Button>
              </div>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-muted-foreground">输出 Token 数 (默认 3000，范围 1000–500000)</span>
              <input
                type="number"
                min={1000}
                max={500000}
                step={1000}
                className="w-28 rounded border border-border bg-background px-2 py-1 text-right"
                value={config?.soft_loop_output_tokens ?? 3000}
                onChange={(e) => setConfig((prev) => prev ? { ...prev, soft_loop_output_tokens: Number(e.target.value) } : prev)}
                onBlur={() => config && void patchSettings({ soft_loop_output_tokens: config.soft_loop_output_tokens })}
              />
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-muted-foreground">流式分块间隔 ms (默认 0 全速)</span>
              <input
                type="number"
                min={0}
                max={1000}
                className="w-28 rounded border border-border bg-background px-2 py-1 text-right"
                value={config?.soft_loop_chunk_delay_ms ?? 0}
                onChange={(e) => setConfig((prev) => prev ? { ...prev, soft_loop_chunk_delay_ms: Number(e.target.value) } : prev)}
                onBlur={() => config && void patchSettings({ soft_loop_chunk_delay_ms: config.soft_loop_chunk_delay_ms })}
              />
            </div>
            <div className="flex items-center justify-between gap-2 border-t border-border/50 pt-3">
              <span className="text-muted-foreground">L1 阻断阈值</span>
              <input
                type="number"
                className="w-20 rounded border border-border bg-background px-2 py-1 text-right"
                value={config?.l1_block_threshold ?? 85}
                onChange={(e) => setConfig((prev) => prev ? { ...prev, l1_block_threshold: Number(e.target.value) } : prev)}
                onBlur={() => config && void patchSettings({ l1_block_threshold: config.l1_block_threshold })}
              />
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-muted-foreground">
                L2 学习与匹配{protectionLevel === 'light' ? '（轻度档暂停）' : protectionLevel === 'standard' ? '（仅精确匹配）' : ''}
              </span>
              <input
                type="checkbox"
                aria-label="L2 学习与匹配"
                disabled={loading || !config || protectionLevel === 'light'}
                checked={protectionLevel === 'light' ? false : (config?.l2_enabled ?? true)}
                onChange={(e) => void patchSettings({ l2_enabled: e.target.checked })}
              />
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-muted-foreground">上游事件触发用户冷却（默认关闭）</span>
              <input
                type="checkbox"
                checked={config?.actor_cooldown_enabled ?? false}
                onChange={(e) => void patchSettings({ actor_cooldown_enabled: e.target.checked })}
              />
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-muted-foreground">锁后 429 指数退避 (默认关闭)</span>
              <input
                type="checkbox"
                checked={config?.repeat_backoff_enabled ?? false}
                onChange={(e) => void patchSettings({ repeat_backoff_enabled: e.target.checked })}
              />
            </div>
            <p className="rounded-md border border-border/50 bg-muted/20 px-2.5 py-2 text-xs leading-relaxed text-muted-foreground">
              默认返回 200 多语言声明。200 软循环按设置的输出量和间隔响应，两者都按实际输出计费，不请求上游。关闭 L2 后仍保留 L1 检查和审计记录。
            </p>
            <div className="space-y-1">
              <label className="text-xs text-muted-foreground">受信网关 Key IDs (X-Gateway-User-Id)</label>
              <div className="flex gap-2">
                <input
                  className="min-w-0 flex-1 rounded border border-border bg-background px-2 py-1 text-xs"
                  value={gatewayKeysDraft}
                  onChange={(e) => setGatewayKeysDraft(e.target.value)}
                />
                <Button
                  size="sm"
                  variant="outline"
                  disabled={loading}
                  onClick={() => void patchSettings({ gateway_user_key_ids: gatewayKeysDraft.split(',').map((s) => s.trim()).filter(Boolean) })}
                >
                  保存
                </Button>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>

      {config?.device_lock_enabled !== undefined && (
        <Card>
          <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-3 pb-0">
            <CardTitle className="flex items-center gap-2 text-sm font-semibold">
              <Lock className="size-4 text-primary" />
              CY 设备锁
              <span className="rounded-md bg-muted px-2 py-0.5 text-xs font-medium tabular-nums text-muted-foreground">
                {deviceTotal} 台未到期
              </span>
            </CardTitle>
            <label className="flex cursor-pointer items-center gap-2 text-xs">
              <span className="text-muted-foreground">
                {!config.device_lock_enabled ? '已关闭' : mode === 'enforce' ? '已启用' : mode === 'shadow' ? '仅观察，不累计' : '随总开关暂停'}
              </span>
              <input
                type="checkbox"
                aria-label="启用 CY 设备锁"
                className="size-4 accent-primary"
                checked={config.device_lock_enabled}
                disabled={loading}
                onChange={(e) => void patchSettings({ device_lock_enabled: e.target.checked })}
              />
            </label>
          </CardHeader>
          <CardContent className="min-w-0 space-y-3 pt-0">
            <div className="grid gap-4 rounded-lg border border-border/60 bg-muted/20 p-3 xl:grid-cols-[1fr_auto] xl:items-center">
              <div className="min-w-0 space-y-1 text-xs leading-relaxed text-muted-foreground">
                <p className="font-medium text-foreground">上游明确返回 CY 才累计，首次锁定前不限制触发间隔。</p>
                <p>锁过的设备下次触发立即再锁。锁定期间重试不续期，改时长只影响下一次锁定。</p>
                <p>设备标识缺失、冲突或仅来自连接握手时跳过。关闭后保留历史，原到期时间不变。</p>
              </div>
              <div className="grid min-w-0 grid-cols-2 items-end gap-3 sm:grid-cols-[minmax(0,8rem)_minmax(0,8rem)_auto]">
                <label className="min-w-0 space-y-1.5 text-xs">
                  <span>首次锁定阈值（次）</span>
                  <input
                    type="number" min={1} max={1000} step={1} inputMode="numeric"
                    className="h-8 w-full rounded-md border border-border/70 bg-background px-2 text-sm tabular-nums"
                    disabled={loading} value={threshold}
                    onChange={(e) => setThresholdDraft(e.target.value)}
                  />
                </label>
                <label className="min-w-0 space-y-1.5 text-xs">
                  <span>锁定时长（小时）</span>
                  <input
                    type="number" min={1} max={8760} step={1} inputMode="numeric"
                    className="h-8 w-full rounded-md border border-border/70 bg-background px-2 text-sm tabular-nums"
                    disabled={loading} value={hours}
                    onChange={(e) => setHoursDraft(e.target.value)}
                  />
                </label>
                <Button
                  size="sm" className="col-span-2 sm:col-span-1 sm:justify-self-start"
                  disabled={loading || !deviceChanged}
                  onClick={() => { if (devicePolicy) void patchSettings(devicePolicy) }}
                >
                  保存设备规则
                </Button>
              </div>
            </div>
            {!devicePolicy && <p role="alert" className="text-xs text-destructive">请输入整数，首次阈值为 1–1000 次，锁定时长为 1–8760 小时。</p>}
            {deviceLocks.length > 0 && (
              <div className="max-h-80 divide-y divide-border/60 overflow-y-auto">
                {deviceLocks.map((row) => (
                  <div key={row.device_key} className="grid grid-cols-2 items-center gap-3 py-3 text-xs tabular-nums sm:grid-cols-3 xl:grid-cols-[1fr_0.6fr_0.6fr_1.3fr_1.3fr_auto]">
                    <div className="min-w-0">
                      <div className="mb-1 text-muted-foreground">设备摘要</div>
                      <code className="font-medium" title={row.device_key}>{row.device_key.slice(0, 12)}…</code>
                    </div>
                    <div><div className="mb-1 text-muted-foreground">上游 CY</div>{row.triggers} 次</div>
                    <div><div className="mb-1 text-muted-foreground">累计锁定</div>{row.lock_count} 次</div>
                    <div><div className="mb-1 text-muted-foreground">最近触发</div>{new Date(row.last_at_ms).toLocaleString()}</div>
                    <div><div className="mb-1 text-muted-foreground">自动解除</div>{new Date(row.locked_until_ms).toLocaleString()}</div>
                    <Button variant="outline" size="sm" className="justify-self-end" disabled={loading} onClick={() => void releaseDevice(row)}>
                      <Unlock className="size-3.5" /> 提前解除
                    </Button>
                  </div>
                ))}
              </div>
            )}
            {deviceTotal > deviceLocks.length && <p className="text-xs text-muted-foreground">按到期时间倒序展示 {deviceLocks.length} 台，共 {deviceTotal} 台。</p>}
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between pb-3">
          <CardTitle className="text-sm font-semibold">自学习隔离簇 ({currentClusters})</CardTitle>
          <Button size="sm" variant="destructive" disabled={loading} onClick={() => void releaseCluster(undefined, true)}>
            <Unlock className="mr-1 size-3.5" /> 解除全部隔离簇
          </Button>
        </CardHeader>
        <CardContent className="min-w-0 pt-0">
          <div className="mb-3 space-y-1 text-xs text-muted-foreground" aria-live="polite">
            <p className="text-foreground">{paused || 'L2 已开启。每条事件可对应多个指纹，重复命中不会新增隔离簇。'}</p>
            {!paused && replay && <p>{replay}</p>}
            {currentClusters > clusters.length && <p>当前展示 {clusters.length} 个，共 {currentClusters} 个。</p>}
          </div>
          {learning && (
            <div className="mb-4 space-y-3 rounded-lg border border-border/60 p-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-1">
                <span className="font-medium">上游 CY 学习情况</span>
                <span className="text-muted-foreground">实时事件自启动起计数，历史补学单列</span>
              </div>
              <dl className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                {[
                  ['收到上游 CY', learning.seen],
                  ['已采纳事件', learning.learned],
                  ['其中跨会话确认', learning.corroborated],
                  ['当前待确认任务', learning.pending],
                ].map(([label, count]) => (
                  <div key={label} className="rounded-md bg-muted/45 px-3 py-2">
                    <dt className="text-muted-foreground">{label}</dt>
                    <dd className="mt-0.5 text-lg font-semibold tabular-nums">{count}</dd>
                  </div>
                ))}
              </dl>
              {breakdown.length > 0 && (
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-muted-foreground">未直接采纳</span>
                  {breakdown.map(({ key, label, count }) => (
                    <span key={key} className="rounded border border-border/60 px-2 py-1">{label} <b className="tabular-nums">{count}</b></span>
                  ))}
                </div>
              )}
              <p className="leading-relaxed text-muted-foreground">
                新候选不拦截。同一用户在不同会话提交完全相同的任务，且上游独立拒绝两次后，仅对该用户、模型和接口进行精确匹配。已有锁的重复命中不计入确认。
                {learning.from_history > 0 && <> 本次运行有 {learning.from_history} 条采纳自最近一条历史用户消息。</>}
              </p>
              {learning.persistence_pending > 0 && <p className="text-amber-600">有 {learning.persistence_pending} 次学习未能即时持久化，请核对服务日志。</p>}
            </div>
          )}
          <div className="mb-4 grid grid-cols-1 gap-2 rounded-lg border border-border/60 bg-muted/20 p-3 md:grid-cols-[1fr_180px_auto]">
            <input
              aria-label="手动学习样本"
              placeholder="粘贴需要学习的样本正文"
              disabled={loading || !!paused}
              className="rounded border border-border bg-background px-2.5 py-1.5 text-xs"
              value={sampleDraft}
              onChange={(e) => setSampleDraft(e.target.value)}
            />
            <input
              placeholder="标签（可选）"
              disabled={loading || !!paused}
              className="rounded border border-border bg-background px-2.5 py-1.5 text-xs"
              value={sampleTag}
              onChange={(e) => setSampleTag(e.target.value)}
            />
            <Button size="sm" disabled={loading || !!paused || !sampleDraft.trim()} onClick={() => void submitObserve()}>
              <Play className="mr-1 size-3.5" /> 手动学习
            </Button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border/60 text-muted-foreground">
                <tr>
                  <th className="py-2 pr-3 font-medium">锚点 / Cluster Key</th>
                  <th className="py-2 pr-3 font-medium">类别 / 来源</th>
                  <th className="py-2 pr-3 font-medium">脱敏预览</th>
                  <th className="py-2 pr-3 font-medium">命中</th>
                  <th className="py-2 pr-3 font-medium">过期时间</th>
                  <th className="py-2 font-medium">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/40">
                {clusters.length === 0 ? (
                  <tr><td colSpan={6} className="py-6 text-center text-muted-foreground">{!stats ? '等待获取数据' : paused ? '当前没有保留的隔离簇' : '暂无有效隔离簇'}</td></tr>
                ) : clusters.map((cl) => (
                  <tr key={cl.cluster_key}>
                    <td className="py-2 pr-3">
                      <div className="font-medium">{ANCHOR_LABELS[cl.anchor_kind] || cl.anchor_kind}</div>
                      <div className="font-mono text-[11px] text-muted-foreground">{cl.cluster_key}</div>
                    </td>
                    <td className="py-2 pr-3">
                      <div>{cl.category || '-'}</div>
                      <div className="text-muted-foreground">{SOURCE_LABELS[cl.source] || cl.source}</div>
                      {cl.source === 'upstream_cyber_repeat' && <div className="text-muted-foreground">仅该用户、模型和接口 · 完整任务</div>}
                      {cl.source === 'upstream_cyber_history' && (
                        <div className="text-muted-foreground">{cl.actor_key?.startsWith('sess:') ? '仅本会话' : '仅该用户'} · 精确匹配</div>
                      )}
                    </td>
                    <td className="max-w-[320px] truncate py-2 pr-3" title={cl.preview}>{cl.preview || '-'}</td>
                    <td className="py-2 pr-3 tabular-nums">{cl.hit_count}</td>
                    <td className="py-2 pr-3 text-muted-foreground">{new Date(cl.expires_at).toLocaleString()}</td>
                    <td className="py-2">
                      <Button size="sm" variant="ghost" disabled={loading} onClick={() => void releaseCluster(cl.cluster_key)}>
                        解封
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 pb-0">
          <CardTitle className="flex items-center gap-2 text-sm font-semibold">
            <Flame className="size-4 text-amber-500" /> 最近拦截与自学习事件流水
          </CardTitle>
          <Button size="sm" variant="outline" disabled={loading || !configLoaded} onClick={toggleGrouping}>
            {grouped ? '查看逐条记录' : '合并重复记录'}
          </Button>
        </CardHeader>
        <CardContent className="min-w-0 pt-0">
          {grouped && <p className="mb-2 mt-2 text-xs text-muted-foreground">最近 256 条中，同一会话 30 秒内连续命中相同任务和规则，或重复触发同一锁定时合并显示。保留原始次数。</p>}
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border/60 text-muted-foreground">
                <tr>
                  <th className="py-2 pr-3 font-medium">时间</th>
                  <th className="py-2 pr-3 font-medium">动作 / 层级</th>
                  <th className="py-2 pr-3 font-medium">原因码 / 依据</th>
                  <th className="py-2 pr-3 font-medium">Key / Gateway User</th>
                  <th className="py-2 pr-3 font-medium">端点</th>
                  <th className="py-2 font-medium">脱敏预览</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/40">
                {events.length === 0 ? (
                  <tr><td colSpan={6} className="py-6 text-center text-muted-foreground">暂无事件记录</td></tr>
                ) : events.map((ev) => (
                  <tr key={ev.event_id}>
                    <td className="whitespace-nowrap py-2 pr-3 text-muted-foreground">
                      {new Date(ev.created_at).toLocaleTimeString()}
                      {(ev.count ?? 0) > 1 && ev.first_at && (
                        <div className="mt-0.5 text-[11px]"><b className="text-foreground">{ev.count} 次</b> · 始于 {new Date(ev.first_at).toLocaleTimeString()}</div>
                      )}
                    </td>
                    <td className="py-2 pr-3">
                      <span className={ev.action === 'block' || ev.action === 'backoff_429' ? 'font-semibold text-destructive' : ev.action === 'soft_loop' ? 'font-semibold text-emerald-600' : 'text-amber-600'}>
                        {ev.action === 'soft_loop' ? '200 声明或软循环' : ev.action}
                      </span>
                      <span className="ml-1 text-muted-foreground">/ {SOURCE_LABELS[ev.layer] || ev.layer}</span>
                    </td>
                    <td className="py-2 pr-3">
                      <div className="font-mono text-[11px]">{ev.reason_code || '-'}</div>
                      <div className="text-muted-foreground">
                        {eventBasis(ev, ANCHOR_LABELS)}
                      </div>
                    </td>
                    <td className="py-2 pr-3">
                      <div>Key #{ev.api_key_id || '-'}</div>
                      <div className="text-muted-foreground">{ev.gateway_user_id ? `GW ${ev.gateway_user_id}` : '未透传'}</div>
                    </td>
                    <td className="py-2 pr-3 text-muted-foreground">{ev.endpoint || '-'}</td>
                    <td className="max-w-[280px] py-2">
                      <div className="flex items-center gap-1.5">
                        {ev.preview?.endsWith('...') && <span className="shrink-0 rounded bg-muted px-1.5 py-0.5 text-[11px] text-muted-foreground">节选</span>}
                        <span className="truncate" title={ev.preview}>{ev.preview || '—'}</span>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="mt-3 flex items-center gap-2 text-xs text-muted-foreground">
            <Lock className="size-3.5" /> 脱敏预览可能只包含开头。排查连续拦截时，请核对事件层级和原因。已有锁重复命中不代表本轮正文触发了规则。
          </div>
        </CardContent>
      </Card>
    </div>
  )
}
