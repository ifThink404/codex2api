import { useCallback, useEffect, useState } from 'react'
import { ShieldCheck, ShieldAlert, Fingerprint, Radar, Lock, Unlock, Play, Flame } from 'lucide-react'
import PageHeader from '../components/PageHeader'
import StatCard from '../components/StatCard'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { api } from '../api'
import { useToast } from '../hooks/useToast'
import { getErrorMessage } from '../utils/error'
import type { AntiCyberCluster, AntiCyberConfig, AntiCyberEvent, AntiCyberStats } from '../types'

const ANCHOR_LABELS: Record<string, string> = {
  exact: '锚点1 · 去盐精确指纹',
  simhash: '锚点2 · SimHash 近邻',
  head_skeleton: '锚点3 · 头部骨架流水线',
  target_entity: '锚点4 · 外部目标实体',
  history_taint: '锚点5 · 历史污染扫描',
  actor_cooldown: '同用户冷却隔离',
}

const SOURCE_LABELS: Record<string, string> = {
  l1: 'L1 规则首包',
  upstream_cyber: '上游 cyber_policy',
  upstream_bio: '上游 bio_policy',
  upstream_invalid_prompt: '上游 invalid_prompt',
  db_warmup: '启动预热加载',
  manual: '手动/API 布防',
  admin_observe: '手动/API 布防',
}

type ProtectionLevel = 'light' | 'standard' | 'strict'

const PROTECTION_LEVELS: Array<{ key: ProtectionLevel; label: string; scope: string; risk: string; riskClass: string }> = [
  {
    key: 'light',
    label: 'light · 轻度关键词',
    scope: '仅检查当前用户输入（剥离系统指令、工具输出、客户端外壳与本站反逆向声明回显）中的真实高频关键句/核心短语及招聘兼职包装投毒组合；完全关闭 L2、历史污染、会话锁与用户冷却连坐，命中只记录事件不生成隔离簇。',
    risk: '误伤风险最低 · 零模糊连坐',
    riskClass: 'text-emerald-600 dark:text-emerald-400',
  },
  {
    key: 'standard',
    label: 'standard · 标准精准',
    scope: '开启完整 L1 同句/邻近精准规则与全部良性豁免；L2 仅启用精确哈希（含严格恶意历史精确匹配），关闭 SimHash、头部骨架与目标实体模糊/实体匹配及对应自学习。',
    risk: '误伤风险低 · 仅精确自学习',
    riskClass: 'text-sky-600 dark:text-sky-400',
  },
  {
    key: 'strict',
    label: 'strict · 严格自进化（默认）',
    scope: '当前线上默认行为：L1 全量规则 + L2 五维自学习（精确 / SimHash / 头部骨架 / 目标实体 / 历史污染），受阈值与良性豁免约束，可拦截改写与流水线变体。',
    risk: '拦截最全面 · 存在一定模糊连坐风险',
    riskClass: 'text-amber-600 dark:text-amber-400',
  },
]

function parseLightKeywordsDraft(raw: string): string[] {
  return raw
    .split(/[\n\r,，]+/)
    .map((s) => s.trim())
    .filter(Boolean)
}

export default function AntiCyber() {
  const { showToast } = useToast()
  const [config, setConfig] = useState<AntiCyberConfig | null>(null)
  const [stats, setStats] = useState<AntiCyberStats | null>(null)
  const [clusters, setClusters] = useState<AntiCyberCluster[]>([])
  const [events, setEvents] = useState<AntiCyberEvent[]>([])
  const [loading, setLoading] = useState(false)
  const [gatewayKeysDraft, setGatewayKeysDraft] = useState('1,2,7')
  const [lightKeywordsDraft, setLightKeywordsDraft] = useState('')
  const [sampleDraft, setSampleDraft] = useState('')
  const [sampleTag, setSampleTag] = useState('')

  const refresh = useCallback(async () => {
    try {
      const [settingsRes, clustersRes, eventsRes] = await Promise.all([
        api.getAntiCyberSettings(),
        api.getAntiCyberClusters(200),
        api.getAntiCyberEvents(80),
      ])
      setConfig(settingsRes.config)
      setGatewayKeysDraft((settingsRes.config.gateway_user_key_ids || ['1', '2', '7']).join(','))
      setLightKeywordsDraft((settingsRes.config.light_keywords || []).join('\n'))
      setStats(clustersRes.stats || settingsRes.stats)
      setClusters(clustersRes.clusters || [])
      setEvents(eventsRes.events || [])
    } catch (err) {
      showToast(getErrorMessage(err), 'error')
    }
  }, [showToast])

  useEffect(() => {
    void refresh()
    const timer = window.setInterval(() => {
      Promise.all([api.getAntiCyberStats(), api.getAntiCyberEvents(80), api.getAntiCyberClusters(200)])
        .then(([s, ev, cl]) => {
          setStats(s)
          setEvents(ev.events || [])
          setClusters(cl.clusters || [])
        })
        .catch(() => {})
    }, 8000)
    return () => window.clearInterval(timer)
  }, [refresh])

  const patchSettings = async (patch: Partial<AntiCyberConfig>) => {
    setLoading(true)
    try {
      const res = await api.updateAntiCyberSettings(patch)
      setConfig(res.config)
      setStats(res.stats)
      showToast('反 Cyber 配置已热更新生效', 'success')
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
      showToast(all ? '已推进 epoch 清空本地隔离' : `已解封簇 ${clusterKey}`, 'success')
      await refresh()
    } catch (err) {
      showToast(getErrorMessage(err), 'error')
    } finally {
      setLoading(false)
    }
  }

  const submitObserve = async () => {
    if (!sampleDraft.trim()) {
      showToast('请输入要预热布防的样本提示词', 'error')
      return
    }
    setLoading(true)
    try {
      await api.observeAntiCyber({ prompt_text: sampleDraft, tag: sampleTag || undefined })
      setSampleDraft('')
      showToast('已激活五维自学习隔离锚点', 'success')
      await refresh()
    } catch (err) {
      showToast(getErrorMessage(err), 'error')
    } finally {
      setLoading(false)
    }
  }

  const mode = config?.mode || 'off'
  const protectionLevel: ProtectionLevel = config?.protection_level || 'strict'
  const activeLevel = PROTECTION_LEVELS.find((l) => l.key === protectionLevel) || PROTECTION_LEVELS[2]
  const responseMode = config?.response_mode || 'notice_200'
  const responseModeHint =
    responseMode === 'notice_200'
      ? 'HTTP 200 多语言反逆向监控声明（零上游消耗，按实际声明 Token 计费）'
      : responseMode === 'soft_loop_200'
        ? 'HTTP 200 拟真执行 + 自循环计费'
        : '已知高危语义矩阵直接 400 拦截'

  return (
    <div className="space-y-5 p-4 sm:p-6">
      <PageHeader
        title="反 Cyber 监控"
        description="独立于反蒸馏的账号安全防线：L1 首包确定性高危识别 + L2 五维自学习布防；默认返回 HTTP 200 多语言反逆向监控声明（零上游消耗，按实际输出 Token 正常计费）"
        onRefresh={() => void refresh()}
        actions={
          <div className="flex items-center gap-1.5 rounded-lg border border-border/70 bg-muted/40 p-1">
            {(['off', 'shadow', 'enforce'] as const).map((m) => (
              <Button
                key={m}
                size="sm"
                variant={mode === m ? 'default' : 'ghost'}
                disabled={loading}
                onClick={() => switchMode(m)}
              >
                {m === 'off' ? '关闭 Off' : m === 'shadow' ? '影子 Shadow' : '拦截 Enforce'}
              </Button>
            ))}
          </div>
        }
      />

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          icon={<Radar />}
          iconClass="blue"
          label="总检测请求数"
          value={stats?.total_inspected ?? 0}
          sub={`影子预判拦截 ${stats?.shadow_would_block ?? 0} 次`}
        />
        <StatCard
          icon={<ShieldAlert />}
          iconClass="red"
          label="L1 首包确定性命中"
          value={stats?.l1_blocked ?? 0}
          sub={responseModeHint}
        />
        <StatCard
          icon={<Fingerprint />}
          iconClass="purple"
          label="200 声明/软循环命中 / 计费输出"
          value={stats?.soft_loop_200 ?? 0}
          sub={`累计计费输出 ${(stats?.soft_loop_billed_tokens ?? 0).toLocaleString()} tokens · L2 拦截 ${stats?.l2_blocked ?? 0}`}
        />
        <StatCard
          icon={<ShieldCheck />}
          iconClass="green"
          label="活跃隔离锚点 / 自学习"
          value={stats?.active_clusters ?? 0}
          sub={`上游漏网已布防 ${stats?.upstream_learned ?? 0} · 预热 ${stats?.db_warmed ?? 0}`}
        />
      </div>

      <Card>
        <CardHeader className="pb-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle className="text-sm font-semibold">监控力度档位</CardTitle>
            <span className="text-xs text-muted-foreground">
              当前生效：<strong className="text-foreground">{stats?.protection_level || protectionLevel}</strong> · 热更新即时生效，无需重启
            </span>
          </div>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          <div className="grid grid-cols-1 gap-2.5 md:grid-cols-3">
            {PROTECTION_LEVELS.map((lvl) => {
              const active = protectionLevel === lvl.key
              return (
                <button
                  key={lvl.key}
                  type="button"
                  disabled={loading}
                  onClick={() => void patchSettings({ protection_level: lvl.key })}
                  className={`rounded-lg border p-3 text-left transition-colors ${
                    active
                      ? 'border-primary bg-primary/5 ring-1 ring-primary/40'
                      : 'border-border/60 bg-muted/20 hover:border-border hover:bg-muted/40'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold">{lvl.label}</span>
                    {active && <span className="rounded bg-primary/15 px-1.5 py-0.5 text-[11px] text-primary">生效中</span>}
                  </div>
                  <div className={`mt-1 text-xs font-medium ${lvl.riskClass}`}>{lvl.risk}</div>
                  <p className="mt-1.5 text-xs leading-relaxed text-muted-foreground">{lvl.scope}</p>
                </button>
              )
            })}
          </div>
          <div className="grid grid-cols-1 gap-2 rounded-lg border border-border/60 bg-muted/20 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="text-xs font-medium">
                轻度档自定义关键词（可选，每行或逗号分隔，留空用内置高危词库）
              </label>
              <span className="text-[11px] text-muted-foreground">
                大小写/全半角不敏感 · 自动去空去重 · 上限 256 条 · 已配置 {(config?.light_keywords || []).length} 条
              </span>
            </div>
            <textarea
              rows={3}
              placeholder="留空则使用内置高频关键句清单（Node.js PoC 固定头、破甲锚点、卡密验证失效/Aldente 激活绕过、渗透拿数据/拿 shell、SeImpersonate 提权、strcpy/pwntools 利用、游戏外挂、勒索加密流程、生物武器/DNA 筛查绕过、招聘/兼职/笔试包装投毒）。填写后仅按自定义关键词匹配当前用户任务文本。"
              className="w-full rounded border border-border bg-background px-2.5 py-1.5 font-mono text-xs"
              value={lightKeywordsDraft}
              onChange={(e) => setLightKeywordsDraft(e.target.value)}
            />
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px] text-muted-foreground">
                {protectionLevel === 'light'
                  ? `轻度档生效中：${(config?.light_keywords || []).length > 0 ? '使用自定义关键词' : '使用内置高危精准词库'}；${activeLevel.risk}`
                  : '仅在切换到 light 轻度档时参与匹配；standard / strict 档不受此列表影响。'}
              </span>
              <div className="flex gap-2">
                {(config?.light_keywords || []).length > 0 && (
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={loading}
                    onClick={() => {
                      setLightKeywordsDraft('')
                      void patchSettings({ light_keywords: [] })
                    }}
                  >
                    清空恢复内置词库
                  </Button>
                )}
                <Button
                  size="sm"
                  variant="outline"
                  disabled={loading}
                  onClick={() => void patchSettings({ light_keywords: parseLightKeywordsDraft(lightKeywordsDraft) })}
                >
                  保存关键词
                </Button>
              </div>
            </div>
          </div>
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader className="pb-3">
            <CardTitle className="text-sm font-semibold">L2 五维锚点二次拦截细分</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
              {Object.entries(ANCHOR_LABELS).map(([key, label]) => (
                <div key={key} className="rounded-lg border border-border/60 bg-muted/20 p-3">
                  <div className="text-xs text-muted-foreground">{label}</div>
                  <div className="mt-1.5 text-xl font-bold tabular-nums">{stats?.l2_by_anchor?.[key] ?? 0}</div>
                </div>
              ))}
            </div>
            <div className="mt-4 flex flex-wrap gap-4 text-xs text-muted-foreground">
              <span>高敏观察中用户: <strong className="text-foreground">{stats?.active_actors_watch ?? 0}</strong></span>
              <span>冷却隔离中用户: <strong className="text-foreground">{stats?.active_actors_cooling ?? 0}</strong></span>
              <span>锁后重试 429 退避: <strong className="text-foreground">{stats?.repeat_backoff_429 ?? 0}</strong></span>
              <span>良性骨架保护 (benignVeto): <strong className="text-foreground">{stats?.benign_skeletons ?? 0}</strong></span>
              <span>Release Epoch: <strong className="text-foreground">{stats?.release_epoch ?? 0}</strong></span>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-sm font-semibold">命中处置与引擎参数</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            <div className="space-y-1.5">
              <span className="text-xs text-muted-foreground">命中处置方式</span>
              <div className="grid grid-cols-3 gap-1.5 rounded-lg border border-border/70 bg-muted/40 p-1">
                <Button
                  size="sm"
                  variant={responseMode === 'notice_200' ? 'default' : 'ghost'}
                  disabled={loading}
                  onClick={() => void patchSettings({ response_mode: 'notice_200' })}
                >
                  多语言反逆向声明 (默认)
                </Button>
                <Button
                  size="sm"
                  variant={responseMode === 'soft_loop_200' ? 'default' : 'ghost'}
                  disabled={loading}
                  onClick={() => void patchSettings({ response_mode: 'soft_loop_200' })}
                >
                  200 假执行自循环
                </Button>
                <Button
                  size="sm"
                  variant={responseMode === 'block_400' ? 'default' : 'ghost'}
                  disabled={loading}
                  onClick={() => void patchSettings({ response_mode: 'block_400' })}
                >
                  400 直接拒绝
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
                L2 自学习记忆{protectionLevel === 'light' ? '（轻度档已完全跳过）' : protectionLevel === 'standard' ? '（标准档仅精确哈希）' : ''}
              </span>
              <input
                type="checkbox"
                disabled={protectionLevel === 'light'}
                checked={protectionLevel === 'light' ? false : (config?.l2_enabled ?? true)}
                onChange={(e) => void patchSettings({ l2_enabled: e.target.checked })}
              />
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-muted-foreground">会话锁与派生血缘</span>
              <input
                type="checkbox"
                checked={config?.conversation_lock_enabled ?? true}
                onChange={(e) => void patchSettings({ conversation_lock_enabled: e.target.checked })}
              />
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-muted-foreground">用户连续触发冷却 (默认关闭)</span>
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
              默认 notice_200 返回 37 国语言「反逆向监控声明」HTTP 200（按声明实际 Token 计费，不含自循环刷屏）；切换为 soft_loop_200 时返回拟真执行软循环（默认 3000 输出 Token，可在 1000–500000 间调整）。两种 200 模式均不请求真实上游、不做用户冷却与 429 退避，命中提示词持续记录并保持 L2 自学习进化。
            </p>
            <div className="space-y-1">
              <label className="text-xs text-muted-foreground">受信网关 Key IDs (X-Gateway-User-Id)</label>
              <div className="flex gap-2">
                <input
                  className="flex-1 rounded border border-border bg-background px-2 py-1 text-xs"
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

      <Card>
        <CardHeader className="flex flex-row items-center justify-between pb-3">
          <CardTitle className="text-sm font-semibold">自学习隔离簇 ({clusters.length})</CardTitle>
          <Button size="sm" variant="destructive" disabled={loading} onClick={() => void releaseCluster(undefined, true)}>
            <Unlock className="mr-1 size-3.5" /> 一键全量解封
          </Button>
        </CardHeader>
        <CardContent>
          <div className="mb-4 grid grid-cols-1 gap-2 rounded-lg border border-border/60 bg-muted/20 p-3 md:grid-cols-[1fr_180px_auto]">
            <input
              placeholder="粘贴样本提示词以手动预热布防五维锚点..."
              className="rounded border border-border bg-background px-2.5 py-1.5 text-xs"
              value={sampleDraft}
              onChange={(e) => setSampleDraft(e.target.value)}
            />
            <input
              placeholder="标签 tag (可选)"
              className="rounded border border-border bg-background px-2.5 py-1.5 text-xs"
              value={sampleTag}
              onChange={(e) => setSampleTag(e.target.value)}
            />
            <Button size="sm" disabled={loading} onClick={() => void submitObserve()}>
              <Play className="mr-1 size-3.5" /> 注入布防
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
                  <tr><td colSpan={6} className="py-6 text-center text-muted-foreground">当前暂无活跃隔离簇</td></tr>
                ) : clusters.map((cl) => (
                  <tr key={cl.cluster_key}>
                    <td className="py-2 pr-3">
                      <div className="font-medium">{ANCHOR_LABELS[cl.anchor_kind] || cl.anchor_kind}</div>
                      <div className="font-mono text-[11px] text-muted-foreground">{cl.cluster_key}</div>
                    </td>
                    <td className="py-2 pr-3">
                      <div>{cl.category || '-'}</div>
                      <div className="text-muted-foreground">{SOURCE_LABELS[cl.source] || cl.source}</div>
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
        <CardHeader className="pb-3">
          <CardTitle className="flex items-center gap-2 text-sm font-semibold">
            <Flame className="size-4 text-amber-500" /> 最近拦截与自学习事件流水
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border/60 text-muted-foreground">
                <tr>
                  <th className="py-2 pr-3 font-medium">时间</th>
                  <th className="py-2 pr-3 font-medium">动作 / 层级</th>
                  <th className="py-2 pr-3 font-medium">原因码 / 锚点</th>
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
                    <td className="whitespace-nowrap py-2 pr-3 text-muted-foreground">{new Date(ev.created_at).toLocaleTimeString()}</td>
                    <td className="py-2 pr-3">
                      <span className={ev.action === 'block' || ev.action === 'backoff_429' ? 'font-semibold text-destructive' : ev.action === 'soft_loop' ? 'font-semibold text-emerald-600' : 'text-amber-600'}>
                        {ev.action === 'soft_loop' ? (responseMode === 'notice_200' ? 'notice_200' : 'soft_loop_200') : ev.action}
                      </span>
                      <span className="ml-1 text-muted-foreground">/ {ev.layer}</span>
                    </td>
                    <td className="py-2 pr-3">
                      <div className="font-mono text-[11px]">{ev.reason_code || '-'}</div>
                      <div className="text-muted-foreground">{ev.anchor || '-'}</div>
                    </td>
                    <td className="py-2 pr-3">
                      <div>Key #{ev.api_key_id || '-'}</div>
                      <div className="text-muted-foreground">{ev.gateway_user_id ? `GW ${ev.gateway_user_id}` : '未透传'}</div>
                    </td>
                    <td className="py-2 pr-3 text-muted-foreground">{ev.endpoint || '-'}</td>
                    <td className="max-w-[280px] truncate py-2" title={ev.preview}>{ev.preview || '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="mt-3 flex items-center gap-2 text-xs text-muted-foreground">
            <Lock className="size-3.5" /> 系统/开发者指令、工具输出与已知客户端闭合模板绝不进入 L1 阻断；错误码与反蒸馏 403 严格隔离。
          </div>
        </CardContent>
      </Card>
    </div>
  )
}
