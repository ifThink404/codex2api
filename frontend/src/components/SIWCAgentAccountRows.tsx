import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { BarChart3, ChevronsUp, CornerDownRight, Download, KeyRound, List, MoreHorizontal, Pencil, Power, PowerOff, RefreshCw, Trash2, Zap } from 'lucide-react'
import { api } from '../api'
import type { AccountRow } from '../types'
import type { AccountTableColumn } from '../lib/accountTableColumns'
import { siwcAgentPhase, siwcAgentStatus, type SIWCAgent, type SIWCAgentList } from '../lib/siwcAgents'
import { getErrorMessage } from '../utils/error'
import { formatBeijingTime } from '../utils/time'
import { cn } from '../lib/utils'
import { useConfirmDialog } from '../hooks/useConfirmDialog'
import { Button } from './ui/button'
import { Input } from './ui/input'
import { TableCell, TableRow } from './ui/table'
import { HeaderActionMenu } from './HeaderActionMenu'
import ChannelLogo from './ChannelLogo'
import StatusBadge from './StatusBadge'
import Modal from './Modal'
import TestConnectionModal from './TestConnectionModal'
import SIWCAuthorization from './SIWCAuthorization'
import SIWCAgentProxyFields from './SIWCAgentProxyFields'
import SIWCAgentProxySummary from './SIWCAgentProxySummary'
import { applySIWCProxyReassignment, siwcProxyAssignment, type SIWCProxyPool } from '../lib/siwcProxyBindings'
import { performanceTimeoutError } from '../lib/performanceRequest'

type Task = (signal: AbortSignal) => Promise<string | void>
const agentName = (agent: SIWCAgent) => agent.label || `智能体 ${agent.id.slice(-8)}`

// Desktop children are real sibling rows in the account table, using its columns.
// No child gets a fabricated account ID or its parent's usage totals.
export default function SIWCAgentAccountRows({ account, columns, sequence, layout = 'table', inheritedCell, onClose, onChanged }: {
  account: AccountRow
  columns: AccountTableColumn[]
  sequence: number
  layout?: 'table' | 'cards'
  inheritedCell: (column: AccountTableColumn) => ReactNode
  onClose: () => void
  onChanged: () => void
}) {
  const { t } = useTranslation()
  const { confirm, confirmDialog } = useConfirmDialog()
  const [data, setData] = useState<SIWCAgentList | null>(null)
  const [loadError, setLoadError] = useState('')
  const [message, setMessage] = useState('')
  const [actionError, setActionError] = useState('')
  const [pending, setPending] = useState<Record<string, string>>({})
  const [selected, setSelected] = useState<Set<string>>(() => new Set())
  const [batchBusy, setBatchBusy] = useState(false)
  const [editing, setEditing] = useState<SIWCAgent | null>(null)
  const [testing, setTesting] = useState<SIWCAgent | null>(null)
  const [detailsID, setDetailsID] = useState<string | null>(null)
  const [authorization, setAuthorization] = useState<string | null>(null)
  const [authBusy, setAuthBusy] = useState(false)
  const mounted = useRef(true)
  const loadSequence = useRef(0)
  const tasks = useRef(new Map<string, AbortController>())
  const batchRunning = useRef(false)
  const previousParentEnabled = useRef(account.enabled)
  const load = useCallback(async (signal?: AbortSignal) => {
    const version = ++loadSequence.current
    try {
      const next = await api.listSIWCAgents(account.id, signal)
      if (mounted.current && !signal?.aborted && version === loadSequence.current) {
        setData(next); setLoadError('')
        setSelected(current => new Set([...current].filter(id => next.agents.some(agent => agent.id === id))))
      }
    } catch (err) {
      if (mounted.current && !signal?.aborted && version === loadSequence.current) setLoadError(getErrorMessage(err))
    }
  }, [account.id])
  useEffect(() => {
    mounted.current = true
    let stopped = false
    let timer: ReturnType<typeof setTimeout>, controller: AbortController | undefined
    const poll = async () => {
      if (document.visibilityState !== 'hidden') {
        controller = new AbortController()
        await load(controller.signal)
      }
      if (!stopped) timer = setTimeout(poll, 5000)
    }
    void poll()
    return () => {
      stopped = true; mounted.current = false; ++loadSequence.current
      clearTimeout(timer); controller?.abort()
      for (const active of tasks.current.values()) active.abort()
    }
  }, [load])
  const run = async (agent: SIWCAgent, kind: string, task: Task, reload = true) => {
    if (tasks.current.has(agent.id)) return false
    const controller = new AbortController()
    tasks.current.set(agent.id, controller)
    setPending(current => ({ ...current, [agent.id]: kind }))
    if (reload) { setMessage(''); setActionError('') }
    try {
      const result = await task(controller.signal)
      if (mounted.current && !controller.signal.aborted && reload) {
        setMessage(result || `${agentName(agent)}：${kind}完成`)
        await load(controller.signal); onChanged()
      }
      return !controller.signal.aborted
    } catch (err) {
      if (mounted.current && !controller.signal.aborted && reload) setActionError(`${agentName(agent)}：${getErrorMessage(err)}`)
      return false
    } finally {
      tasks.current.delete(agent.id)
      if (mounted.current) setPending(current => { const next = { ...current }; delete next[agent.id]; return next })
    }
  }
  const toggleSelection = (id: string) => setSelected(current => {
    const next = new Set(current)
    if (next.has(id)) next.delete(id); else next.add(id)
    return next
  })
  const reassignProxies = (agent: SIWCAgent, pool: SIWCProxyPool, expectedProxyIDs: number[]) => {
    const poolName = t(`siwcAgentProxies.${pool}`)
    void run(agent, `reassign-${pool}`, async signal => {
      const result = await api.reassignSIWCAgentProxies(agent.id, pool, expectedProxyIDs, signal).catch(error => {
        const detail = getErrorMessage(error)
        throw new Error(detail === performanceTimeoutError
          ? t('siwcAgentProxies.reassignTimeout', { pool: poolName })
          : t('siwcAgentProxies.reassignFailed', { pool: poolName, error: detail }))
      })
      if (!signal.aborted && mounted.current) {
        // A list request started before this mutation can still be in flight.
        // Publish the saved group immediately, then let run() reload the list.
        ++loadSequence.current
        setData(current => !current || result.account_id !== account.id ? current : {
          ...current,
          agents: current.agents.map(row => applySIWCProxyReassignment(row, result, current.child_proxy_pools?.[result.pool_type] === true)),
        })
      }
      const outcome = result.stale ? 'stale' : result.changed ? 'reassigned' : 'unchanged'
      return t(`siwcAgentProxies.${outcome}`, {
        name: agent.label || agent.id, pool: poolName,
      })
    })
  }
  const batch = async (kind: 'refresh' | 'enable' | 'disable') => {
    if (batchRunning.current) return
    const targets = data?.agents.filter(agent => selected.has(agent.id)) ?? []
    if (!targets.length) return
    batchRunning.current = true; setBatchBusy(true); setActionError(''); setMessage('')
    let index = 0, success = 0
    const failed: string[] = []
    await Promise.all(Array.from({ length: Math.min(4, targets.length) }, async () => {
      while (index < targets.length && mounted.current) {
        const agent = targets[index++]
        const ok = await run(agent, kind === 'refresh' ? '刷新 AT' : '更新调度', async () => {
          if (kind === 'refresh') await api.refreshSIWCAgent(agent.id, agent.revision)
          else await api.updateSIWCAgent(agent.id, { enabled: kind === 'enable' })
        }, false)
        if (ok) success++; else failed.push(agentName(agent))
      }
    }))
    batchRunning.current = false
    if (mounted.current) {
      setBatchBusy(false); setMessage(`已处理 ${targets.length} 个智能体，成功 ${success} 个。`)
      if (failed.length) setActionError(`未完成：${failed.join('、')}。请刷新列表后逐项查看。`)
      await load(); onChanged()
    }
  }
  const deleteAgents = async (targets = data?.agents.filter(agent => selected.has(agent.id)) ?? []) => {
    if (batchRunning.current || !targets.length) return
    if (targets.some(agent => tasks.current.has(agent.id))) {
      setActionError('所选智能体还有操作进行中，请完成后再删除。')
      return
    }
    batchRunning.current = true; setBatchBusy(true)
    const controller = new AbortController()
    const ids = targets.map(agent => agent.id)
    const names = new Map(targets.map(agent => [agent.id, agentName(agent)]))
    try {
      const accepted = await confirm({
        title: `删除 ${targets.length} 个 SIWC 智能体？`,
        description: <div className="space-y-2">
          <p>将删除所选智能体在本站保存的授权。父账号、Codex 授权和其他智能体会保留。</p>
          <p>正在处理请求或刷新授权的智能体会跳过。删除最后一个智能体后，SIWC 调用将关闭。</p>
          <p className="max-h-32 overflow-y-auto break-words text-sm text-muted-foreground">{targets.map(agentName).join('、')}</p>
        </div>,
        confirmText: '确认删除', tone: 'destructive', confirmVariant: 'destructive',
      })
      if (!accepted || !mounted.current) return
      setMessage(''); setActionError('')
      for (const id of ids) tasks.current.set(id, controller)
      setPending(current => ({ ...current, ...Object.fromEntries(ids.map(id => [id, '删除'])) }))
      // Bound each request while allowing selection of more than 128 rows.
      const removed = new Set<string>(), problems: string[] = []
      for (let offset = 0; offset < ids.length && !controller.signal.aborted; offset += 128) {
        const result = await api.deleteSIWCAgents(account.id, ids.slice(offset, offset + 128), controller.signal)
        for (const item of result.results) {
          if (item.success) removed.add(item.id)
          if (item.error || item.warning) problems.push(`${names.get(item.id) || item.id}：${item.error || item.warning}`)
        }
        if (!mounted.current) return
        ++loadSequence.current
        setData(current => current && { ...current, agents: current.agents.filter(agent => !removed.has(agent.id)) })
        setSelected(current => new Set([...current].filter(id => !removed.has(id))))
        setDetailsID(current => current && removed.has(current) ? null : current)
        setMessage(`已删除 ${removed.size} / ${targets.length} 个智能体。`)
        setActionError(problems.join('\n'))
      }
    } catch (err) {
      if (mounted.current) setActionError(`删除操作未全部确认：${getErrorMessage(err)}。请刷新列表确认结果；未删除项会保留。`)
    } finally {
      for (const id of ids) if (tasks.current.get(id) === controller) tasks.current.delete(id)
      if (mounted.current) {
        setPending(current => { const next = { ...current }; for (const id of ids) delete next[id]; return next })
        await load(); onChanged()
      }
      batchRunning.current = false
      if (mounted.current) setBatchBusy(false)
    }
  }
  const afterChange = () => { void load(); onChanged() }
  const exportSelected = async () => {
    if (!selected.size || batchRunning.current) return
    batchRunning.current = true; setBatchBusy(true); setActionError(''); setMessage('')
    try {
      const { blob, filename } = await api.downloadAccountArchive({ filter: 'all', ids: [account.id], agentIds: [...selected] })
      const url = URL.createObjectURL(blob), anchor = document.createElement('a')
      anchor.href = url; anchor.download = filename || 'codex2api-siwc.zip'; anchor.click()
      setTimeout(() => URL.revokeObjectURL(url), 1000)
      if (mounted.current) setMessage(t('accounts.exportArchiveSuccess'))
    } catch (err) {
      if (mounted.current) setActionError(getErrorMessage(err))
    } finally {
      batchRunning.current = false
      if (mounted.current) setBatchBusy(false)
    }
  }
  useEffect(() => {
    if (previousParentEnabled.current !== account.enabled) {
      previousParentEnabled.current = account.enabled
      void load()
    }
  }, [account.enabled, load])
  const parentDisabled = account.enabled === false || data?.account_enabled === false
  const allAgentsDisabled = !!data?.agents.length && data.agents.every(agent => !agent.enabled)
  const effectiveStatus = (agent: SIWCAgent) => {
    if (parentDisabled) return '父账号已禁用'
    if (!agent.enabled) return '已停用'
    if (data?.siwc_enabled === false) return 'SIWC 路线已关闭'
    if (data?.account_available === false) return '父账号暂不可调度'
    return siwcAgentStatus[agent.status] || agent.status
  }
  const allSelected = !!data?.agents.length && data.agents.every(agent => selected.has(agent.id))
  const checkbox = (agent: SIWCAgent) => <input type="checkbox" className="size-4 cursor-pointer accent-primary" aria-label={`选择 ${agentName(agent)}`} checked={selected.has(agent.id)} disabled={batchBusy} onChange={() => toggleSelection(agent.id)} />
  const openAuth = (id: string) => { setMessage(''); setActionError(''); setAuthorization(id) }
  const toolbar = <div id={`siwc-agents-${account.id}`} className="space-y-2" data-testid="siwc-agents-panel">
    <div className="flex flex-wrap items-center gap-2 text-xs">
      <input type="checkbox" className="size-4 cursor-pointer accent-primary" aria-label="选择全部智能体" checked={allSelected} disabled={batchBusy} onChange={() => setSelected(new Set(allSelected ? [] : data?.agents.map(agent => agent.id) ?? []))} />
      <span className="font-medium">SIWC 智能体 {data?.agents.length ?? '—'}</span>
      <span className="tabular-nums">总占用 {data ? data.agents.reduce((sum, agent) => sum + agent.inflight, 0) : '—'} / {data?.concurrency_limit ?? '—'}</span>
      <span className="text-muted-foreground">待分配 {data?.waiting ?? '—'}</span>
      <Button size="sm" disabled={batchBusy} onClick={() => openAuth('')}>新增智能体</Button>
      <Button size="sm" variant="outline" onClick={() => void load()}><RefreshCw className="size-3.5" />刷新列表</Button>
      {!!selected.size && <>
        <span>已选 {selected.size}</span>
        <Button size="sm" variant="outline" disabled={batchBusy} onClick={() => void exportSelected()}><Download className="size-3.5" />{t('accounts.exportSelectedAgents')}</Button>
        <Button size="sm" variant="outline" disabled={batchBusy} onClick={() => void batch('refresh')}>刷新 AT</Button>
        <Button size="sm" variant="outline" disabled={batchBusy} onClick={() => void batch('enable')}>启用调度</Button>
        <Button size="sm" variant="outline" disabled={batchBusy} onClick={() => void batch('disable')}>禁用调度</Button>
        <Button size="sm" variant="destructive" disabled={batchBusy} onClick={() => void deleteAgents()}><Trash2 className="size-3.5" />删除所选</Button>
      </>}
      <Button size="sm" variant="ghost" className="ml-auto" onClick={onClose}><ChevronsUp className="size-3.5" />收起</Button>
    </div>
    <p className="text-xs text-muted-foreground">{t('siwcAgentProxies.summary')}</p>
    {parentDisabled ? <p className="text-xs text-amber-700 dark:text-amber-400">父账号已禁用，普通请求暂停调度；仍可手动测试、刷新 AT 和调整子项开关，测试不会启用账号。</p> : data?.siwc_enabled === false ? <p className="text-xs text-amber-700 dark:text-amber-400">{t('runtimeStatusHelp.siwc_route_disabled')}</p> : data?.account_available === false && <p className="text-xs text-amber-700 dark:text-amber-400">{t('siwcRuntime.parentUnavailable', { status: t(`status.${data.account_status || 'siwc_unavailable'}`, { defaultValue: t('status.siwc_unavailable') }) })}</p>}
    {allAgentsDisabled && <p className="text-xs text-amber-700 dark:text-amber-400">{t('runtimeStatusHelp.siwc_agents_disabled')}</p>}
    {loadError && <p role="alert" className="text-sm text-destructive break-words">{loadError === performanceTimeoutError ? t('siwcAgentProxies.listTimeout') : loadError} {data ? '当前展示上次成功采样。' : ''}</p>}
    {actionError && <p role="alert" className="text-sm text-destructive whitespace-pre-wrap break-words">{actionError}</p>}
    {message && <p role="status" className="text-sm whitespace-pre-wrap break-words">{message}</p>}
    {!data && !loadError && <p className="text-sm text-muted-foreground">正在加载智能体…</p>}
    {data && !data.agents.length && <p className="text-sm text-muted-foreground">暂无智能体，请新增授权。</p>}
  </div>
  const actions = (agent: SIWCAgent) => {
    const busy = batchBusy || !!pending[agent.id]
    const refresh = () => void run(agent, '刷新 AT', async () => { await api.refreshSIWCAgent(agent.id, agent.revision) })
    const toggle = () => void run(agent, agent.enabled ? '禁用调度' : '启用调度', async () => { await api.updateSIWCAgent(agent.id, { enabled: !agent.enabled }) })
    return <div className="flex items-center justify-end gap-0.5" data-siwc-agent-actions>
      <Button variant="ghost" size="icon-sm" className="size-8" title={t('accounts.editScheduler')} disabled={busy} onClick={() => setEditing(agent)}><Pencil className="size-3.5" /></Button>
      <Button variant="ghost" size="icon-sm" className="size-8" title="占用与当前请求" onClick={() => setDetailsID(agent.id)}><BarChart3 className="size-3.5" /></Button>
      <Button variant="ghost" size="icon-sm" className="size-8" title={t('accounts.testConnection')} disabled={busy} onClick={() => setTesting(agent)}><Zap className="size-3.5" /></Button>
      <Button variant="ghost" size="icon-sm" className="size-8" title={t('accounts.refreshAccessToken')} disabled={busy} onClick={refresh}><RefreshCw className={cn('size-3.5', pending[agent.id] === '刷新 AT' && 'animate-spin')} /></Button>
      <Button variant="ghost" size="icon-sm" className="size-8" title={t(agent.enabled ? 'accounts.actionDisableScheduling' : 'accounts.actionEnableScheduling')} disabled={busy} onClick={toggle}>{agent.enabled ? <PowerOff className="size-3.5" /> : <Power className="size-3.5" />}</Button>
      <HeaderActionMenu compact triggerVariant="ghost" label={t('accounts.rowActions')} icon={<MoreHorizontal className="size-3.5" />} items={[
        { key: 'refresh', label: t('accounts.refreshAccessToken'), icon: <RefreshCw className="size-3.5" />, disabled: busy, onSelect: refresh },
        { key: 'toggle', label: t(agent.enabled ? 'accounts.actionDisableScheduling' : 'accounts.actionEnableScheduling'), icon: <Power className="size-3.5" />, disabled: busy, onSelect: toggle },
        { key: 'authorize', label: '重新授权', icon: <KeyRound className="size-3.5" />, disabled: busy, onSelect: () => openAuth(agent.id) },
        { key: 'models', label: '获取模型', icon: <List className="size-3.5" />, disabled: busy, onSelect: () => void run(agent, '获取模型', async () => { const result = await api.syncSIWCAgentModels(agent.id); return `${agentName(agent)} 模型：${result.models?.join('、') || '无'}` }) },
        { key: 'export', label: t('siwc.export'), icon: <Download className="size-3.5" />, disabled: busy, onSelect: () => void run(agent, '导出凭据', async () => {
          const { blob } = await api.exportSIWCCredentials(agent.id)
          const url = URL.createObjectURL(blob), a = document.createElement('a')
          a.href = url; a.download = `siwc-${agent.id}.json`; a.click()
          setTimeout(() => URL.revokeObjectURL(url), 1000)
        }) },
        { key: 'delete', label: '删除智能体', icon: <Trash2 className="size-3.5" />, disabled: busy, destructive: true, onSelect: () => void deleteAgents([agent]) },
      ]} />
    </div>
  }
  const cell = (column: AccountTableColumn, agent: SIWCAgent, index: number) => {
    if (column === 'sequence') return <span className="font-mono text-muted-foreground">{sequence}.{index + 1}</span>
    if (column === 'email') return <div className="flex min-w-0 items-center gap-2.5 pl-4">
      <CornerDownRight className="size-3.5 shrink-0 text-muted-foreground" />
      <span className="flex size-8 shrink-0 items-center justify-center overflow-hidden rounded-lg bg-card ring-1 ring-border shadow-sm"><ChannelLogo channel="codex" size={32} className="rounded-lg" /></span>
      <div className="min-w-0 space-y-1"><button type="button" className="break-all text-left text-[14px] font-medium text-foreground hover:text-primary" aria-label={`${agentName(agent)} 详情`} onClick={() => setDetailsID(agent.id)}>{account.email || account.name}</button>
        <div className="max-w-64 truncate text-xs text-muted-foreground" title={`${agentName(agent)} · ${agent.id}`}>{agentName(agent)}</div>
        <div className="font-mono text-[10px] text-muted-foreground" title={agent.id}>{agent.id.slice(-8)}</div>
        {agent.last_gateway ? <div className="flex flex-wrap items-baseline gap-x-1.5 text-[11px] text-muted-foreground" title={`${agent.last_gateway.host} · ${agent.last_gateway.transport}`}>
          <span>{t('siwcAgentProxies.lastServer', { server: `unified-${agent.last_gateway.server_number}` })}</span>
          <time dateTime={agent.last_gateway.observed_at}>{formatBeijingTime(agent.last_gateway.observed_at)}</time>
        </div> : <div className="text-[11px] text-muted-foreground">{t(data?.gateway_observations_unavailable
          ? 'siwcAgentProxies.serverUnavailable' : 'siwcAgentProxies.noServerObserved')}</div>}
      </div>
    </div>
    if (column === 'status') return <div className="min-w-[220px] max-w-[280px] space-y-1.5 whitespace-normal">
      <div className="flex flex-wrap items-center gap-1.5">
        {parentDisabled || !agent.enabled || data?.siwc_enabled === false || data?.account_available === false ? <span className="rounded-full bg-muted px-2 py-1 text-xs text-muted-foreground">{effectiveStatus(agent)}</span> : <StatusBadge status={pending[agent.id] === '刷新 AT' ? 'refreshing' : agent.status === 'ready' ? 'siwc_ready' : agent.status === 'reauthorization_required' ? 'unauthorized' : agent.status === 'cooldown' ? 'cooldown' : 'siwc_unavailable'} detail={agent.status === 'busy' ? '已满载' : agent.status === 'credential_expired' ? siwcAgentStatus.credential_expired : undefined} errorMessage={agent.refresh_error || agent.failure} />}
        {agent.warmup && <span className="rounded-full bg-amber-50 px-2 py-1 text-xs text-amber-700 dark:bg-amber-950 dark:text-amber-300" title={agent.warmup_pending ? t('accounts.siwcWarmupPending') : t('accounts.siwcWarmupUntil', { time: formatBeijingTime(agent.warmup_until || '') })}>{t('accounts.siwcRecoveryWarmup', { limit: agent.limit })}</span>}
        <button type="button" className="rounded-md bg-blue-500/10 px-1.5 py-0.5 text-[11px] text-blue-600 dark:text-blue-400" onClick={() => setDetailsID(agent.id)}>占用 {agent.inflight} / {agent.limit}</button>
      </div>
      {parentDisabled && <div className="text-[11px] text-muted-foreground">子项自身：{agent.enabled ? '已启用，等待父级启用' : '已禁用'}</div>}
      <div className="text-[11px] text-muted-foreground">近 5 分钟 {agent.successes_5m} / {agent.requests_5m} 成功 · 首字 {agent.last_first_ms ? `${(agent.last_first_ms / 1000).toFixed(2)}s` : '—'}</div>
    </div>
    if (column === 'updatedAt') return <div className="text-[11px] text-muted-foreground"><div>AT 到期</div><div>{formatBeijingTime(agent.expires_at)}</div></div>
    if (column === 'proxy') return <div className="min-w-0 space-y-1">
      {(['normal', 'local'] as const).map(pool => {
        const enabled = data?.child_proxy_pools?.[pool]
        const assignment = siwcProxyAssignment(agent, pool, enabled)
        const busy = batchBusy || !!pending[agent.id]
        const poolName = t(`siwcAgentProxies.${pool}`)
        const refreshLabel = t('siwcAgentProxies.reassign', { name: agent.label || agent.id, pool: poolName })
        return <div key={pool} className="flex items-start gap-1">
          <Button type="button" variant="ghost" size="sm" disabled={busy} onClick={() => setEditing(agent)}
            className="h-auto min-w-0 shrink flex-1 justify-start px-1 text-left text-xs" title={t('siwcAgentProxies.edit')}>
            <span className="min-w-0 whitespace-normal">{poolName}<SIWCAgentProxySummary assignment={assignment} /></span>
          </Button>
          {enabled && assignment.mode === 'automatic' && <Button type="button" variant="ghost" size="icon-sm" disabled={busy}
            aria-label={refreshLabel} title={refreshLabel} onClick={() => reassignProxies(agent, pool, assignment.ids)}>
            <RefreshCw aria-hidden="true" className={cn('size-3.5', pending[agent.id] === `reassign-${pool}` && 'animate-spin')} />
          </Button>}
        </div>
      })}
    </div>
    if (column === 'actions') return actions(agent)
    if (['today', 'requests', 'billed', 'importTime'].includes(column)) return <span className="text-xs text-muted-foreground" title="此项尚未按智能体单独统计，账号汇总请查看主账号">—</span>
    return <div title="继承主账号设置" className="text-xs">{inheritedCell(column)}</div>
  }
  const details = data?.agents.find(agent => agent.id === detailsID)
  const content = <>
    {layout === 'table' ? <TableRow data-siwc-account-expansion={account.id} className="bg-muted/15 hover:bg-muted/15"><TableCell colSpan={columns.length + 1} className="p-0 whitespace-normal"><div className="sticky left-0 w-[min(100%,100cqw)] p-3">{toolbar}</div></TableCell></TableRow> : toolbar}
    {data?.agents.map((agent, index) => layout === 'table' ? <TableRow key={agent.id} data-testid="siwc-agent-row" data-siwc-agent-id={agent.id} data-parent-account-id={account.id} data-state={selected.has(agent.id) ? 'selected' : undefined} className={cn('bg-muted/10', !agent.enabled && 'bg-muted/30')}>
      <TableCell>{checkbox(agent)}</TableCell>
      {columns.map(column => <TableCell key={column} data-siwc-column={column} className={cn(column === 'email' && 'min-w-[280px] whitespace-normal', column === 'status' && 'whitespace-normal', column === 'actions' && 'text-right')}>{cell(column, agent, index)}</TableCell>)}
    </TableRow> : <article key={agent.id} data-testid="siwc-agent-row" data-siwc-agent-id={agent.id} className="min-w-0 rounded-xl border bg-card p-3 shadow-sm">
      <div className="flex min-w-0 items-start gap-2">{checkbox(agent)}{cell('email', agent, index)}</div>
      <div className="mt-3 grid min-w-0 grid-cols-1 gap-3 sm:grid-cols-2">{cell('status', agent, index)}{cell('updatedAt', agent, index)}<div>{inheritedCell('plan')}</div><div>{cell('proxy', agent, index)}</div></div>
      <div className="mt-3 border-t pt-2">{actions(agent)}</div>
    </article>)}
  </>
  return <>
    {layout === 'table' ? content : <div className="space-y-2" data-siwc-account-expansion={account.id}>{content}</div>}
    {confirmDialog}
    {editing && <AgentEditor key={editing.id} agent={editing} busy={!!pending[editing.id]} onClose={() => setEditing(null)} onSave={async values => {
      const ok = await run(editing, '保存配置', async () => { await api.updateSIWCAgent(editing.id, values) })
      if (ok && mounted.current) setEditing(null)
      return ok
    }} />}
    {testing && <TestConnectionModal key={testing.id} account={{ ...account, models: testing.models ?? [] }} siwcRegistrationId={testing.id} targetLabel={agentName(testing)} successHint="所选智能体测试通过。" onClose={() => setTesting(null)} onSettled={afterChange} />}
    {authorization !== null && <Modal show title={authorization ? '重新授权智能体' : '新增智能体'} onClose={() => { if (!authBusy) setAuthorization(null) }} contentClassName="sm:max-w-[760px]">
      <SIWCAuthorization key={authorization} proxies={[]} accountId={account.id} initialRegistrationId={authorization} newRegistration={!authorization} activateInference={false} onBusyChange={setAuthBusy} onAuthorized={() => { setAuthorization(null); afterChange() }} />
    </Modal>}
    {details && <Modal show title={`${agentName(details)} · 占用与当前请求`} onClose={() => setDetailsID(null)} contentClassName="sm:max-w-[760px]">
      <div className="space-y-4 text-sm">
        <p className="break-all text-xs text-muted-foreground">{account.email} · {details.id}</p>
        <p>{effectiveStatus(details)} · 子项自身{details.enabled ? '已启用' : '已禁用'} · 请求占用 {details.inflight} / {details.limit} · 等待 WS {details.waiting_ws}</p>
        <p>WS {data?.connections[details.id]?.busy ?? 0} 使用中 / {data?.connections[details.id]?.connected ?? 0} 已连接</p>
        <div className="space-y-1 rounded-lg border p-3 text-xs">
          <p>AT 到期：{formatBeijingTime(details.expires_at)}</p>
          {details.refresh_egress && <p>上次刷新：{formatBeijingTime(details.refresh_attempted_at || '')} · 出口 {details.refresh_egress === 'direct' ? '直连' : details.refresh_egress}</p>}
          {details.refresh_error && <p className="break-all text-destructive">{details.refresh_error}</p>}
          {details.refresh_error && details.status !== 'reauthorization_required' && <p>下次自动重试：{formatBeijingTime(details.refresh_retry_after || '')}</p>}
        </div>
        <p>最近 5 分钟完成 {details.requests_5m} · 成功 {details.successes_5m} · 最近首字 {details.last_first_ms ? `${(details.last_first_ms / 1000).toFixed(2)} 秒` : '未观测'}</p>
        <div className="overflow-x-auto"><table className="w-full text-left text-xs"><thead><tr><th>本地请求</th><th>模型</th><th>阶段</th><th>开始时间</th></tr></thead><tbody>{details.requests.map(request => <tr key={request.id}><td className="py-2">{request.id}</td><td>{request.model}</td><td>{siwcAgentPhase[request.phase] || request.phase}</td><td>{new Date(request.started_at).toLocaleTimeString()}</td></tr>)}</tbody></table>{!details.requests.length && <p className="py-3 text-muted-foreground">当前没有请求</p>}</div>
        <p className="text-xs text-muted-foreground">空闲 WS 不占请求槽；仅显示最多 50 条当前请求，近期运行统计在服务重启后清零。</p>
      </div>
    </Modal>}
  </>
}

function AgentEditor({ agent, busy, onClose, onSave }: {
  agent: SIWCAgent
  busy: boolean
  onClose: () => void
  onSave: (values: { label: string; allowed_models: string[]; proxy_id?: number; local_proxy_id?: number }) => Promise<boolean>
}) {
  const { t } = useTranslation()
  const [label, setLabel] = useState(agent.label)
  const [models, setModels] = useState((agent.allowed_models ?? []).join(', '))
  const [normalProxy, setNormalProxy] = useState(agent.proxy_id ?? 0)
  const [localProxy, setLocalProxy] = useState(agent.local_proxy_id ?? 0)
  const [error, setError] = useState('')
  return <Modal show title={`编辑智能体 · ${agentName(agent)}`} onClose={() => { if (!busy) onClose() }} footer={<>
    <Button variant="outline" disabled={busy} onClick={onClose}>取消</Button>
    <Button disabled={busy} onClick={() => {
      void onSave({ label: label.trim(), allowed_models: models.split(',').map(v => v.trim()).filter(Boolean), ...(normalProxy !== (agent.proxy_id ?? 0) ? {proxy_id: normalProxy} : {}), ...(localProxy !== (agent.local_proxy_id ?? 0) ? {local_proxy_id: localProxy} : {}) }).then(ok => { if (!ok) setError('保存失败，请关闭后查看列表中的错误详情。') })
    }}>保存配置</Button>
  </>}>
    <div className="space-y-4">
      <label className="block space-y-2 text-sm"><span>本地名称</span><Input value={label} maxLength={80} disabled={busy} onChange={e => setLabel(e.target.value)} /></label>
      <p className="text-xs text-muted-foreground">并发上限自动跟随主账号，不再单独设置。</p>
      <label className="block space-y-2 text-sm"><span>模型范围（逗号分隔，空为不限）</span><Input value={models} disabled={busy} onChange={e => setModels(e.target.value)} /></label>
      <SIWCAgentProxyFields normal={normalProxy} local={localProxy} binding={agent} onNormal={setNormalProxy} onLocal={setLocalProxy} disabled={busy} />
      <p className="text-xs text-muted-foreground">{t('siwcAgentProxies.parentHint')}</p>
      {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
    </div>
  </Modal>
}
