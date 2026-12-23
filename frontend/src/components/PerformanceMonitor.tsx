import { memo, useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Activity, Cpu, MemoryStick, Gauge, Network, ListFilter } from 'lucide-react'
import { LineChart, Line, ResponsiveContainer, Tooltip, XAxis, YAxis, CartesianGrid } from 'recharts'
import { api } from '../api'
import { mergePerformance, stageRates, responseWorkRates, siwcConnectionRates, type PerformanceSnapshot, type SIWCTransportPerformance } from '../lib/performanceMetrics'
import { performanceOperation } from '../lib/performanceRequest'
import PerformanceDiagnostics, { PerformanceRequestAlert } from './PerformanceDiagnostics'
import PerformanceSpikes from './PerformanceSpikes'
import { formatIECBytes } from '../lib/responseCacheMetrics'
import PerformanceHelp from './PerformanceHelp'

function PerformanceMonitor() {
  const { t } = useTranslation()
  const [snapshot, setSnapshot] = useState<PerformanceSnapshot | null>(null)
  const current = useRef<PerformanceSnapshot | null>(null)
  const [pollError, setPollError] = useState<unknown>(null)
  useEffect(() => {
    let mounted = true
    let busy = false
    let controller: AbortController | null = null
    const poll = async () => {
      if (busy || document.hidden || !mounted) return
      busy = true
      controller = new AbortController()
      try {
        const previous = current.current
        const data = await performanceOperation('poll', (signal, requestID) => api.getPerformance(previous?.samples[previous.samples.length - 1]?.at, previous?.instance_id, signal, requestID), controller.signal)
        if (mounted) { current.current = mergePerformance(current.current, data); setSnapshot(current.current); setPollError(null) }
      } catch (err) {
        if (mounted && !controller.signal.aborted) setPollError(err)
      } finally { busy = false }
    }
    void poll()
    const timer = window.setInterval(() => void poll(), 5000)
    const visible = () => { if (!document.hidden) void poll() }
    document.addEventListener('visibilitychange', visible)
    return () => { mounted = false; clearInterval(timer); controller?.abort(); document.removeEventListener('visibilitychange', visible) }
  }, [])

  const samples = snapshot?.samples ?? []
  const last = samples[samples.length - 1]
  const memory = last?.memory
  const cpu = last?.cpu_detail
  const cpuClass = (name: string) => {
    const item = cpu?.go_classes.find(v => v.name === name)
    return item?.rates_available ? item.estimated_cores : undefined
  }
  const responseRates = last ? responseWorkRates(last, samples[samples.length - 2]) : []
  const connectionRates = last ? siwcConnectionRates(last, samples[samples.length - 2]) : null
  const bodyCapacity = last?.request_bodies?.reduce((sum, item) => sum + item.capacity_bytes, 0)
  const bodyCount = last?.request_bodies?.reduce((sum, item) => sum + item.active, 0)
  const rates = last ? stageRates(last, samples[samples.length - 2]) : []
  const charts = useMemo(() => samples.map(p => ({ at: Date.parse(p.at), redisWrite:p.redis?.write_mib_per_sec ?? null, rdb:p.redis?.values?.rdb_bgsave_in_progress ?? null, aof:p.redis?.values?.aof_rewrite_in_progress ?? null, cpu: p.cpu_available ? p.cpu_percent : null, cpuUser: p.cpu_detail?.rates_available ? p.cpu_detail.user_cores * 100 : null, cpuSystem: p.cpu_detail?.rates_available ? p.cpu_detail.system_cores * 100 : null, gc: p.gc_cpu_percent, heap: p.heap_bytes / 2 ** 30, live: p.heap_live_bytes / 2 ** 30, rss: p.rss_available ? p.rss_bytes / 2 ** 30 : null, allocation: p.alloc_bytes_per_second / 2 ** 20, requests: p.active_requests })), [samples])
  const num = (value: number | null | undefined, digits = 1) => value == null ? '—' : value.toFixed(digits)
  const time = (value: number) => new Date(value).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
  const metric = (label: string, value: string, sub?: string) => <div className="min-w-0 rounded-lg border border-border/50 bg-muted/15 px-3 py-2.5">
    <div className="flex min-h-6 items-center justify-between gap-1 text-xs text-muted-foreground"><span>{label}</span>{sub && <PerformanceHelp label={label}>{sub}</PerformanceHelp>}</div>
    <div className="mt-0.5 break-words text-lg font-semibold leading-snug tracking-tight tabular-nums">{value}</div>
  </div>
  const transportMetric = (label: string, value?: SIWCTransportPerformance) => value && metric(t(label), `${value.active_requests} / ${value.waiting_requests}`, t('performance.siwcTransportHint', { limit: value.max_connections_per_host, dialing: value.dialing, timeout: value.queue_timeout_seconds, timeouts: value.queue_timeouts, wait: num(value.wait_max_ms, 0) }))
  const chart = (title: string, lines: Array<{ key: string; name: string; color: string; right?: boolean }>) => <div className="min-w-0"><div className="mb-2 text-xs font-medium text-muted-foreground">{title}</div><div className="mb-2 flex flex-wrap gap-x-3 gap-y-1 text-xs text-muted-foreground">{lines.map(line => <span key={line.key}><i className="mr-1 inline-block size-2 rounded-full" style={{ background: line.color }} />{line.name}</span>)}</div><div className="h-44"><ResponsiveContainer width="100%" height="100%"><LineChart data={charts} margin={{ left: 0, right: 4, top: 5, bottom: 0 }}><CartesianGrid strokeDasharray="3 3" opacity={0.18} /><XAxis dataKey="at" tickFormatter={time} minTickGap={40} tick={{ fontSize: 10, fill: 'var(--color-muted-foreground)' }} /><YAxis yAxisId="left" width={42} tick={{ fontSize: 10, fill: 'var(--color-muted-foreground)' }} tickFormatter={value => num(Number(value), 0)} />{lines.some(line => line.right) && <YAxis yAxisId="right" orientation="right" width={35} tick={{ fontSize: 10, fill: 'var(--color-muted-foreground)' }} />}<Tooltip labelFormatter={value => time(Number(value))} formatter={(value, name) => [num(Number(value), 2), name]} contentStyle={{ background: 'var(--color-background)', borderRadius: 8, fontSize: 12 }} />{lines.map(line => <Line key={line.key} yAxisId={line.right ? 'right' : 'left'} dataKey={line.key} name={line.name} stroke={line.color} dot={false} strokeWidth={1.5} isAnimationActive={false} connectNulls={false} />)}</LineChart></ResponsiveContainer></div></div>

  return <div className="space-y-4">
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border bg-card px-4 py-3">
      <div className="flex items-center gap-2 text-sm font-semibold"><Activity className="size-4 text-primary" />{t('performance.title')}
        <span className="text-xs font-normal text-muted-foreground">{t('performance.layout.cadence')}</span>
        <PerformanceHelp label={t('performance.layout.help')}><p>{t('performance.description')}</p></PerformanceHelp>
      </div>
      <PerformanceDiagnostics hasSamples={!!last} />
    </div>
    <PerformanceSpikes />
    <PerformanceRequestAlert error={pollError} polling />
    {snapshot && (!snapshot.running || snapshot.stale) && <p role="status" className="mb-3 text-sm text-amber-600">{t(!snapshot.running ? 'performance.stopped' : 'performance.stale', { seconds: Math.round(snapshot.sample_age_seconds ?? 0) })}{snapshot.collecting_stage && ` · ${t('performance.collectingStage')}: ${snapshot.collecting_stage} (${num(snapshot.collecting_ms, 0)} ms)`}</p>}
    {!last ? <p className="py-5 text-sm text-muted-foreground">{t('performance.waiting')}</p> : <>
      {last.account_lists && <details className="rounded-xl border bg-card px-4 py-3">
        <summary className="cursor-pointer text-sm font-medium">{t('redisPersistence.accountStats')}</summary>
        <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
          {Object.entries(last.account_lists).map(([key,n])=><div key={key}>{metric(t('redisPersistence.' + key),num(n,0))}</div>)}
          {metric(t('redisPersistence.aggregations'),num(last.full_list_window_queries,0),
            t('redisPersistence.sqlSeconds',{seconds:num((last.full_list_window_nanos ?? 0)/1e9,2)}))}
        </div>
      </details>}
      {last.redis && <section className="rounded-xl border bg-card p-4">
        <h3 className="mb-3 text-sm font-semibold">{t('redisPersistence.title')}</h3>
        <div className="mb-3 grid grid-cols-2 gap-2 lg:grid-cols-4">
          {metric(t('redisPersistence.volumeWrite'), last.redis.write_mib_per_sec == null ? '—' : num(last.redis.write_mib_per_sec) + ' MiB/s')}
          {metric(t('redisPersistence.rdbSaves'), num(last.redis.values?.rdb_saves,0))}
          {metric(t('redisPersistence.aofRewrites'), num(last.redis.values?.aof_rewrites,0))}
          {metric(t('redisPersistence.delayed'), num(last.redis.values?.aof_delayed_fsync,0))}
        </div>
        <details className="mb-3"><summary className="cursor-pointer text-xs">{t('redisPersistence.advanced')}</summary>
          <div className="mt-2 grid grid-cols-2 gap-2 text-xs sm:grid-cols-4">
            {Object.entries(last.redis.values ?? {}).map(([k,v])=><div key={k} className="break-all"><span className="text-muted-foreground">{k}</span> {v}</div>)}
            {Object.entries(last.redis.shared ?? {}).filter(([k])=>['new_block_logical_bytes','new_block_stored_bytes','reused_bytes','budget_rejections'].includes(k)).map(([k,v])=><div key={k}><span className="text-muted-foreground">{k}</span> {v}</div>)}
          </div>
        </details>
        {chart(t('redisPersistence.activity'),[{key:'redisWrite',name:'MiB/s',color:'#2563eb'},{key:'rdb',name:'RDB',color:'#16a34a',right:true},{key:'aof',name:'AOF',color:'#ea580c',right:true}])}
      </section>}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <section className="min-w-0 rounded-xl border bg-card p-4 shadow-sm">
          <h3 className="mb-4 flex items-center gap-2 text-sm font-semibold"><Cpu className="size-4 text-primary" />{t('performance.layout.cpu')}</h3>
          <div className="mb-4 grid grid-cols-2 gap-2">{metric(t('performance.processCPU'), last.cpu_available ? `${num(last.cpu_percent)}%` : '—', t('performance.cpuHint', { used: num(last.cpu_cores, 2), total: num(last.cpu_capacity, 2) }))}
          {metric(t('performance.gcShare'), `${num(last.gc_cpu_percent)}%`, `${num(last.gc_per_minute)} GC/min · P99 ${num(last.gc_pause_p99_ms, 2)} ms`)}</div>
          {chart(t('performance.cpuChart'), [{ key: 'cpu', name: t('performance.processCPU'), color: '#8b5cf6' }, { key: 'cpuUser', name: t('performance.cpuUser'), color: '#10b981' }, { key: 'cpuSystem', name: t('performance.cpuSystem'), color: '#f59e0b' }])}
          <div className="mt-3 grid grid-cols-2 gap-2">{cpu && <>
          {metric(t('performance.cpuSplit'), cpu.rates_available ? `${num(cpu.user_cores, 2)} / ${num(cpu.system_cores, 2)}` : '—', t('performance.cpuSplitHint'))}
          {metric(t('performance.cpuGoClasses'), `${num(cpuClass('user'), 2)} / ${num(cpuClass('gc/mark/assist'), 2)}`, t('performance.cpuGoClassesHint'))}
          {metric(t('performance.cpuScheduler'), memory?.scheduler_samples ? `${num(memory.scheduler_p99_ms, 2)} ms` : '—', t('performance.cpuMutexHint', { value: num(last.mutex_wait_seconds_per_second, 2) }))}
          {metric(t('performance.cpuPressure'), cpu.pressure_rates_available ? `${num(cpu.pressure_some_percent)}%` : '—', t('performance.cpuThrottleHint', { scope: cpu.system.pressure_scope ? t(cpu.system.pressure_scope === 'cgroup_v2' ? 'performance.cpuCgroup' : 'performance.cpuHost') : '—', value: cpu.throttle_rates_available ? num(cpu.throttled_seconds_per_second, 2) : '—' }))}
          </>}</div>
        </section>
        <section className="min-w-0 rounded-xl border bg-card p-4 shadow-sm">
          <h3 className="mb-4 flex items-center gap-2 text-sm font-semibold"><MemoryStick className="size-4 text-primary" />{t('performance.layout.memory')}</h3>
          <div className="mb-4 grid grid-cols-2 gap-2">{metric(t('performance.rss'), last.rss_available ? formatIECBytes(last.rss_bytes) : '—', `${t('performance.heap')}: ${formatIECBytes(last.heap_bytes)}`)}
          {metric(t('performance.cache'), last.cache.available === false ? '—' : formatIECBytes(last.cache.shared_payload_bytes), last.cache.available === false ? t('performance.cacheBusy') : `${last.cache.entries} ${t('performance.entries')} · ${t('performance.logical')}: ${formatIECBytes(last.cache.logical_bytes)}`)}</div>
          {chart(t('performance.memoryChart'), [{ key: 'rss', name: 'RSS', color: '#06b6d4' }, { key: 'heap', name: t('performance.heap'), color: '#8b5cf6' }, { key: 'live', name: t('performance.liveHeap'), color: '#10b981' }])}
          <div className="mt-3 grid grid-cols-2 gap-2">{memory?.available && <>
          {metric(t('performance.managedMemory'), formatIECBytes(memory.go_managed_bytes), t('performance.memoryLimitHint', { limit: memory.go_memory_limit_bytes < 2 ** 62 ? formatIECBytes(memory.go_memory_limit_bytes) : t('performance.noMemoryLimit') }))}
          {metric(t('performance.heapSlack'), `${formatIECBytes(memory.heap_free_bytes)} / ${formatIECBytes(memory.heap_unused_bytes)}`, t('performance.heapSlackHint'))}
          </>}</div>
        </section>
        <section className="min-w-0 rounded-xl border bg-card p-4 shadow-sm">
          <h3 className="mb-4 flex items-center gap-2 text-sm font-semibold"><Gauge className="size-4 text-primary" />{t('performance.layout.allocation')}</h3>
          <div className="mb-4 grid grid-cols-2 gap-2">{metric(t('performance.allocation'), `${formatIECBytes(last.alloc_bytes_per_second)}/s`, t('performance.activeRequests', { count: last.active_requests }))}
          {metric(t('performance.active'), String(last.active_requests))}</div>
          {chart(t('performance.allocationChart'), [{ key: 'allocation', name: 'MiB/s', color: '#ef4444' }, { key: 'requests', name: t('performance.active'), color: '#06b6d4', right: true }])}
          <div className="mt-3 grid grid-cols-2 gap-2">{memory?.available && <>
          {metric(t('performance.bodyBuffers'), bodyCapacity == null ? '—' : formatIECBytes(bodyCapacity), t('performance.bodyBuffersHint', { count: bodyCount ?? 0 }))}
          {metric(t('performance.memoryFreed'), memory.rates_available ? `${formatIECBytes(memory.freed_bytes_per_second)}/s` : '—', t('performance.memoryObjects', { count: memory.heap_objects.toLocaleString() }))}
          </>}</div>
        </section>
      </div>
      <section className="rounded-xl border bg-card p-4 shadow-sm">
        <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold"><Network className="size-4 text-primary" />{t('performance.layout.pools')}</h3>
        <div className="grid grid-cols-1 gap-2 min-[420px]:grid-cols-2 lg:grid-cols-4 xl:grid-cols-5">
          {transportMetric('performance.siwcHTTP', last.siwc?.http)}
          {transportMetric('performance.siwcHandshake', last.siwc?.ws_handshake)}
          {last.siwc?.routing?.capacity_http != null && connectionRates &&
            metric(t('performance.siwcPoolHTTP'), num(connectionRates.capacityHTTP))}
          {last.delivery && connectionRates && <>
            {metric(t('performance.swLimitRates'), `${num(connectionRates.route429)} / ${num(connectionRates.quota429)}`)}
            {metric(t('performance.parentLockRate'), num(connectionRates.parentLock503))}
            {metric(t('performance.swFirstText'), connectionRates.firstTextMs == null ? '—' : `${num(connectionRates.firstTextMs, 0)} ms`)}
          </>}
          {last.siwc?.routing?.edge_retry_sent != null && metric(t('performance.siwcEdgeRetry'),
            `${last.siwc.routing.edge_retry_sent.toLocaleString()} / ${(last.siwc.routing.edge_retry_completed ?? 0).toLocaleString()}`,
            t('performance.siwcEdgeRetryHint', { waiting: last.siwc.routing.edge_retry_waiting ?? 0 }))}
          {last.siwc?.routing && connectionRates && <>
            {last.siwc.routing.edge_denials != null && metric(t('performance.siwcEdgeRate'), `${num(connectionRates.edgeDenials)} / ${num(connectionRates.probes)}`, t('performance.siwcEdgeRateHint', {
              active: last.siwc.routing.upgrades_in_flight, attempts: num(connectionRates.attempts),
              compatibility: num(connectionRates.compatibility), completed: num(connectionRates.compatibilityCompleted),
            }))}
            {metric(t('performance.siwcConnectionRate'), `${num(connectionRates.wsOpened)} / ${num(connectionRates.wsReused)}`, t('performance.siwcConnectionRateHint'))}
            {metric(t('performance.siwcStatelessHTTPRate'), num(connectionRates.statelessHTTP), t('performance.siwcStatelessHTTPRateHint', { reused: num(connectionRates.httpReused), reclaimed: num(connectionRates.reclaimed) }))}
          </>}
          {metric(t('performance.ws'), `${last.websocket.connected} / ${last.websocket.connections}`, `${t('performance.active')}: ${last.websocket.active_leases} · ${t('performance.queue')}: ${formatIECBytes(last.websocket.read_queue_bytes)}${last.websocket.partial ? ' · ' + t('performance.partial') : ''}`)}
          {last.siwc && metric(t('performance.siwcWS'), last.siwc.pool_available === false ? '—' : `${last.siwc.active_leases} / ${last.siwc.connections}`, last.siwc.pool_available === false ? t('performance.cacheBusy') : t('performance.siwcWaiting', { count: last.siwc.waiting_requests }) + (last.siwc.connection_limit ? ` · ${t('performance.siwcPoolLimit', { count: last.siwc.connection_limit })}` : '') + (last.siwc.connected != null ? ` · ${t('performance.siwcLiveCounts', { connected: last.siwc.connected, idle: last.siwc.idle_connections, disconnected: last.siwc.disconnected })}` : '') + (last.siwc.partial ? ` · ${t('performance.partial')}` : ''))}
          {last.siwc?.reused_connections != null && metric(t('performance.siwcReuse'), last.siwc.pool_available === false ? '—' : `${last.siwc.reused_connections} / ${last.siwc.unreused_connections}`, t('performance.siwcReuseHint', { count: last.siwc.pool_available === false ? '—' : last.siwc.idle_unreused }))}
          {last.siwc?.closed_reclaims != null && metric(t('performance.siwcReclaims'), last.siwc.pool_available === false ? '—' : `${last.siwc.capacity_reclaims} / ${last.siwc.unreused_reclaims}`, last.siwc.pool_available === false ? t('performance.cacheBusy') : t('performance.siwcReclaimHint', { closed: last.siwc.closed_reclaims, idle: last.siwc.idle_reclaims }))}
          {last.siwc && metric(t('performance.siwcSpill'), last.siwc.spill_available ? `${formatIECBytes(last.siwc.spill_bytes)} / ${formatIECBytes(last.siwc.spill_limit_bytes)}` : '—', last.siwc.spill_available ? `${last.siwc.spill_entries} ${t('performance.entries')}` : t('performance.cacheBusy'))}
          {metric(t('performance.logs'), last.logs.usage_queue_available ? `${last.logs.usage_pending} / ${last.logs.usage_capacity}` : '—', t('performance.logMode', { mode: t(`performance.modes.${last.logs.mode}`, { defaultValue: last.logs.mode }) }))}
          {metric(t('performance.goroutines'), String(last.goroutines), `${t('performance.dbWaiting')}: ${last.db_wait_count} · ${t('performance.throttle')}: ${last.throttle_available ? num(last.throttled_period_percent) + '%' : '—'}`)}
          {last.retry_replay && metric(t('performance.retryBuffers'), formatIECBytes(last.retry_replay.memory_bytes), t('performance.retryBuffersHint', { count: last.retry_replay.active, files: last.retry_replay.file_backed }))}
        </div>
      </section>
      <section className="rounded-xl border bg-card p-4 shadow-sm">
        <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold"><ListFilter className="size-4 text-primary" />{t('performance.layout.stages')}<PerformanceHelp label={t('performance.stage')}>{t('performance.stageHint')}</PerformanceHelp></h3>
      <div className="overflow-x-auto rounded-lg border border-border/60"><table className="w-full min-w-[640px] text-left text-sm"><thead className="bg-muted/50 text-xs text-muted-foreground"><tr>{['stage','calls','bytes','duration','activePayload'].map(key => <th key={key} className="px-3 py-2 whitespace-nowrap">{t(`performance.${key}`)}</th>)}</tr></thead><tbody>{rates.map(row => <tr key={row.name} className="border-t border-border/50"><td className="px-3 py-2">{t(`performance.stages.${row.name}`, { defaultValue: row.name })}</td><td className="px-3 py-2 tabular-nums">{num(row.calls_per_second)}</td><td className="px-3 py-2 tabular-nums">{row.bytes_per_second == null ? '—' : formatIECBytes(row.bytes_per_second) + '/s'}</td><td className="px-3 py-2 tabular-nums">{num(row.wall_ms_per_call, 2)}</td><td className="px-3 py-2 tabular-nums">{row.active} · {formatIECBytes(row.active_input_bytes)}</td></tr>)}</tbody></table></div>
      <details className="mt-3 text-xs text-muted-foreground">
        <summary className="w-fit cursor-pointer rounded py-1 font-medium focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">{t('performance.layout.details')}</summary>
        <div className="mt-2 space-y-2 leading-relaxed">
          <p>{t('performance.cpuCaptureHint')}</p><p>{t('performance.memoryCompareHint')}</p>
          <div className="flex flex-wrap gap-x-5 gap-y-1">{responseRates.map(item => <span key={item.name}>{t(`performance.work.${item.name}`)}: {num(item.calls, 0)} {t('performance.workCalls')} · {item.bytes == null ? '—' : formatIECBytes(item.bytes) + '/s'}</span>)}</div>
      <div className="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-xs text-muted-foreground"><span>{t('performance.errorQueues', { service: last.logs.service_errors.pending, session: last.logs.session_errors.pending, audit: last.logs.audit_pending })}</span><span>{t('performance.samplingCost', { ms: num(last.collection_ms, 2), points: samples.length })}</span><span>{t('performance.instance')}: {snapshot?.instance_id.slice(0, 8)} · {snapshot?.revision?.slice(0, 8) || snapshot?.go_version}</span></div>
        </div>
      </details>
      </section>
    </>}
  </div>
}

// Keep chart updates scoped to new performance samples.
export default memo(PerformanceMonitor)
