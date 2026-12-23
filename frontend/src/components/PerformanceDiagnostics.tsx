import { useCallback, useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Download, RefreshCw, X } from 'lucide-react'
import { api } from '../api'
import { performanceID, performanceOperation, PerformanceRequestError, type PerformanceJob } from '../lib/performanceRequest'
import { Button } from './ui/button'
import PerformanceHelp from './PerformanceHelp'

const storageKey = 'performance-diagnostic-job'
const savedID = () => { try { return sessionStorage.getItem(storageKey) ?? '' } catch { return '' } }
const saveID = (id: string) => { try { sessionStorage.setItem(storageKey, id) } catch { /* privacy mode */ } }

export function PerformanceRequestAlert({ error, polling = false }: { error: unknown; polling?: boolean }) {
  const { t } = useTranslation()
  if (!error) return null
  const details = error instanceof PerformanceRequestError ? error : null
  return <div role="alert" className="mb-3 break-all text-sm text-destructive">
    {t(polling ? 'performance.pollFailure' : 'performance.diagnosticFailure')}: {details?.timeout ? t(polling ? 'performance.timeout' : 'performance.diagnosticTimeout') : error instanceof Error ? error.message : String(error)}
    {details && <div className="mt-1 text-xs">{t('performance.requestDetails', { id: details.requestID, operation: t(`performance.operations.${details.operation}`), seconds: (details.elapsedMS / 1000).toFixed(1) })}</div>}
  </div>
}

export default function PerformanceDiagnostics({ hasSamples }: { hasSamples: boolean }) {
  const { t } = useTranslation()
  const [id, setID] = useState(savedID)
  const [job, setJob] = useState<PerformanceJob | null>(null)
  const [error, setError] = useState<unknown>(null)
  const [paused, setPaused] = useState(false)
  const [operation, setOperation] = useState('')
  const controller = useRef<AbortController | null>(null)
  const querying = useRef(false)
  const mounted = useRef(true)
  // Only a capture explicitly started in this mounted page may auto-download.
  // Restoring a saved task restores its status, never a download side effect.
  const autoDownload = useRef('')
  const active = job?.state === 'running' || job?.state === 'stopping'
  const unresolved = !!id && !job
  const accept = useCallback((value: PerformanceJob) => {
    if (!mounted.current) return
    setJob(value)
    if (value.state === 'failed') setError(new PerformanceRequestError('create', value.request_id, value.elapsed_ms, new Error(`${value.error_kind}: ${value.error} · ${value.stage} · ${value.id}`)))
  }, [])

  const refresh = useCallback(async (manual = false, signal?: AbortSignal) => {
    if (!id || querying.current || (!manual && (paused || document.hidden))) return
    querying.current = true
    if (manual) { setError(null); setPaused(false) }
    try { accept(await performanceOperation('status', (s, requestID) => api.getPerformanceJob(id, s, requestID), signal)) }
    catch (err) { if (mounted.current && !(err instanceof Error && err.name === 'AbortError')) { setError(err); setPaused(true) } }
    finally { querying.current = false }
  }, [id, paused, accept])

  useEffect(() => {
    mounted.current = true
    return () => { mounted.current = false; controller.current?.abort() }
  }, [])
  useEffect(() => {
    if (!id || (!active && !unresolved)) return
    const queryController = new AbortController()
    void refresh(false, queryController.signal)
    const timer = setInterval(() => void refresh(false, queryController.signal), 1500)
    return () => { clearInterval(timer); queryController.abort() }
  }, [id, active, unresolved, refresh])

  const download = useCallback(async (value: PerformanceJob) => {
    if (controller.current) return
    if (autoDownload.current === value.id) autoDownload.current = ''
    const downloadController = new AbortController()
    controller.current = downloadController; setOperation('download'); setError(null)
    try {
      const blob = await performanceOperation('download', (signal, requestID) => api.downloadPerformanceJob(value.id, signal, requestID), downloadController.signal, 0)
      if (!mounted.current || downloadController.signal.aborted) return
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url; link.download = `performance-${value.id}.${value.kind === 'metrics' ? 'json.gz' : 'zip'}`
      link.click(); setTimeout(() => URL.revokeObjectURL(url), 10_000)
    } catch (err) { if (mounted.current && !downloadController.signal.aborted) setError(err) }
    finally { controller.current = null; if (mounted.current) setOperation('') }
  }, [])
  useEffect(() => {
    if (job?.state === 'ready' && autoDownload.current === job.id && !operation) {
      autoDownload.current = '' // Consume before starting; failures require manual retry.
      void download(job)
    }
  }, [job, operation, download])

  const start = async (seconds: number) => {
    if (controller.current || active || unresolved) return
    const requestController = new AbortController()
    controller.current = requestController; setOperation('create'); setError(null); setPaused(true)
    const nextID = performanceID()
    autoDownload.current = nextID
    saveID(nextID); setID(nextID); setJob(null)
    try {
      accept(await performanceOperation('create', (signal, requestID) => api.createPerformanceJob(nextID, seconds === -2 ? 15 : Math.max(seconds, 0), seconds > 0, seconds === -1 ? 'metrics' : 'capture', signal, requestID), requestController.signal))
      if (mounted.current) setPaused(false)
    } catch (err) { if (mounted.current) setError(err) }
    finally { controller.current = null; if (mounted.current) setOperation('') }
  }
  const cancel = async () => {
    autoDownload.current = ''
    if (operation === 'download') { controller.current?.abort(); return }
    if (!id || controller.current) return
    const requestController = new AbortController()
    controller.current = requestController; setOperation('cancel'); setError(null)
    try {
      accept(await performanceOperation('cancel', (signal, requestID) => api.cancelPerformanceJob(id, signal, requestID), requestController.signal))
      if (mounted.current) setPaused(false)
    } catch (err) { if (mounted.current) setError(err) }
    finally { controller.current = null; if (mounted.current) setOperation('') }
  }
  const locked = !!operation || active || unresolved
  return <div className="min-w-0">
    <div className="flex flex-wrap gap-2">
      <PerformanceHelp label={t('performance.layout.captureHelp')}>{t('performance.jobHint')}</PerformanceHelp>
      <Button size="sm" variant="outline" disabled={locked || !hasSamples} onClick={() => void start(-1)}><Download className="size-3.5" />{t('performance.export')}</Button>
      <Button size="sm" variant="outline" disabled={locked} onClick={() => void start(0)}>{t('performance.memoryCapture')}</Button>
      <Button size="sm" variant="outline" disabled={locked} onClick={() => void start(-2)}>{t('performance.memoryCompare')}</Button>
      <Button size="sm" disabled={locked} onClick={() => void start(15)}>{t('performance.cpuCapture')}</Button>
      {job?.state === 'ready' && <Button size="sm" variant="outline" disabled={!!operation} onClick={() => void download(job)}>{t('performance.redownload')}</Button>}
      {(active || unresolved || operation === 'download') && <Button size="sm" variant="ghost" disabled={operation === 'create' || operation === 'cancel' || job?.state === 'stopping'} onClick={() => void cancel()}><X className="size-3.5" />{t('common.cancel')}</Button>}
      {paused && id && <Button size="sm" variant="outline" disabled={!!operation} onClick={() => void refresh(true)}>{t('performance.retryStatus')}</Button>}
      {unresolved && paused && !operation && <Button size="sm" variant="ghost" onClick={() => { saveID(''); setID(''); setError(null) }}>{t('performance.forgetJob')}</Button>}
    </div>
    {(job || operation) && <div role="status" className="my-2 flex flex-wrap items-center gap-2 rounded-md bg-muted p-2 text-xs">
      {(active || !!operation) && <RefreshCw className="size-3.5 animate-spin" />}
      {operation ? t(`performance.operations.${operation}`) : job && t(`performance.jobStates.${job.state}`)}
      {job && <><span>{t('performance.jobProgress', { stage: t(`performance.jobStages.${job.stage}`, { defaultValue: job.stage }), seconds: (job.elapsed_ms / 1000).toFixed(1), stageSeconds: (job.stage_ms / 1000).toFixed(1) })}</span><span className="break-all">{job.id}</span></>}
    </div>}
    <PerformanceRequestAlert error={error} />

  </div>
}
