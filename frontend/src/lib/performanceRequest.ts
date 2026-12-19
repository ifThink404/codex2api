// A stalled request must release the polling slot, including a stalled body read.
export const performanceTimeoutError = 'performance_request_timeout'

// Admin pages may run on a plain HTTP LAN address, where randomUUID is absent.
export function performanceID(): string {
  const b = crypto.getRandomValues(new Uint8Array(16))
  b[6] = (b[6] & 15) | 64; b[8] = (b[8] & 63) | 128
  const hex = Array.from(b, v => v.toString(16).padStart(2, '0')).join('')
  return `${hex.slice(0,8)}-${hex.slice(8,12)}-${hex.slice(12,16)}-${hex.slice(16,20)}-${hex.slice(20)}`
}

export interface PerformanceJob {
  id: string; instance_id: string; request_id: string
  state: 'running' | 'stopping' | 'ready' | 'failed' | 'canceled' | 'expired'
  stage: string; created_at: string; expires_at: string
  elapsed_ms: number; stage_ms: number; bytes: number; kind: 'capture' | 'metrics'
  error?: string; error_kind?: string
}

export class PerformanceRequestError extends Error {
  readonly operation: string
  readonly requestID: string
  readonly elapsedMS: number
  readonly timeout: boolean
  constructor(operation: string, requestID: string, elapsedMS: number, cause: unknown) {
    super(cause instanceof Error ? cause.message : String(cause))
    this.operation = operation; this.requestID = requestID; this.elapsedMS = elapsedMS
    this.timeout = this.message === performanceTimeoutError
    if (cause instanceof Error && cause.name === 'AbortError') this.name = 'AbortError'
  }
}

export async function performanceOperation<T>(operation: string, run: (signal: AbortSignal, requestID: string) => Promise<T>, outer?: AbortSignal, timeoutMS = 10_000): Promise<T> {
  const requestID = performanceID()
  const start = performance.now()
  try { return await withPerformanceDeadline(signal => run(signal, requestID), outer, timeoutMS) }
  catch (error) { throw new PerformanceRequestError(operation, requestID, Math.round(performance.now() - start), error) }
}

export async function withPerformanceDeadline<T>(run: (signal: AbortSignal) => Promise<T>, outer?: AbortSignal, timeoutMs = 10_000): Promise<T> {
  const controller = new AbortController()
  let timedOut = false
  const cancel = () => controller.abort()
  let onAbort: () => void = () => {}
  const aborted = new Promise<never>((_, reject) => {
    onAbort = () => reject(timedOut ? new Error(performanceTimeoutError) : new DOMException('Aborted', 'AbortError'))
    controller.signal.addEventListener('abort', onAbort, { once: true })
  })
  const timer = timeoutMs > 0 ? setTimeout(() => { timedOut = true; controller.abort() }, timeoutMs) : undefined
  outer?.addEventListener('abort', cancel, { once: true })
  if (outer?.aborted) cancel()
  try {
    return await Promise.race([controller.signal.aborted ? aborted : run(controller.signal), aborted])
  } finally {
    clearTimeout(timer)
    outer?.removeEventListener('abort', cancel)
    controller.signal.removeEventListener('abort', onAbort)
  }
}

// A progressing slow download is allowed to finish. Only a stalled read times
// out; a failed download never starts another capture. Saved bundles are <=32MiB.
export async function readPerformanceBlob(response: Response, signal?: AbortSignal, idleTimeoutMS = 30_000): Promise<Blob> {
  const reader = response.body?.getReader()
  if (!reader) throw new Error('Empty diagnostic response')
  const limit = 32 * 1024 * 1024
  // Browsers decode Content-Encoding, while Content-Length describes wire
  // bytes. A reverse proxy may recompress the artifact; bound decoded bytes.
  const encoding = response.headers.get('Content-Encoding')
  const declared = encoding && encoding !== 'identity' ? 0 : Number(response.headers.get('Content-Length'))
  const chunks: BlobPart[] = []
  let bytes = 0
  try {
    if (declared > limit) throw new Error('Diagnostic exceeds 32 MiB')
    for (;;) {
      const { done, value } = await withPerformanceDeadline(async readSignal => {
        const cancel = () => { void reader.cancel().catch(() => {}) }
        readSignal.addEventListener('abort', cancel, { once: true })
        try { return await reader.read() } finally { readSignal.removeEventListener('abort', cancel) }
      }, signal, idleTimeoutMS)
      if (done) break
      bytes += value.byteLength
      if (bytes > limit) throw new Error('Diagnostic exceeds 32 MiB')
      chunks.push(value as BlobPart)
    }
    if (declared > 0 && bytes !== declared) throw new Error('Incomplete diagnostic download')
    return new Blob(chunks, { type: response.headers.get('Content-Type') ?? 'application/octet-stream' })
  } finally {
    void reader.cancel().catch(() => {})
    reader.releaseLock()
  }
}
