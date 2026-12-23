export interface CacheSamples {
  requests: number
  hits: number
  input_tokens: number
  read_tokens: number
  unreported?: number
}

export function cacheSampleRates(sample?: CacheSamples | null) {
  const unknown = { requests: '—', tokens: '—' }
  if (!sample) return unknown
  const { requests, hits, input_tokens: input, read_tokens: read } = sample
  if (
    ![requests, hits, input, read].every(Number.isSafeInteger) ||
    requests <= 0 || hits < 0 || hits > requests ||
    input <= 0 || read < 0 || read > input ||
    (hits === 0) !== (read === 0)
  ) return unknown
  return {
    requests: `${((100 * hits) / requests).toFixed(1)}%`,
    tokens: `${((100 * read) / input).toFixed(1)}%`,
  }
}

// An absent sample aggregate is different from an empty measurement set.
export function unreportedCacheReads(sample?: CacheSamples | null): number | null {
  const value = sample?.unreported
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null
}
