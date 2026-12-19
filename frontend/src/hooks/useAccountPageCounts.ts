import { useCallback, useEffect, useState } from 'react'
import { api } from '../api'
import type { AccountPageCounts, AccountPageStatsItem } from '../types'

interface PageCounts {
  key: string
  values?: Record<string, AccountPageCounts>
  fresh?: boolean
  unavailable?: boolean
}

function pageKey(ids: number[]) {
  return ids.slice().sort((a, b) => a - b).join(',')
}

// The initial display response normally includes these counters. If the
// server selected its per-account path, request just the missing breakdown.
// Live state updates can replace row objects every second, so key by membership.
export function useAccountPageCounts(ids: number[]) {
  const key = pageKey(ids)
  const [initial, setInitial] = useState<PageCounts>()
  const [poll, setPoll] = useState<{ source: PageCounts; result: PageCounts }>()

  const receive = useCallback((page: number[], stats?: Record<string, AccountPageStatsItem>, fresh = false) => {
    const values: Record<string, AccountPageCounts> = {}
    for (const id of page) {
      const entry = stats?.[id]?.request_counts
      if (!entry) {
        setInitial({ key: pageKey(page), fresh })
        return
      }
      values[id] = entry
    }
    setInitial({ key: pageKey(page), values })
  }, [])

  useEffect(() => {
    if (!key || initial?.key !== key) return
    const controller = new AbortController()
    const page = key.split(',').map(Number)
    let pending = false
    let force = initial.fresh ?? false
    const load = async () => {
      if (pending || document.hidden) return
      pending = true
      const fresh = force
      force = false
      try {
        const { stats } = await api.getAccountPageCounts(page, controller.signal, fresh)
        if (!controller.signal.aborted) setPoll({ source: initial, result: { key, values: stats } })
      } catch {
        if (!controller.signal.aborted) setPoll({ source: initial, result: { key, unavailable: true } })
      } finally {
        pending = false
      }
    }
    if (!initial.values) void load()
    const timer = window.setInterval(load, 45_000)
    const onVisibility = () => { if (!document.hidden) void load() }
    document.addEventListener('visibilitychange', onVisibility)
    return () => {
      controller.abort()
      document.removeEventListener('visibilitychange', onVisibility)
      window.clearInterval(timer)
    }
  }, [key, initial])
  const current = poll && poll.source === initial ? poll.result : initial
  return { counts: current?.key === key ? current : undefined, receive }
}
