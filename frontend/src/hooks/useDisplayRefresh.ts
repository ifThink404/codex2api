import { useEffect } from 'react'

type DisplayState = 'refreshing' | 'stale' | 'unavailable'

// A cold aggregate may finish just after the first follow-up. Recheck only
// while the server reports partial data, within the 12s aggregate budget.
// The normal page poll and tab changes must never create overlapping reads.
export function useDisplayRefresh(
  state: DisplayState | undefined,
  pending: { readonly current: unknown },
  reload: () => Promise<unknown>,
) {
  useEffect(() => {
    if (!state) return
    const delays = state === 'refreshing' ? [1300, 1800, 3000, 4200]
      : state === 'stale' ? [1800, 3200]
      : [16_000]
    let stopped = false
    let inFlight = false
    let index = 0
    let timer: number | undefined

    function schedule() {
      if (stopped || document.hidden || index >= delays.length) return
      timer = window.setTimeout(check, delays[index])
    }
    async function check() {
      if (stopped || document.hidden || inFlight || index >= delays.length) return
      inFlight = true
      index++
      try {
        if (!pending.current) await reload()
      } finally {
        inFlight = false
        schedule()
      }
    }
    function resume() {
      window.clearTimeout(timer)
      if (!document.hidden) void check()
    }
    schedule()
    document.addEventListener('visibilitychange', resume)
    return () => {
      stopped = true
      window.clearTimeout(timer)
      document.removeEventListener('visibilitychange', resume)
    }
  }, [state, pending, reload])
}
