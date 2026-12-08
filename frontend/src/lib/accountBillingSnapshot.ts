interface BillingSnapshot {
  billed_5h?: number
  billed_7d?: number
  billed_5h_reset_at?: string
  billed_7d_reset_at?: string
  billed_5h_start_at?: string
  billed_7d_start_at?: string
}

interface BillingAccount extends BillingSnapshot {
  reset_5h_at?: string
  reset_7d_at?: string
  usage_window_7d_seconds?: number
}

type WindowKind = '5h' | '7d'

function boundary(account: BillingAccount, kind: WindowKind, now: number) {
  const end = Date.parse(account[`reset_${kind}_at`] ?? '')
  const duration = kind === '5h' ? 18000 : (account.usage_window_7d_seconds ?? 604800)
  return {
    end, duration,
    active: Number.isFinite(end) && Number.isFinite(duration) && duration > 0 && duration <= 32 * 86400 && end > now && end - duration * 1000 <= now,
  }
}

export function accountBillingWindowPending(account: BillingAccount, kind: WindowKind, now = Date.now()) {
  return !boundary(account, kind, now).active
}

// A new percentage/period must never inherit an old amount, including a late
// page-stats response arriving after a live account update.
export function currentAccountBillingValues(account: BillingAccount, stats?: BillingSnapshot, now = Date.now()): BillingSnapshot {
  const choose = (kind: WindowKind) => {
    const period = boundary(account, kind, now)
    if (period.active) {
      const tolerance = kind === '7d' ? 300000 : Math.min(period.duration / 4, 86400) * 1000
      for (const source of [account, stats]) {
        const amount = source?.[`billed_${kind}`]
        const reset = source?.[`billed_${kind}_reset_at`]
        const end = Date.parse(reset ?? '')
        const start = source?.[`billed_${kind}_start_at`]
        const startTime = Date.parse(start ?? '')
        if (typeof amount === 'number' && Number.isFinite(amount) && amount >= 0 && end > now && startTime <= now && Math.abs(end - startTime - period.duration * 1000) < 1 && Math.abs(end - period.end) <= tolerance) {
          return { amount, reset, start }
        }
      }
    }
    return { amount: undefined, reset: undefined, start: undefined }
  }
  const short = choose('5h'), long = choose('7d')
  return { billed_5h: short.amount, billed_5h_reset_at: short.reset, billed_5h_start_at: short.start, billed_7d: long.amount, billed_7d_reset_at: long.reset, billed_7d_start_at: long.start }
}

// One page-level expiry timer, not one interval per account.
export function nextAccountBillingExpiry(accounts: BillingAccount[], now = Date.now()): number | undefined {
  let next = Infinity
  for (const account of accounts) {
    for (const kind of ['5h', '7d'] as const) {
      const period = boundary(account, kind, now)
      if (period.active) next = Math.min(next, period.end)
    }
  }
  return Number.isFinite(next) ? next : undefined
}
