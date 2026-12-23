import type { UsageLog } from '../types'

type CostFields = Pick<UsageLog,
  'status_code' | 'internal_reason' | 'account_billed' | 'user_billed' |
  'total_cost' | 'input_tokens' | 'output_tokens' | 'cached_tokens'
>

export function usageLogDisplayCost(log: CostFields): number | null {
  if (log.status_code === 499 || log.internal_reason?.trim()) return null
  const account = Number.isFinite(log.account_billed) ? log.account_billed : 0
  const amount = Number.isFinite(log.user_billed) ? log.user_billed : account
  if (amount > 0 || account > 0) return amount
  if (log.status_code >= 400) return null
  const hasUsage = log.total_cost > 0 || log.input_tokens > 0 || log.output_tokens > 0 || log.cached_tokens > 0
  return hasUsage ? 0 : null
}
