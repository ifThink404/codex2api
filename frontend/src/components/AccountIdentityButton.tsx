import { ChevronRight } from 'lucide-react'
import type { AccountRow } from '../types'
import { cn } from '../lib/utils'

export default function AccountIdentityButton({ account, label, title, className, expanded, onToggleAgents, onOpenDetail }: {
  account: AccountRow
  label: string
  title: string
  className?: string
  expanded: boolean
  onToggleAgents: () => void
  onOpenDetail: () => void
}) {
  const expansionLabel = `${expanded ? '收起' : '展开'} ${label} 的 SIWC 智能体`
  return <button
    type="button"
    className={cn('inline-flex max-w-full min-w-0 items-start gap-1.5 text-left font-medium text-foreground transition-colors hover:text-primary', className)}
    title={account.siwc ? expansionLabel : title}
    aria-label={account.siwc ? expansionLabel : undefined}
    aria-expanded={account.siwc ? expanded : undefined}
    aria-controls={account.siwc ? `siwc-agents-${account.id}` : undefined}
    onClick={(event) => {
      event.stopPropagation()
      if (account.siwc) onToggleAgents()
      else onOpenDetail()
    }}
  >
    {account.siwc && <ChevronRight aria-hidden="true" className={cn('mt-0.5 size-4 shrink-0 transition-transform', expanded && 'rotate-90')} />}
    <span className="min-w-0 break-all">{label}</span>
    {account.siwc && <span className="shrink-0 rounded bg-primary/10 px-1.5 py-0.5 text-[10px] leading-4 text-primary" title={`可调度 ${account.siwc_agent_available ?? 0} / ${account.siwc_agent_count ?? 1} 个智能体`}>
      {account.siwc_agent_count ?? 1}
    </span>}
  </button>
}
