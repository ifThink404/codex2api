import type { ReactNode } from 'react'
import { Info } from 'lucide-react'
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from './ui/tooltip'

export default function PerformanceHelp({ label, children }: { label: string; children: ReactNode }) {
  return <TooltipProvider delayDuration={150}><Tooltip>
    <TooltipTrigger asChild>
      <button type="button" aria-label={label} className="inline-flex size-6 shrink-0 items-center justify-center rounded-md text-muted-foreground/70 hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
        <Info className="size-3.5" />
      </button>
    </TooltipTrigger>
    <TooltipContent side="top" sideOffset={5} className="max-w-[min(22rem,calc(100vw-2rem))] space-y-2 text-xs leading-relaxed">{children}</TooltipContent>
  </Tooltip></TooltipProvider>
}
