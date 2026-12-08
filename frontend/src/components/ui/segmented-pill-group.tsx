import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'

export function SegmentedPillGroup<T extends string>({
  value,
  onChange,
  options,
  disabled = false,
  className,
  label,
}: {
  value: T
  onChange: (value: T) => void
  options: Array<{ label: string; value: T; icon?: ReactNode }>
  disabled?: boolean
  className?: string
  label?: string
}) {
  const activeIndex = options.findIndex((opt) => opt.value === value)
  const count = options.length

  return (
    <div
      role="group"
      aria-label={label}
      className={cn(
        'relative flex items-center rounded-xl border border-border/70 bg-muted/35 p-1 shadow-2xs select-none',
        className,
      )}
    >
      {/* 平滑滑块背景 indicator */}
      {activeIndex >= 0 && count > 0 ? (
        <div
          className="absolute inset-y-1 rounded-lg bg-background shadow-xs ring-1 ring-border/60 transition-all duration-200 ease-[cubic-bezier(0.16,1,0.3,1)]"
          style={{
            width: `calc((100% - 0.5rem) / ${count})`,
            left: `calc(0.25rem + ${activeIndex} * ((100% - 0.5rem) / ${count}))`,
          }}
        />
      ) : null}

      {/* 选项按钮 */}
      <div className="relative z-10 flex w-full items-center">
        {options.map((opt) => {
          const active = opt.value === value
          return (
            <button
              key={opt.value}
              type="button"
              disabled={disabled}
              aria-pressed={active}
              onClick={() => onChange(opt.value)}
              className={cn(
                'flex flex-1 items-center justify-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-semibold transition-colors duration-200 active:scale-98',
                active
                  ? 'text-foreground font-bold'
                  : 'text-muted-foreground hover:text-foreground',
                disabled && 'opacity-50 cursor-not-allowed',
              )}
            >
              {opt.icon ? <span className="[&_svg]:size-3.5">{opt.icon}</span> : null}
              <span className="whitespace-nowrap">{opt.label}</span>
            </button>
          )
        })}
      </div>
    </div>
  )
}
