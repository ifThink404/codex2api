import { useTranslation } from 'react-i18next'
import { DraftNumberInput } from '@/components/ui/draft-number-input'
import { SegmentedPillGroup } from '@/components/ui/segmented-pill-group'
import type { SystemSettings } from '../types'

type QuotaDrainPatch = Pick<
  SystemSettings,
  'quota_drain_7d_threshold' | 'quota_drain_step' | 'quota_drain_priority' | 'quota_drain_idle_escape_seconds'
>

interface Props {
  threshold: number
  step: number
  priority: number
  idleEscapeSeconds: number
  onChange: (patch: Partial<QuotaDrainPatch>) => void
  onCommit: (patch: Partial<QuotaDrainPatch>) => void
}

/**
 * 7d quota drain: once 7d usage reaches the threshold, an account's scheduler
 * priority drops so that it leaves its tier for fresh peers.
 */
export default function QuotaDrainSettings({ threshold, step, priority, idleEscapeSeconds, onChange, onCommit }: Props) {
  const { t } = useTranslation()
  const enabled = threshold > 0
  const mode = step > 0 ? 'step' : 'target'
  const field = (label: string, hint: string, input: React.ReactNode) => (
    <label className="space-y-1">
      <span className="text-xs font-medium">{label}</span>
      {input}
      <span className="block text-[11px] leading-relaxed text-muted-foreground">{hint}</span>
    </label>
  )

  return (
    <div className="space-y-3 rounded-lg border border-border/60 bg-background/60 p-3">
      <div>
        <div className="text-xs font-semibold">{t('settings.quotaDrain.title')}</div>
        <p className="mt-0.5 text-[11px] leading-relaxed text-muted-foreground sm:text-xs">
          {enabled ? t('settings.quotaDrain.descOn', { threshold }) : t('settings.quotaDrain.descOff')}
        </p>
      </div>

      <div className="grid gap-3 sm:grid-cols-2">
        {field(
          t('settings.quotaDrain.threshold'),
          t('settings.quotaDrain.thresholdHint'),
          <DraftNumberInput
            value={threshold}
            min={0}
            max={99.9}
            integer={false}
            onValueChange={(value) => onChange({ quota_drain_7d_threshold: value })}
            onValueCommit={(value) => onCommit({ quota_drain_7d_threshold: value })}
          />,
        )}
        {field(
          t('settings.quotaDrain.idleEscape'),
          t('settings.quotaDrain.idleEscapeHint'),
          <DraftNumberInput
            value={idleEscapeSeconds}
            min={0}
            max={3600}
            onValueChange={(value) => onChange({ quota_drain_idle_escape_seconds: value })}
            onValueCommit={(value) => onCommit({ quota_drain_idle_escape_seconds: value })}
          />,
        )}
      </div>

      <div className="space-y-1">
        <span className="text-xs font-medium">{t('settings.quotaDrain.mode')}</span>
        <SegmentedPillGroup
          value={mode}
          onChange={(value) => onCommit({ quota_drain_step: value === 'step' ? Math.max(step, 1) : 0 })}
          options={[
            { label: t('settings.quotaDrain.modeStep'), value: 'step' },
            { label: t('settings.quotaDrain.modeTarget'), value: 'target' },
          ]}
        />
      </div>

      {mode === 'step'
        ? field(
            t('settings.quotaDrain.step'),
            t('settings.quotaDrain.stepHint'),
            <DraftNumberInput
              value={step}
              min={1}
              max={10}
              onValueChange={(value) => onChange({ quota_drain_step: value })}
              onValueCommit={(value) => onCommit({ quota_drain_step: value })}
            />,
          )
        : field(
            t('settings.quotaDrain.priority'),
            t('settings.quotaDrain.priorityHint'),
            <DraftNumberInput
              value={priority}
              min={-100}
              max={100}
              onValueChange={(value) => onChange({ quota_drain_priority: value })}
              onValueCommit={(value) => onCommit({ quota_drain_priority: value })}
            />,
          )}
    </div>
  )
}
