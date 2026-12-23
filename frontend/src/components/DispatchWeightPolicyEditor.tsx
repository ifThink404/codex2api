import { Plus, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui/button'
import { DraftNumberInput } from '@/components/ui/draft-number-input'
import { Select } from '@/components/ui/select'
import type { DispatchUsageRule, DispatchWeightPolicy } from '../types'

export const DEFAULT_DISPATCH_WEIGHT_POLICY: DispatchWeightPolicy = {
  min_weight: 10,
  plan_bias: 50,
  usage_rules: [{ window: '7d', threshold: 90, multiplier: 0.3 }],
}

const MAX_RULES = 8

interface Props {
  value?: DispatchWeightPolicy
  active: boolean
  /** Resolves true when the policy was saved. */
  onSave: (policy: DispatchWeightPolicy) => Promise<boolean>
}

function samePolicy(a: DispatchWeightPolicy, b: DispatchWeightPolicy) {
  return JSON.stringify(a) === JSON.stringify(b)
}

/**
 * Tunables of the weighted scheduler mode. Edits stay in a draft until saved,
 * so a half-typed rule table never reaches the scheduler.
 */
export default function DispatchWeightPolicyEditor({ value, active, onSave }: Props) {
  const { t } = useTranslation()
  const saved: DispatchWeightPolicy = {
    ...DEFAULT_DISPATCH_WEIGHT_POLICY,
    ...value,
    usage_rules: value?.usage_rules ?? DEFAULT_DISPATCH_WEIGHT_POLICY.usage_rules,
  }
  const [draft, setDraft] = useState<DispatchWeightPolicy | null>(null)
  const [saving, setSaving] = useState(false)
  const policy = draft ?? saved
  const dirty = draft !== null && !samePolicy(draft, saved)

  const update = (patch: Partial<DispatchWeightPolicy>) => setDraft({ ...policy, ...patch })
  const updateRule = (index: number, patch: Partial<DispatchUsageRule>) =>
    update({ usage_rules: policy.usage_rules.map((rule, i) => (i === index ? { ...rule, ...patch } : rule)) })
  const windowOptions = [
    { label: t('settings.dispatchWeight.window5h'), value: '5h' },
    { label: t('settings.dispatchWeight.window7d'), value: '7d' },
  ]

  const save = async () => {
    setSaving(true)
    try {
      if (await onSave(policy)) setDraft(null)
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="space-y-3 rounded-lg border border-border/60 bg-background/60 p-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="text-xs font-semibold">{t('settings.dispatchWeight.title')}</div>
          <p className="mt-0.5 text-[11px] leading-relaxed text-muted-foreground sm:text-xs">
            {active ? t('settings.dispatchWeight.descActive') : t('settings.dispatchWeight.descInactive')}
          </p>
        </div>
      </div>

      <div className="grid gap-3 sm:grid-cols-2">
        <label className="space-y-1">
          <span className="text-xs font-medium">{t('settings.dispatchWeight.minWeight')}</span>
          <DraftNumberInput
            value={policy.min_weight}
            min={1}
            max={1000}
            integer={false}
            onValueChange={(min_weight) => update({ min_weight })}
          />
          <span className="block text-[11px] text-muted-foreground">{t('settings.dispatchWeight.minWeightDesc')}</span>
        </label>
        <label className="space-y-1">
          <span className="text-xs font-medium">{t('settings.dispatchWeight.planBias')}</span>
          <DraftNumberInput
            value={policy.plan_bias}
            min={-10000}
            max={10000}
            onValueChange={(plan_bias) => update({ plan_bias })}
          />
          <span className="block text-[11px] text-muted-foreground">{t('settings.dispatchWeight.planBiasDesc')}</span>
        </label>
      </div>

      <div className="space-y-2">
        <div className="text-xs font-medium">{t('settings.dispatchWeight.rules')}</div>
        <p className="text-[11px] leading-relaxed text-muted-foreground">{t('settings.dispatchWeight.rulesDesc')}</p>
        {policy.usage_rules.length === 0 && (
          <div className="rounded-md border border-dashed border-border/70 px-3 py-2 text-xs text-muted-foreground">
            {t('settings.dispatchWeight.noRules')}
          </div>
        )}
        {policy.usage_rules.map((rule, index) => (
          <div key={index} className="grid grid-cols-[minmax(0,1fr)_minmax(0,1fr)_minmax(0,1fr)_auto] items-end gap-2">
            <label className="space-y-1">
              <span className="text-[11px] text-muted-foreground">{t('settings.dispatchWeight.window')}</span>
              <Select compact value={rule.window} options={windowOptions} onValueChange={(window) => updateRule(index, { window: window as DispatchUsageRule['window'] })} />
            </label>
            <label className="space-y-1">
              <span className="text-[11px] text-muted-foreground">{t('settings.dispatchWeight.threshold')}</span>
              <DraftNumberInput value={rule.threshold} min={0} max={100} integer={false} onValueChange={(threshold) => updateRule(index, { threshold })} />
            </label>
            <label className="space-y-1">
              <span className="text-[11px] text-muted-foreground">{t('settings.dispatchWeight.multiplier')}</span>
              <DraftNumberInput value={rule.multiplier} min={0} max={10} integer={false} onValueChange={(multiplier) => updateRule(index, { multiplier })} />
            </label>
            <Button
              type="button"
              variant="ghost"
              size="icon"
              aria-label={t('settings.dispatchWeight.removeRule')}
              onClick={() => update({ usage_rules: policy.usage_rules.filter((_, i) => i !== index) })}
            >
              <Trash2 className="size-3.5" />
            </Button>
          </div>
        ))}
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={policy.usage_rules.length >= MAX_RULES}
          onClick={() => update({ usage_rules: [...policy.usage_rules, { window: '7d', threshold: 80, multiplier: 0.5 }] })}
        >
          <Plus className="size-3.5" />
          {t('settings.dispatchWeight.addRule')}
        </Button>
      </div>

      <div className="flex flex-wrap justify-end gap-2 border-t border-border/50 pt-3">
        <Button type="button" variant="ghost" size="sm" disabled={!dirty || saving} onClick={() => setDraft(null)}>
          {t('settings.dispatchWeight.discard')}
        </Button>
        <Button type="button" variant="ghost" size="sm" disabled={saving} onClick={() => setDraft({ ...DEFAULT_DISPATCH_WEIGHT_POLICY })}>
          {t('settings.dispatchWeight.reset')}
        </Button>
        <Button type="button" size="sm" disabled={!dirty || saving} onClick={() => void save()}>
          {t('settings.dispatchWeight.save')}
        </Button>
      </div>
    </div>
  )
}
