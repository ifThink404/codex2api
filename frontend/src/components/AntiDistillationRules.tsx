import { ChevronDown } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import type { AntiDistillationPatch, AntiDistillationRule, AntiDistillationRuleMode } from '../api'
import { Select } from './ui/select'
import { DraftNumberInput } from './ui/draft-number-input'

const modes: AntiDistillationRuleMode[] = ['off', 'observe', 'assist', 'request', 'quarantine']
const profile = [
  'stateless_burst_scraping', 'zero_cache_scraping_profile', 'high_output_input_asymmetry',
  'script_sdk_ua', 'max_effort_stateless', 'distillation_prompt_marker',
]
const ordered = [
  ...profile, 'parallel_duplicate_rollout', 'high_output_cot_harvesting', 'multi_sample_n',
  'logprobs_harvesting', 'known_harvester_ua', 'template_cot_scraping', 'stateless_ua_profile_scraping',
]

export default function AntiDistillationRules({ rules, onSave }: {
  rules: Record<string, AntiDistillationRule>
  onSave: (patch: AntiDistillationPatch) => Promise<void>
}) {
  const { t } = useTranslation()
  const label = (name: string) => t(`settings.distillationRules.${name}`)
  // Never use a stale copy of another control when a blur and a change queue together.
  const save = (id: string, patch: Partial<AntiDistillationRule>) => {
    void onSave({ base_rules: { [id]: patch } }).catch(() => {}) // Parent displays the error.
  }
  const ids = [...ordered.filter(id => rules[id]), ...Object.keys(rules).filter(id => !ordered.includes(id))]
  const options = modes.map(value => ({ value, label: label(`modes.${value}`) }))
  const acting = ids.filter(id => ['request', 'quarantine'].includes(rules[id].mode)).length
  if (!ids.length) return null
  return (
    <details className="group col-span-full min-w-0 rounded-lg border border-border/60 bg-background/60">
      <summary className="flex cursor-pointer list-none items-center justify-between gap-3 rounded-lg p-3 focus-visible:outline-2 focus-visible:outline-ring">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-semibold">{label('title')}</span>
            <span className="rounded-md bg-muted px-1.5 py-0.5 text-[11px] tabular-nums text-muted-foreground">
              {t('settings.distillationRules.active', { count: acting, total: ids.length })}
            </span>
          </div>
          <p className="mt-1 text-[11px] leading-relaxed text-muted-foreground sm:text-xs">{label('summary')}</p>
        </div>
        <ChevronDown className="size-4 shrink-0 text-muted-foreground transition-transform group-open:rotate-180" aria-hidden />
      </summary>
      <div className="space-y-3 px-3 pb-3">
        <dl className="grid gap-x-4 gap-y-1.5 rounded-md bg-muted/50 p-2.5 text-[11px] leading-relaxed sm:grid-cols-2 sm:text-xs">
          {modes.slice(1).map(mode => <div key={mode}>
            <dt className="inline font-medium">{label(`modes.${mode}`)}</dt>{' '}
            <dd className="inline text-muted-foreground">{label(`notes.${mode}`)}</dd>
          </div>)}
        </dl>
        {[
          { title: 'profile', ids: ids.filter(id => profile.includes(id)) },
          { title: 'evidence', ids: ids.filter(id => !profile.includes(id)) },
        ].map(group => group.ids.length > 0 && <section key={group.title} className="overflow-hidden rounded-md border border-border/70 text-xs">
          <div className="grid grid-cols-[minmax(0,1fr)_minmax(7rem,12rem)_4rem] items-center gap-2 bg-muted/50 px-2.5 py-2 font-medium">
            <h4>{label(group.title)}</h4>
            <span className="text-muted-foreground">{label('action')}</span>
            <span className="text-center text-muted-foreground">{label('weight')}</span>
          </div>
          {group.ids.map(id => {
            const rule = rules[id]
            const name = t(`settings.antiDistillationSignalNames.${id}`, { defaultValue: id })
            return <div key={id} className="grid grid-cols-[minmax(0,1fr)_minmax(7rem,12rem)_4rem] items-center gap-2 border-t border-border/50 px-2.5 py-1.5">
              <span className={rule.mode === 'off' ? 'break-words text-muted-foreground' : 'break-words'}>{name}</span>
              <Select compact ariaLabel={`${name} · ${label('action')}`} value={rule.mode} options={options}
                triggerClassName="text-xs"
                onValueChange={mode => { if (mode !== rule.mode) save(id, { mode: mode as AntiDistillationRuleMode }) }} />
              <DraftNumberInput aria-label={`${name} · ${label('weight')}`} className="h-8 min-w-0 px-1 text-center text-xs tabular-nums"
                min={1} max={200} value={rule.weight} disabled={rule.mode === 'off'} onValueChange={() => {}}
                onValueCommit={value => { if (value !== rule.weight) save(id, { weight: value }) }} />
            </div>
          })}
        </section>)}
        <p className="text-[11px] leading-relaxed text-muted-foreground sm:text-xs">{label('limits')}</p>
      </div>
    </details>
  )
}
