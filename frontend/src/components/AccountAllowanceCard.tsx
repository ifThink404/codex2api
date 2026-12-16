import { useCallback, useEffect, useRef, useState } from 'react'
import { Clock3, Gauge, RefreshCw, Settings2, Trash2, Wallet } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { api } from '../api'
import type { AccountAllowanceResponse } from '../types'
import { getErrorMessage } from '../utils/error'
import { Button } from './ui/button'
import { Input } from './ui/input'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from './ui/dialog'

const dollars = (value: number | null | undefined) => value == null ? '—' : new Intl.NumberFormat(undefined, {
  style: 'currency', currency: 'USD', maximumFractionDigits: 2,
}).format(value)

export default function AccountAllowanceCard() {
  const { t } = useTranslation()
  const [data, setData] = useState<AccountAllowanceResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [settingsOpen, setSettingsOpen] = useState(false)
  const [seeds, setSeeds] = useState<Record<string, string>>({})
  const [saving, setSaving] = useState(false)
  const [settingsError, setSettingsError] = useState('')
  const [clearPlan, setClearPlan] = useState<string | null>(null)
  const abortRef = useRef<AbortController | null>(null)

  const load = useCallback(async (silent = false) => {
    abortRef.current?.abort()
    const controller = new AbortController()
    abortRef.current = controller
    if (!silent) setLoading(true)
    try {
      const response = await api.getAccountAllowance(controller.signal)
      if (controller.signal.aborted) return
      if (!response?.total || !Number.isFinite(response.burn_window_hours)) {
        setError(t('common.loadFailed'))
        return
      }
      setData({
        ...response,
        plans: Array.isArray(response.plans) ? response.plans : [],
        recent: Array.isArray(response.recent) ? response.recent : [],
      })
      setError('')
    } catch (err) {
      if (!controller.signal.aborted) setError(getErrorMessage(err))
    } finally {
      if (!controller.signal.aborted) setLoading(false)
    }
  }, [t])

  useEffect(() => {
    void load()
    const timer = window.setInterval(() => { if (!document.hidden) void load(true) }, 30_000)
    return () => { window.clearInterval(timer); abortRef.current?.abort() }
  }, [load])

  const openSettings = () => {
    const values: Record<string, string> = { free: '', plus: '', pro: '', pro_lite: '', team: '' }
    for (const plan of data?.plans ?? []) values[plan.plan_type] = plan.seed_usd == null ? '' : String(plan.seed_usd)
    setSeeds(values)
    setSettingsError('')
    setSettingsOpen(true)
  }

  const save = async () => {
    const values: Record<string, number | null> = {}
    for (const [plan, raw] of Object.entries(seeds)) {
      const amount = raw.trim() === '' ? null : Number(raw)
      if (amount !== null && (!Number.isFinite(amount) || amount <= 0 || amount > 1e9)) {
        setSettingsError(t('allowance.invalidSeed'))
        return
      }
      values[plan] = amount
    }
    setSaving(true); setSettingsError('')
    try {
      await api.setAccountAllowanceSeeds(values)
      setSettingsOpen(false)
      await load()
    } catch (err) { setSettingsError(getErrorMessage(err)) }
    finally { setSaving(false) }
  }

  const clear = async () => {
    if (!clearPlan) return
    setSaving(true); setSettingsError('')
    try {
      await api.clearAccountAllowancePlan(clearPlan)
      setClearPlan(null)
      await load()
    } catch (err) { setSettingsError(getErrorMessage(err)) }
    finally { setSaving(false) }
  }

  const total = data?.total
  return <section className="mb-4 min-w-0 rounded-2xl border border-border bg-card p-4 shadow-sm sm:p-5" aria-label={t('allowance.title')}>
    <div className="flex flex-wrap items-start justify-between gap-3">
      <div>
        <h2 className="flex items-center gap-2 text-base font-semibold"><Wallet className="size-4 text-primary" />{t('allowance.title')}</h2>
        <p className="mt-1 text-xs leading-relaxed text-muted-foreground">{t('allowance.scope')}</p>
      </div>
      <div className="flex items-center gap-2">
        <Button size="sm" variant="outline" disabled={loading || saving} onClick={() => void load()} aria-label={t('common.refresh')}><RefreshCw className={`size-3.5 ${loading ? 'animate-spin' : ''}`} /></Button>
        <Button size="sm" variant="outline" onClick={openSettings} disabled={!data || saving}><Settings2 className="size-3.5" />{t('allowance.seedSettings')}</Button>
      </div>
    </div>
    {error && <p role="alert" className="mt-3 text-sm text-destructive">{error}</p>}
    {!data ? <div className="py-8 text-center text-sm text-muted-foreground" role="status">{loading ? t('common.loading') : t('common.noData')}</div> : <>
      <div className="mt-4 grid gap-3 sm:grid-cols-3">
        <div className="rounded-xl border border-primary/20 bg-primary/5 p-4">
          <div className="text-xs font-medium text-muted-foreground">{t(total!.incomplete_accounts ? 'allowance.knownBalance' : 'allowance.balance')}</div>
          <div className="mt-2 text-3xl font-semibold tabular-nums tracking-tight text-primary">{dollars(total!.total_usd)}</div>
          <div className="mt-2 text-xs text-muted-foreground">{t('allowance.accountCount', { count: total!.accounts })}</div>
        </div>
        <div className="rounded-xl border border-border p-4">
          <div className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground"><Gauge className="size-3.5" />{t('allowance.burn')}</div>
          <div className="mt-2 text-2xl font-semibold tabular-nums">{dollars(total!.burn_usd_per_hour)}<span className="ml-1 text-sm font-normal text-muted-foreground">/h</span></div>
          <p className="mt-2 text-xs text-muted-foreground">{t('allowance.burnHint')}</p>
        </div>
        <div className="rounded-xl border border-border p-4">
          <div className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground"><Clock3 className="size-3.5" />{t('allowance.runway')}</div>
          <div className="mt-2 text-2xl font-semibold tabular-nums">{total!.runway_hours == null ? '—' : t('allowance.hours', { hours: total!.runway_hours.toLocaleString(undefined, { maximumFractionDigits: 1 }) })}</div>
          <p className="mt-2 text-xs text-muted-foreground">{t('allowance.runwayBasis', { hours: data.burn_window_hours.toLocaleString(undefined, { maximumFractionDigits: 1 }), rate: dollars(total!.average_burn_usd_per_hour) })}</p>
          <p className="mt-1 text-xs text-muted-foreground">{t('allowance.runwayHint')}</p>
        </div>
      </div>
      <div className="mt-3 flex flex-wrap gap-x-6 gap-y-1 text-xs text-muted-foreground">
        <span>{t('allowance.quotaBalance')} <strong className="font-medium text-foreground">{dollars(total!.quota_usd)}</strong></span>
        <span>{t('allowance.cardsBalance')} <strong className="font-medium text-foreground">{dollars(total!.cards_usd)}</strong></span>
        <span>{t('allowance.creditsBalance')} <strong className="font-medium text-foreground">{dollars(total!.credits_usd)}</strong></span>
      </div>
      {total!.incomplete_accounts > 0 && <p className="mt-3 rounded-lg bg-amber-500/10 px-3 py-2 text-xs leading-relaxed text-amber-700 dark:text-amber-300">{t('allowance.incomplete', {
        count: total!.incomplete_accounts, plan: total!.missing_plan, quota: total!.unknown_quota, cards: total!.unknown_cards, credits: total!.unknown_credits,
      })}</p>}
      <div className="relative mt-4 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-border text-muted-foreground"><tr>
            <th className="px-2 py-2 font-medium">{t('allowance.plan')}</th>
            <th className="px-2 py-2 font-medium">{t('allowance.average')}</th>
            <th className="px-2 py-2 font-medium">{t('allowance.samples')}</th>
            <th className="px-2 py-2 font-medium">{t('allowance.balance')}</th>
            <th className="px-2 py-2 font-medium">{t('allowance.burn')}</th>
            <th className="px-2 py-2 font-medium"><span className="sr-only">{t('allowance.clear')}</span></th>
          </tr></thead>
          <tbody>{data.plans.map(plan => <tr key={plan.plan_type} className="border-b border-border/60 last:border-0">
            <td className="px-2 py-3 font-medium"><span className="rounded-md bg-muted px-2 py-1">{plan.plan_type}</span><span className="ml-2 whitespace-nowrap text-muted-foreground">{t('allowance.accountCount', { count: plan.accounts })}</span></td>
            <td className="whitespace-nowrap px-2 py-3 font-semibold tabular-nums">{plan.average_usd == null ? <span className="font-normal text-muted-foreground">{t('allowance.noSamples')}</span> : dollars(plan.average_usd)}</td>
            <td className="whitespace-nowrap px-2 py-3 text-muted-foreground">{t('allowance.sampleCount', { measured: plan.measured_samples, seed: plan.seed_usd == null ? 0 : 1 })}</td>
            <td className="whitespace-nowrap px-2 py-3 tabular-nums">{dollars(plan.total_usd)}{plan.incomplete_accounts > 0 && <span className="ml-1 text-muted-foreground">*</span>}</td>
            <td className="whitespace-nowrap px-2 py-3 tabular-nums">{dollars(plan.burn_usd_per_hour)}/h</td>
            <td className="px-2 py-3 text-right"><Button size="sm" variant="ghost" disabled={plan.sample_count === 0 || saving} aria-label={t('allowance.clearPlan', { plan: plan.plan_type })} onClick={() => { setSettingsError(''); setClearPlan(plan.plan_type) }}><Trash2 className="size-3.5" />{t('allowance.clear')}</Button></td>
          </tr>)}</tbody>
        </table>
        {data.plans.length === 0 && <p className="py-4 text-center text-sm text-muted-foreground">{t('allowance.empty')}</p>}
      </div>
      <p className="mt-3 text-xs leading-relaxed text-muted-foreground">{t('allowance.formula')}</p>
      {data.recent.length > 0 && <details className="mt-3 text-xs text-muted-foreground">
        <summary className="cursor-pointer py-1">{t('allowance.history')}</summary>
        <div className="mt-2 max-h-48 overflow-auto rounded-lg bg-muted/40 px-3">
          {data.recent.map(sample => <div key={`${sample.account_id}:${sample.reset_at}`} className="flex flex-wrap justify-between gap-2 border-b border-border/50 py-2 last:border-0">
            <span>#{sample.account_id} · {sample.plan_type} · {new Date(sample.exhausted_at * 1000).toLocaleString()}</span><strong className="text-foreground">{dollars(sample.amount_usd)}</strong>
          </div>)}
        </div>
      </details>}
    </>}
    <Dialog open={settingsOpen} onOpenChange={value => { if (!saving) setSettingsOpen(value) }}>
      <DialogContent className="max-w-lg">
        <DialogHeader><DialogTitle>{t('allowance.seedSettings')}</DialogTitle><DialogDescription>{t('allowance.seedDescription')}</DialogDescription></DialogHeader>
        <div className="max-h-[50vh] space-y-3 overflow-auto py-2">{Object.entries(seeds).map(([plan, value]) => <label key={plan} className="grid grid-cols-[7rem_1fr] items-center gap-3 text-sm">
          <span className="break-all font-medium">{plan}</span><Input type="number" min="0.01" max="1000000000" step="any" placeholder={t('allowance.seedPlaceholder')} value={value} disabled={saving} onChange={event => { setSettingsError(''); setSeeds(current => ({ ...current, [plan]: event.target.value })) }} />
        </label>)}</div>
        {settingsError && <p className="text-sm text-destructive" role="alert">{settingsError}</p>}
        <DialogFooter><Button variant="outline" disabled={saving} onClick={() => setSettingsOpen(false)}>{t('common.cancel')}</Button><Button disabled={saving} onClick={() => void save()}>{saving ? t('common.loading') : t('common.save')}</Button></DialogFooter>
      </DialogContent>
    </Dialog>
    <Dialog open={clearPlan !== null} onOpenChange={value => { if (!value && !saving) setClearPlan(null) }}>
      <DialogContent className="max-w-md">
        <DialogHeader><DialogTitle>{t('allowance.clearPlan', { plan: clearPlan })}</DialogTitle><DialogDescription>{t('allowance.clearDescription')}</DialogDescription></DialogHeader>
        {settingsError && <p className="text-sm text-destructive" role="alert">{settingsError}</p>}
        <DialogFooter><Button variant="outline" disabled={saving} onClick={() => setClearPlan(null)}>{t('common.cancel')}</Button><Button variant="destructive" disabled={saving} onClick={() => void clear()}>{saving ? t('common.loading') : t('allowance.clear')}</Button></DialogFooter>
      </DialogContent>
    </Dialog>
  </section>
}
