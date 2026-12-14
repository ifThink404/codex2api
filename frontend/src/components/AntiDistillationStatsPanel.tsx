import AntiDistillationReview from './AntiDistillationReview'
import ScoreDetails, { PipelineDetails } from './AntiDistillationScoreDetails'
import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { RefreshCw, RotateCcw, ShieldAlert, Unlock } from 'lucide-react'
import {
  api, type AntiDistillationActorSummary, type AntiDistillationKeyAggregate,
  type AntiDistillationQuarantinedActor, type AntiDistillationQuarantinedPrompt,
  type AntiDistillationStatsSnapshot, type AntiDistillationScope, type PipelineCandidate,
} from '../api'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { getErrorMessage } from '../utils/error'
import { formatBeijingTime } from '../utils/time'

type Scope = AntiDistillationScope
type StatsAction = 'release' | 'reset'
const eventActionLabels: Record<string, string> = {
  monitor: 'settings.antiDistillationModeMonitor',
  block: 'settings.antiDistillationModeBlock',
}

const scopeLabels: Record<Scope, string> = {
  actor: 'settings.antiDistillationActorScope',
  prompt: 'settings.antiDistillationPromptScope',
  stateless: 'settings.antiDistillationStatelessScope',
  template: 'settings.antiDistillationTemplateScope',
  pipeline: 'settings.antiDistillationPipelineScope',
}

function ScopeBadge({ scope }: { scope: Scope }) {
  const { t } = useTranslation()
  return <Badge variant="outline">{t(scopeLabels[scope] ?? 'settings.antiDistillationPromptScope')}</Badge>
}

function PromptHash({ hash }: { hash: string }) {
  const { t } = useTranslation()
  return <span className="font-mono" title={hash}>{t('settings.antiDistillationHash')} {hash.slice(0, 12)}</span>
}

function ActorLabel({ actor }: { actor: Pick<AntiDistillationQuarantinedActor, 'actor_key' | 'api_key_name' | 'client_ip' | 'user_agent'> }) {
  return (
    <span className="min-w-0 break-all font-mono" title={[actor.actor_key, actor.client_ip, actor.user_agent].filter(Boolean).join(' · ')}>
      {actor.api_key_name && <span className="mr-1.5 font-semibold">{actor.api_key_name}</span>}{actor.actor_key}
    </span>
  )
}

function SummaryCard({ label, value, children }: { label: string; value: string; children?: ReactNode }) {
  return (
    <div className="min-w-0 rounded-md border border-border/60 bg-background/80 px-2.5 py-2">
      <dt className="text-[11px] text-muted-foreground">{label}</dt>
      <dd className="text-base font-semibold tabular-nums">{value}</dd>
      {children && <dd className="text-[11px] text-muted-foreground">{children}</dd>}
    </div>
  )
}

function StatsList<T>({ title, items, children }: { title: string; items: T[]; children: (rows: T[]) => ReactNode }) {
  const { t } = useTranslation()
  const [selectedPage, setSelectedPage] = useState(0)
  if (!items.length) return null
  const size = 10
  const pages = Math.ceil(items.length / size)
  const page = Math.min(selectedPage, pages - 1)
  return (
    <section className="min-w-0 space-y-1.5" aria-label={title}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="text-xs font-semibold">{title}</h4>
        {pages > 1 && (
          <div className="flex items-center gap-1 text-[11px] text-muted-foreground">
            <Button type="button" variant="ghost" size="sm" className="h-6 px-1.5" disabled={page === 0} onClick={() => setSelectedPage(page - 1)}>{t('common.prev')}</Button>
            {t('common.pageInfo', { current: page + 1, total: pages })}
            <Button type="button" variant="ghost" size="sm" className="h-6 px-1.5" disabled={page + 1 >= pages} onClick={() => setSelectedPage(page + 1)}>{t('common.next')}</Button>
          </div>
        )}
      </div>
      {children(items.slice(page * size, (page + 1) * size))}
    </section>
  )
}


// signalLabel reads the signal's own name, falling back to the raw identifier
// so a signal added to the engine before its translation still reads sensibly
// rather than showing a missing key.
function useSignalLabel() {
  const { t } = useTranslation()
  return (name: string) => t(`settings.antiDistillationSignalNames.${name}`, { defaultValue: name })
}

// The open dialog owns the clicked observation and its decision-time threshold.
function ScoreBreakdown({ actor, onClose }: {
  actor: AntiDistillationActorSummary | null
  onClose: () => void
}) {
  const { t } = useTranslation()
  if (!actor) return null
  return (
    <Dialog open onOpenChange={next => { if (!next) onClose() }}>
      <DialogContent className="!w-[min(560px,calc(100vw-2rem))] !max-w-none max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{t('settings.antiDistillationBreakdownTitle')}</DialogTitle>
          <DialogDescription className="break-all font-mono text-[11px]">{actor.actor_key}</DialogDescription>
        </DialogHeader>
        <ScoreDetails detail={actor.score_explanation} score={actor.last_score} threshold={actor.last_threshold} signals={actor.last_signals} />
      </DialogContent>
    </Dialog>
  )
}

function PipelineCandidates({ items }: { items: PipelineCandidate[] }) {
  const { t } = useTranslation()
  const [selected, setSelected] = useState<PipelineCandidate | null>(null)
  return <>
    <StatsList title={t('settings.pipelineScoring.candidates')} items={items}>
      {rows => <ul className="space-y-1">{rows.map(candidate =>
        <li key={JSON.stringify([candidate.api_key_id, candidate.axis, candidate.pipe_tag, candidate.group_id])}>
          <button type="button" onClick={() => setSelected(candidate)}
            className="flex w-full flex-wrap justify-between gap-2 rounded border px-2 py-1 text-left text-xs hover:bg-muted">
            <span className="break-all">#{candidate.api_key_id} · {candidate.axis} · {candidate.group_id || candidate.pipe_tag}</span>
            <span>{candidate.score} / {candidate.score_limit} · {t(`settings.pipelineScoring.${candidate.would_block ? 'wouldBlock' : 'wouldPass'}`)}</span>
            <span className="underline">{t('settings.antiDistillationBreakdownTitle')}</span>
          </button>
        </li>)}</ul>}
    </StatsList>
    {selected && <Dialog open onOpenChange={open => { if (!open) setSelected(null) }}>
      <DialogContent className="!w-[min(700px,calc(100vw-2rem))] !max-w-none max-h-[90vh] overflow-y-auto">
        <DialogHeader><DialogTitle>{t('settings.pipelineScoring.title')}</DialogTitle>
          <DialogDescription className="break-all">#{selected.api_key_id} · {selected.axis} · {selected.group_id || selected.pipe_tag}</DialogDescription>
        </DialogHeader>
        {selected.pipeline_score_detail ? <PipelineDetails data={selected.pipeline_score_detail} /> :
          <ScoreDetails score={selected.score} threshold={selected.score_limit} />}
      </DialogContent>
    </Dialog>}
  </>
}

function ScoreDisclosure({ summary, children }: { summary: ReactNode; children: ReactNode }) {
  const [open, setOpen] = useState(false)
  return <details className="text-xs" onToggle={event => setOpen(event.currentTarget.open)}>
    <summary className="cursor-pointer text-muted-foreground">{summary}</summary>
    {open && <div className="mt-2 rounded-md border p-2">{children}</div>}
  </details>
}

function QuarantineList({ scope, items }: { scope: Scope; items: (AntiDistillationQuarantinedActor | AntiDistillationQuarantinedPrompt)[] }) {
  const { t } = useTranslation()
  const title = scope === 'actor' ? t('settings.antiDistillationActiveActors') :
    scope === 'prompt' ? t('settings.antiDistillationActivePrompts') : t(scopeLabels[scope])
  return (
    <StatsList title={title} items={items}>
      {rows => <ul className="space-y-1">
        {rows.map(q => {
          const hash = 'prompt_hash' in q ? q.prompt_hash : ''
          const seconds = Math.max(0, Math.ceil((Date.parse(q.until) - Date.now()) / 1000))
          return (
            <li key={q.actor_key + hash} className="rounded-md bg-background/70 px-2.5 py-1.5 text-xs">
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <ScopeBadge scope={scope} /><ActorLabel actor={q} />
                {hash && <PromptHash hash={hash} />}
              </div>
              <div className="mt-1 flex flex-wrap gap-x-3 text-[11px] text-muted-foreground">
                {q.started_at && Date.parse(q.started_at) > 0 && <span>{t('settings.distillationRules.started', { time: formatBeijingTime(q.started_at) })}</span>}
                {q.hits != null && <span>{t('settings.distillationRules.inherited', { count: q.hits })}</span>}
                <time dateTime={q.until}>{t('settings.antiDistillationExpires', { time: formatBeijingTime(q.until), seconds })}</time>
                <span>{t('settings.antiDistillationScore')} {q.last_score}</span>
                <span className="break-all font-mono">{q.last_signals?.join(', ')}</span>
              </div>
            </li>
          )
        })}
      </ul>}
    </StatsList>
  )
}

function KeyAggregates({ items }: { items: AntiDistillationKeyAggregate[] }) {
  const { t, i18n } = useTranslation()
  const format = new Intl.NumberFormat(i18n.language, { maximumFractionDigits: 1 })
  return (
    <StatsList title={t('settings.antiDistillationKeyAggregates')} items={items}>
      {rows => (
        <div className="overflow-x-auto">
          <table className="w-full text-right text-xs tabular-nums [&_td]:whitespace-nowrap [&_td]:px-2 [&_td]:py-1 [&_th]:whitespace-nowrap [&_th]:px-2 [&_th]:py-1">
            <thead className="text-[11px] text-muted-foreground">
              <tr className="border-b">
                <th scope="col" className="text-left">{t('settings.antiDistillationKeyID')}</th>
                <th scope="col" className="text-left">{t('settings.antiDistillationDecay')}</th>
                <th scope="col">{t('settings.antiDistillationDelivered')}</th>
                <th scope="col">{t('settings.antiDistillationDistinctPrompts')}</th>
                <th scope="col">{t('settings.antiDistillationDuplicates')}</th>
                <th scope="col">{t('settings.antiDistillationOutputTokens')}</th>
                <th scope="col">{t('settings.antiDistillationReasoningTokens')}</th>
                <th scope="col">{t('settings.antiDistillationZeroCache')}</th>
              </tr>
            </thead>
            {rows.map(key => (
              <tbody key={key.api_key_id} className="border-b border-border/60">
                {(['short', 'medium'] as const).map(window => (
                  <tr key={window}>
                    {window === 'short' && <th scope="rowgroup" rowSpan={2} className="text-left font-mono">{key.api_key_id}</th>}
                    <th scope="row" className="text-left font-normal">{t(window === 'short' ? 'settings.antiDistillationShortWindow' : 'settings.antiDistillationMediumWindow')}</th>
                    <td>{format.format(key[window].delivered_requests)}</td>
                    <td>{format.format(key[window].distinct_prompts)}</td>
                    <td>{format.format(key[window].duplicate_prompt_count)}</td>
                    <td>{format.format(key[window].output_tokens)}</td>
                    <td>{format.format(key[window].reasoning_tokens)}</td>
                    <td>{format.format(key[window].eligible_zero_cache_count)}</td>
                  </tr>
                ))}
              </tbody>
            ))}
          </table>
        </div>
      )}
    </StatsList>
  )
}

const visibleStages = [
  'deep_inspected_turns', 'eligible_pipeline_turns', 'group_observations_written',
  'group_observations_expired', 'group_observations_overwritten', 'group_observations_evicted',
  'ready_transitions', 'group_lookup_turns', 'ready_lookup_turns', 'protected_group_lookups',
  'first_pipeline_block_turns', 'inherited_pipeline_block_turns',
] as const

function RecoveryAndLearning({ stats }: { stats: AntiDistillationStatsSnapshot }) {
  const { t, i18n } = useTranslation()
  const recovery = stats.recovery
  const formatter = new Intl.NumberFormat(i18n.language)
  if (!recovery && !stats.learning_stages) return null
  return (
    <details className="rounded-md border px-3 py-2 text-xs">
      <summary className="cursor-pointer font-medium">{t('settings.antiDistillationLearningAndRecovery')}</summary>
      {recovery && <div className="mt-2 space-y-1" role="status">
        <div>{t('settings.antiDistillationRecoveryState', { mode: recovery.mode, phase: recovery.phase, quality: recovery.quality })}</div>
        <div>{t('settings.antiDistillationRestoredScopes', { ua: recovery.restored_ua, pipeline: recovery.restored_pipelines })}</div>
        {recovery.shadow_compared > 0 && <div>{t('settings.antiDistillationRecoveryCompared', { n: recovery.shadow_compared, different: recovery.shadow_different })}</div>}
        {recovery.last_error && <div className="text-amber-600">{recovery.last_error}</div>}
      </div>}
      {stats.evidence_mode && <p className="mt-2">{t('settings.antiDistillationEvidenceMode', { mode: stats.evidence_mode })}</p>}
      {stats.evidence_comparison && <div className="mt-2">
        <div className="font-medium">{t('settings.antiDistillationEvidenceShadow')}</div>
        {Object.entries(stats.evidence_comparison.by_request_class).filter(([, v]) => v.compared > 0).map(([name, v]) => (
          <div key={name} className="flex flex-wrap gap-2">
            <span>{t(`settings.antiDistillationRequestClasses.${name}`, { defaultValue: name })}</span>
            <span>{t('settings.antiDistillationEvidenceDifferences', { n: formatter.format(v.compared), old: formatter.format(v.legacy_only_blocked), repaired: formatter.format(v.repaired_only_blocked) })}</span>
          </div>
        ))}
      </div>}
      {stats.learning_stages && <dl className="mt-2 grid grid-cols-1 gap-x-5 gap-y-1 sm:grid-cols-2">
        {visibleStages.map(stage => {
          const value = stats.learning_stages?.[stage]
          return value == null ? null : <div key={stage} className="flex justify-between gap-2">
            <dt>{t(`settings.antiDistillationStages.${stage}`)}</dt><dd className="tabular-nums">{formatter.format(value)}</dd>
          </div>
        })}
      </dl>}
    </details>
  )
}

export default function AntiDistillationStatsPanel({ enabled }: { enabled: boolean }) {
  const { t, i18n } = useTranslation()
  const [stats, setStats] = useState<AntiDistillationStatsSnapshot | null>(null)
  const [breakdown, setBreakdown] = useState<AntiDistillationActorSummary | null>(null)
  const signalLabel = useSignalLabel()
  const [pollError, setPollError] = useState('')
  const [actionError, setActionError] = useState('')
  const [loading, setLoading] = useState(false)
  const [action, setAction] = useState<StatsAction | null>(null)
  const poll = useRef<AbortController | null>(null)
  const mutating = useRef(false)

  const fetchStats = useCallback(async () => {
    if (poll.current || mutating.current) return
    const controller = new AbortController()
    poll.current = controller
    setLoading(true)
    try {
      const snapshot = await api.getAntiDistillationStats(controller.signal)
      if (!controller.signal.aborted) {
        setStats(snapshot)
        setPollError('')
      }
    } catch (error) {
      if (!controller.signal.aborted) setPollError(getErrorMessage(error))
    } finally {
      if (poll.current === controller) {
        poll.current = null
        setLoading(false)
      }
    }
  }, [])

  useEffect(() => {
    if (!enabled) return
    void fetchStats()
    const timer = window.setInterval(() => void fetchStats(), 10000)
    return () => {
      window.clearInterval(timer)
      poll.current?.abort()
      poll.current = null
    }
  }, [enabled, fetchStats])

  const runAction = async (next: StatsAction) => {
    if (mutating.current) return
    mutating.current = true
    poll.current?.abort()
    setAction(next)
    setActionError('')
    try {
      const { stats } = next === 'release' ? await api.releaseAntiDistillationQuarantines() : await api.resetAntiDistillationStats()
      setStats(stats)
      setBreakdown(null)
      setPollError('')
    } catch (error) {
      setActionError(t(next === 'release' ? 'settings.antiDistillationReleaseFailed' : 'settings.antiDistillationResetFailed', { error: getErrorMessage(error) }))
    } finally {
      mutating.current = false
      setAction(null)
    }
  }

  if (!enabled) return null
  const quarantineSets: [Scope, (AntiDistillationQuarantinedActor | AntiDistillationQuarantinedPrompt)[]][] = [
    ['actor', stats?.active_quarantines ?? []],
    ['prompt', [...(stats?.active_prompt_quarantines ?? []), ...(stats?.active_key_prompt_quarantines ?? [])]],
    ['stateless', stats?.active_stateless_quarantines ?? []],
    ['template', stats?.active_template_quarantines ?? []],
    ['pipeline', stats?.virtual_pipelines?.active_quarantines ?? []],
  ]
  const signals = Object.entries(stats?.signal_counts ?? {}).sort((a, b) => b[1] - a[1])
  const format = new Intl.NumberFormat(i18n.language)
  const scopeBlocks: [Scope, number][] = [
    ['prompt', stats?.total_prompt_blocked ?? 0], ['actor', stats?.total_actor_blocked ?? 0],
    ['stateless', stats?.total_stateless_blocked ?? 0], ['template', stats?.total_template_blocked ?? 0],
    ['pipeline', stats?.virtual_pipelines?.total_pipeline_blocked ?? 0],
  ]
  const showGatewayCounts = !!stats?.config?.gateway_user_key_ids?.length ||
    (stats?.gateway_user_turns ?? 0) > 0 || (stats?.gateway_fallback_turns ?? 0) > 0
  const softRefused = stats?.total_soft_refused ?? 0
  const unscoped = (stats?.total_blocked ?? 0) - scopeBlocks.reduce((total, [, count]) => total + count, 0)
  const ranking = stats?.ranking
  const rankingHealth = ranking?.health
  return (
    <section className="col-span-full min-w-0 space-y-3 rounded-lg border border-border/70 bg-muted/20 p-3.5"
      aria-label={t('settings.antiDistillationStatsTitle')} aria-busy={loading || action !== null}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="flex items-center gap-2 text-sm font-semibold">
          <ShieldAlert className="size-4 text-amber-500" /> {t('settings.antiDistillationStatsTitle')}
        </h3>
        <div className="flex flex-wrap items-center gap-2">
          <Button type="button" variant="outline" size="sm" className="h-7 px-2 text-xs" onClick={() => void fetchStats()} disabled={loading || !!action}>
            <RefreshCw className={loading ? 'size-3 animate-spin' : 'size-3'} /> {t('settings.antiDistillationRefresh')}
          </Button>
          <Button type="button" variant="outline" size="sm" className="h-7 px-2 text-xs" title={t('settings.antiDistillationReleaseDesc')} onClick={() => void runAction('release')} disabled={!!action}>
            <Unlock className="size-3" /> {t('settings.antiDistillationRelease')}
          </Button>
          <Button type="button" variant="outline" size="sm" className="h-7 px-2 text-xs" title={t('settings.antiDistillationResetDesc')} onClick={() => void runAction('reset')} disabled={!!action}>
            <RotateCcw className="size-3" /> {t('settings.antiDistillationReset')}
          </Button>
        </div>
      </div>
      {(pollError || actionError) && (
        <div role="alert" className="space-y-1 break-words rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-xs text-destructive">
          {pollError && <p>{t('settings.antiDistillationPollFailed', { error: pollError })}</p>}
          {actionError && <p>{actionError}</p>}
        </div>
      )}

      {!stats && !pollError && <p role="status" className="text-xs text-muted-foreground">{t('common.loading')}</p>}
      {stats && (
        <>
          <dl className="grid grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-5">
            <SummaryCard label={t('settings.antiDistillationChecked')} value={format.format(stats.total_checked)}>
              {showGatewayCounts && stats.gateway_user_turns != null && <div>{t('settings.antiDistillationGatewayUserTurns', { value: format.format(stats.gateway_user_turns) })}</div>}
              {showGatewayCounts && stats.gateway_fallback_turns != null && <div>{t('settings.antiDistillationGatewayFallbackTurns', { value: format.format(stats.gateway_fallback_turns) })}</div>}
            </SummaryCard>
            <SummaryCard label={t('settings.antiDistillationFlagged')} value={format.format(stats.total_flagged)}>
              {stats.total_repeated_observations != null && stats.total_repeated_observations > 0 && <div>{t('settings.distillationReview.dedup', { value: format.format(stats.total_repeated_observations) })}</div>}
              {stats.total_observed != null && <div>{t('settings.distillationRules.observed', { count: stats.total_observed })}</div>}
            </SummaryCard>
            <SummaryCard label={t('settings.antiDistillationBlocked')} value={format.format(stats.total_blocked)}>
              {stats.total_inherited != null && <div>{t('settings.distillationReview.direct', { value: format.format(Math.max(0, stats.total_blocked - stats.total_inherited)) })}</div>}
              {stats.total_inherited != null && <div>{t('settings.distillationRules.inherited', { count: stats.total_inherited })}</div>}
              {scopeBlocks.filter(([, n]) => n > 0).map(([scope, n]) => <div key={scope}>{t(scopeLabels[scope])} · {format.format(n)}</div>)}
              {softRefused > 0 && <div>{t('settings.antiDistillationSoftRefused', { value: format.format(softRefused) })}</div>}
              {unscoped > 0 && <div>{t('settings.antiDistillationUnscoped', { value: format.format(unscoped) })}</div>}
            </SummaryCard>
            <SummaryCard label={t('settings.antiDistillationTracked')} value={format.format(stats.tracked_actors)}>
              {stats.retained_blocked_actors != null && <div>{t('settings.distillationReview.retained', { value: format.format(stats.retained_blocked_actors) })}</div>}
              {!!stats.evicted_actors && t('settings.antiDistillationEvictions', { value: format.format(stats.evicted_actors) })}
            </SummaryCard>
            <SummaryCard label={t('settings.antiDistillationQuarantines')} value={format.format(quarantineSets.reduce((total, [, items]) => total + items.length, 0))}>
              {quarantineSets.filter(([, items]) => items.length > 0).map(([scope, items]) => <div key={scope}>{t(scopeLabels[scope])} · {format.format(items.length)}</div>)}
            </SummaryCard>
          </dl>

          {stats.policy_review && <AntiDistillationReview data={stats.policy_review} />}
          {signals.length > 0 && <div className="flex flex-wrap items-center gap-1.5">
            <h4 className="mr-1 text-xs font-semibold">{t('settings.antiDistillationSignals')}</h4>
            {signals.map(([name, count]) => (
              <Badge key={name} variant="outline" className="text-[11px]" title={name}>
                {signalLabel(name)} · {format.format(count)}
              </Badge>
            ))}
          </div>}
          <PipelineCandidates items={stats.virtual_pipelines?.top_candidates ?? []} />
          {quarantineSets.map(([scope, items]) => <QuarantineList key={scope} scope={scope} items={items} />)}
          {stats.ranking_unavailable && <p role="status" className="text-xs text-amber-600">{t('settings.antiDistillationRankingUnavailable')}</p>}
          {rankingHealth && <div className="text-xs text-muted-foreground">
            {t('settings.antiDistillationSinceReset')}
            {rankingHealth.last_persisted_at && <> · {t('settings.antiDistillationSavedAt', { time: formatBeijingTime(rankingHealth.last_persisted_at) })}</>}
            {rankingHealth.pending_sources > 0 && <> · {t('settings.antiDistillationPendingSources', { n: rankingHealth.pending_sources })}</>}
            {rankingHealth.oldest_pending_at && <> · {t('settings.antiDistillationPendingSince', { time: formatBeijingTime(rankingHealth.oldest_pending_at) })}</>}
            {rankingHealth.dropped_observations > 0 && <> · {t('settings.antiDistillationDropped', { n: rankingHealth.dropped_observations })}</>}
            {rankingHealth.write_failures > 0 && <> · {t('settings.antiDistillationWriteFailures', { n: rankingHealth.write_failures })}</>}
          </div>}
          <StatsList title={t('settings.antiDistillationTopActors')} items={ranking?.top_flagged_actors ?? stats.top_flagged_actors ?? []}>
            {rows => <ul className="space-y-1">{rows.map(actor => (
              <li
                key={actor.actor_id ?? actor.actor_key}
                role="button"
                tabIndex={0}
                aria-label={t('settings.antiDistillationBreakdownOpen')}
                title={t('settings.antiDistillationBreakdownOpen')}
                onClick={() => setBreakdown(actor)}
                onKeyDown={event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); setBreakdown(actor) } }}
                className="flex cursor-pointer flex-wrap items-center gap-x-3 gap-y-1 rounded-md bg-background/70 px-2.5 py-1.5 text-xs hover:bg-background focus:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <ActorLabel actor={actor} />
                <span>{t('settings.antiDistillationFlagged')} {format.format(actor.flagged)}</span>
                <span>{t('settings.antiDistillationBlocked')} {format.format(actor.blocked)}</span>
                {actor.scored_triggers != null && <span>{t('settings.antiDistillationFreshHits', { n: format.format(actor.scored_triggers) })}</span>}
                {actor.inherited_blocks != null && <span>{t('settings.antiDistillationInheritedHits', { n: format.format(actor.inherited_blocks) })}</span>}
                {actor.last_hit && <time dateTime={actor.last_hit}>{t('settings.antiDistillationLastHit', { time: formatBeijingTime(actor.last_hit) })}</time>}
                <span>{t('settings.antiDistillationScore')} {actor.last_score} · <span className="underline">{t('settings.antiDistillationBreakdownTitle')}</span></span>
                <time className="text-muted-foreground" dateTime={actor.last_seen}>{t('settings.antiDistillationLastSeen', { time: formatBeijingTime(actor.last_seen) })}</time>
              </li>
            ))}</ul>}
          </StatsList>
          {ranking?.legacy_snapshots?.map(snapshot => (
            <StatsList key={snapshot.source + snapshot.captured_at} title={t('settings.antiDistillationLegacyRanking', { time: formatBeijingTime(snapshot.captured_at), source: snapshot.source })} items={snapshot.top_flagged_actors ?? []}>
              {rows => <ul className="space-y-1 text-xs">{rows.map(row => (
                <li key={row.actor_key} className="flex flex-wrap gap-2"><ActorLabel actor={row} />
                  <span>{t('settings.antiDistillationFlagged')} {format.format(row.flagged)}</span>
                  <span>{t('settings.antiDistillationBlocked')} {format.format(row.blocked)}</span>
                </li>))}</ul>}
            </StatsList>
          ))}
          <RecoveryAndLearning stats={stats} />
          <KeyAggregates items={stats.key_aggregates ?? []} />

          <StatsList title={t('settings.antiDistillationRecentEvents')} items={stats.recent_events ?? []}>
            {rows => <ol className="space-y-1">{rows.map((ev, index) => (
              <li key={ev.decision_id || ev.at + index} className="space-y-1 rounded-md bg-background/70 px-2.5 py-1.5 text-xs">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                  <time className="text-[11px] text-muted-foreground" dateTime={ev.at}>{formatBeijingTime(ev.at)}</time>
                  <Badge variant="outline" className={ev.action === 'block' ? 'text-red-600 dark:text-red-400' : 'text-amber-600 dark:text-amber-400'}>
                    {eventActionLabels[ev.action] ? t(eventActionLabels[ev.action]) : ev.action}
                  </Badge>
                  {ev.identity_source && <Badge variant="secondary">{t(`settings.distillationRules.identities.${ev.identity_source}`, { defaultValue: ev.identity_source })}</Badge>}
                  {ev.preview_reason && ev.preview_reason !== 'supported' && (
                    <Badge variant="outline" title={t('settings.distillationReview.help')}>
                      {t('settings.distillationReview.readOnly')} · {t(`settings.distillationReview.reasons.${ev.preview_reason}`, { defaultValue: ev.preview_reason })}
                    </Badge>
                  )}
                  {ev.observation_only && <Badge variant="secondary">{t('settings.distillationRules.noAction')}</Badge>}
                  {ev.soft_refusal && <Badge variant="secondary">{t('settings.antiDistillationSoftRefusalBadge')}</Badge>}
                  {ev.quarantine_scope && <ScopeBadge scope={ev.quarantine_scope} />}
                  {ev.near_duplicate && <Badge variant="secondary">{t('settings.antiDistillationNearDuplicateBadge')}</Badge>}
                  <ActorLabel actor={ev} />
                </div>
                <div className="flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
                  {ev.origin_decision_id && <span>{t('settings.distillationReview.origin')} <code>{ev.origin_decision_id}</code></span>}
                  {ev.decision_id && <span>{t('settings.antiDistillationDecisionID')} <code>{ev.decision_id}</code></span>}
                  {ev.prompt_hash && <PromptHash hash={ev.prompt_hash} />}
                  {ev.model && <span>{t('settings.antiDistillationModel')} <code>{ev.model}</code></span>}
                  {ev.endpoint && <code>{ev.endpoint}</code>}
                  <code className="break-all">{ev.signals?.join(', ')}</code>
                </div>
                <ScoreDisclosure summary={<>
                  {t('settings.antiDistillationScore')} {ev.score}/{ev.threshold} · {t('settings.antiDistillationBreakdownTitle')}
                </>}>
                  <ScoreDetails detail={ev.score_explanation} score={ev.score} threshold={ev.threshold} signals={ev.signals} />
                </ScoreDisclosure>
              </li>
            ))}</ol>}
          </StatsList>
        </>
      )}
      <ScoreBreakdown
        actor={breakdown}
        onClose={() => setBreakdown(null)}
      />
    </section>
  )
}
