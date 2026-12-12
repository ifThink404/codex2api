import { writeClipboardText } from '../lib/clipboard'
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { api } from '../api'
import type { IncidentReport } from '../types'
import { formatBeijingTime } from '../utils/time'
import { getErrorMessage } from '../utils/error'
import './responsive-records.css'
import {
  Activity,
  ArrowLeft,
  ArrowRight,
  ChevronDown,
  Copy,
  Download,
  Fingerprint,
  Layers,
  ListFilter,
  RotateCcw,
  ScanSearch,
  Users,
} from 'lucide-react'
import { StatTile } from './StatTile'
import { Badge } from './ui/badge'
import { Card } from './ui/card'
import { Switch } from './ui/switch'
import { SegmentedPillGroup } from './ui/segmented-pill-group'
import StateShell from './StateShell'
import { Button } from './ui/button'
import { Input } from './ui/input'
import { Select } from './ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from './ui/table'

const dimensions = [
  'verified_platform',
  'verified_user',
  'device',
  'ua_family',
  'ua_version',
  'os',
  'model',
  'api_key_id',
  'account_id',
  'proxy',
  'route',
  'fingerprint',
  'agent',
  'gateway',
  'region',
  'request_type',
  'protocol',
  'evidence_kind',
  'ua_state',
  'device_source',
  'device_status',
  'comparison',
]
const sections = {
  request: [
    'model',
    'endpoint',
    'protocol',
    'transport',
    'stream',
    'request_type',
    'retry',
    'request_id',
    'event_id',
    'status_code',
    'error_code',
  ],
  identity: [
    'ua_family',
    'ua_version',
    'os',
    'ua_state',
    'device',
    'device_source',
    'device_status',
    'api_key_id',
    'key_name',
    'verified_platform',
    'verified_user',
    'session',
  ],
  routing: ['account_id', 'account_group_id', 'platform', 'agent', 'route', 'proxy', 'region', 'gateway'],
  evidence: [
    'local_state',
    'outcome',
    'comparison',
    'action',
    'reason',
    'rule',
    'min_score',
    'max_score',
    'review',
    'fingerprint',
    'evidence_kind',
    'has_text',
    'has_tools',
    'truncated',
    'keyword',
  ],
}
const choices: Record<string, string[]> = {
  ua_state: ['unchanged', 'rewritten', 'unknown'],
  retry: ['true', 'false'],
  stream: ['true', 'false'],
  has_text: ['true', 'false'],
  has_tools: ['true', 'false'],
  truncated: ['true', 'false'],
  device_status: [
    'original',
    'observed',
    'unverified',
    'rewritten',
    'connection_only',
    'conflict',
    'missing',
    'unavailable',
  ],
  review: ['clear', 'flagged', 'error'],
  evidence_kind: [
    'current_user',
    'context_only',
    'no_text_with_reference',
    'no_readable_text',
    'body_unavailable',
    'saved_excerpt',
    'scan_budget',
  ],
}
type Selection = {
  filters: Record<string, string>
  window: string
  from: string
  until: string
  first: string
  second: string
  samples: boolean
  snapshot?: number
}
const defaults = (): Selection => ({
  filters: {},
  window: '24h',
  from: '',
  until: '',
  first: '',
  second: '',
  samples: false,
})
function reportParams(s: Selection) {
  const p = new URLSearchParams(s.filters)
  if (s.from && s.until) {
    p.set('from', new Date(s.from).toISOString())
    p.set('until', new Date(s.until).toISOString())
  } else p.set('window', s.window)
  if (s.first) {
    p.set('group_by', [s.first, s.second].filter(Boolean).join(','))
    if (s.samples) p.set('sample_per_group', '3')
  }
  if (s.snapshot !== undefined) p.set('snapshot_id', String(s.snapshot))
  p.set('limit', '20')
  return p
}
export default function IncidentReportView({
  refresh,
  detail,
}: {
  refresh: number
  detail: (id: string) => ReactNode
}) {
  const { t } = useTranslation()
  const [draft, setDraft] = useState(defaults)
  const [applied, setApplied] = useState(defaults)
  const [parent, setParent] = useState<Selection>()
  const [history, setHistory] = useState({ refresh, cursors: [''] })
  const cursors = history.refresh === refresh ? history.cursors : ['']
  function setCursors(next: string[] | ((current: string[]) => string[])) {
    setHistory({ refresh, cursors: typeof next === 'function' ? next(cursors) : next })
  }
  const [version, setVersion] = useState(0)
  const [result, setResult] = useState<IncidentReport>()
  const [totals, setTotals] = useState<IncidentReport['totals']>()
  const [filterSection, setFilterSection] = useState<keyof typeof sections>('request')
  const [error, setError] = useState('')
  const [pending, setPending] = useState(true)
  const [message, setMessage] = useState('')
  const base = useMemo(() => reportParams(applied), [applied])
  const firstPage = useRef<
    { base: URLSearchParams; refresh: number; version: number; result: IncidentReport } | undefined
  >(undefined)
  const cursor = cursors[cursors.length - 1]
  const field = (key: string) => t('incidentReport.field.' + key)
  const groupOptions = [
    { value: '', label: t('incidentReport.none') },
    ...dimensions.map((value) => ({ value, label: field(value) })),
  ]
  function apply(s: Selection) {
    setDraft(s)
    setApplied(s)
    setCursors([''])
    setTotals(undefined)
    setResult(undefined)
    setMessage('')
  }
  useEffect(() => {
    const cached = firstPage.current
    if (!cursor && cached?.base === base && cached.refresh === refresh && cached.version === version) {
      setResult(cached.result)
      setTotals(cached.result.totals)
      setError('')
      setPending(false)
      return
    }
    const ctrl = new AbortController()
    const params = new URLSearchParams(base)
    if (cursor) params.set('cursor', cursor)
    setPending(true)
    setError('')
    api
      .getIncidentReport(params, ctrl.signal)
      .then((r) => {
        if (ctrl.signal.aborted) return
        if (!cursor) firstPage.current = { base, refresh, version, result: r }
        setResult(r)
        if (r.totals) setTotals(r.totals)
      })
      .catch((e) => {
        if (!ctrl.signal.aborted) {
          setError(getErrorMessage(e))
          setResult(undefined)
        }
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setPending(false)
      })
    return () => ctrl.abort()
  }, [base, cursor, refresh, version])
  const drill = (values: string[]) => {
    if (!result) return
    const filters = { ...applied.filters, [applied.first]: values[0] }
    if (applied.second) filters[applied.second] = values[1]
    setParent({ ...applied, from: result.from, until: result.until, snapshot: result.snapshot_id })
    apply({
      ...applied,
      filters,
      first: '',
      second: '',
      samples: false,
      from: result.from,
      until: result.until,
      snapshot: result.snapshot_id,
    })
  }
  function setFilter(key: string, value: string) {
    const filters = { ...draft.filters }
    if (value) filters[key] = value
    else delete filters[key]
    setDraft({ ...draft, filters })
  }
  function downloadPage() {
    if (!result) return
    const href = URL.createObjectURL(
      new Blob([JSON.stringify(result, null, 2)], { type: 'application/json' }),
    )
    const a = document.createElement('a')
    a.href = href
    a.download = 'cyb-report-page.json'
    a.click()
    setTimeout(() => URL.revokeObjectURL(href), 0)
  }
  const custom = draft.window === 'custom'
  const displayDate = (v: string) =>
    v &&
    (v.endsWith('Z')
      ? new Date(Date.parse(v) - new Date(v).getTimezoneOffset() * 60000).toISOString().slice(0, 16)
      : v)
  return (
    <div className="min-w-0 space-y-4">
      {totals && (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <StatTile
              label={t('incidentReport.events')}
              value={totals.events}
              icon={<Activity className="size-4" />}
            />
            <StatTile
              label={t('incidentReport.requests')}
              value={totals.requests}
              tone="info"
              icon={<Layers className="size-4" />}
            />
            <StatTile
              label={t('incidentReport.devices')}
              value={totals.devices}
              icon={<Fingerprint className="size-4" />}
            />
            <StatTile
              label={t('incidentReport.repeat_devices')}
              value={totals.repeat_devices}
              tone="warning"
              icon={<Users className="size-4" />}
            />
          </div>
          <Card className="grid gap-4 px-4 py-3 sm:grid-cols-3">
            {(['requests_with_ua', 'requests_with_device', 'requests_with_text'] as const).map((k) => (
              <div key={k}>
                <div className="flex flex-wrap items-baseline justify-between gap-x-2 text-xs">
                  <span className="text-muted-foreground">{t('incidentReport.' + k)}</span>
                  <span className="tabular-nums">
                    <strong>{totals[k]}</strong> / {totals.requests}
                  </span>
                </div>
                <div aria-hidden="true" className="mt-2 h-1 overflow-hidden rounded-full bg-muted">
                  <div
                    className="h-full rounded-full bg-primary/65"
                    style={{ width: (totals.requests ? (100 * totals[k]) / totals.requests : 0) + '%' }}
                  />
                </div>
              </div>
            ))}
          </Card>
        </>
      )}
      <form
        className="min-w-0 rounded-xl border bg-card shadow-sm"
        onSubmit={(e) => {
          e.preventDefault()
          setParent(undefined)
          apply({
            ...draft,
            snapshot: undefined,
            from: custom ? draft.from : '',
            until: custom ? draft.until : '',
          })
        }}
      >
        <div className="grid grid-cols-2 items-end gap-2 px-4 py-3 sm:flex sm:flex-wrap sm:gap-3">
          <label className="grid min-w-0 flex-1 gap-1.5 text-xs font-medium sm:min-w-32 sm:max-w-48">
            {t('cybDevices.window')}
            <Select
              compact
              value={draft.window}
              options={['1h', '24h', '168h', '744h', 'custom'].map((value) => ({
                value,
                label:
                  value === 'custom'
                    ? t('incidentReport.custom')
                    : t('cybDevices.hours', { n: parseInt(value) }),
              }))}
              onValueChange={(window) => setDraft({ ...draft, window })}
            />
          </label>
          {custom && (
            <>
              {(['from', 'until'] as const).map((k) => (
                <label key={k} className="col-span-2 grid min-w-0 gap-1.5 text-xs font-medium">
                  {t('incidentReport.' + k)}
                  <Input
                    type="datetime-local"
                    required
                    value={displayDate(draft[k])}
                    onChange={(e) => setDraft({ ...draft, [k]: e.target.value })}
                  />
                </label>
              ))}
            </>
          )}
          <label className="grid min-w-0 flex-1 gap-1.5 text-xs font-medium sm:min-w-32 sm:max-w-48">
            {t('incidentReport.group')}
            <Select
              compact
              value={draft.first}
              options={groupOptions}
              onValueChange={(first) =>
                setDraft({ ...draft, first, second: first === draft.second || !first ? '' : draft.second })
              }
            />
          </label>
          {draft.first && (
            <>
              <label className="grid min-w-0 flex-1 gap-1.5 text-xs font-medium sm:min-w-32 sm:max-w-48">
                {t('incidentReport.second')}
                <Select
                  compact
                  value={draft.second}
                  options={groupOptions.filter((o) => o.value !== draft.first)}
                  onValueChange={(second) => setDraft({ ...draft, second })}
                />
              </label>
              <label className="flex items-center gap-1 text-xs">
                <Switch
                  type="button"
                  checked={draft.samples}
                  onCheckedChange={(samples) => setDraft({ ...draft, samples })}
                />
                {t('incidentReport.samples')}
              </label>
            </>
          )}
          <Button size="sm" type="submit">
            <ScanSearch />
            {t('incidentReport.apply')}
          </Button>
          <Button
            size="sm"
            type="button"
            variant="outline"
            onClick={() => {
              setParent(undefined)
              apply(defaults())
            }}
          >
            <RotateCcw />
            {t('incidentReport.reset')}
          </Button>
        </div>
        <details className="group border-t">
          <summary className="flex cursor-pointer list-none items-center gap-2 rounded-b-xl bg-muted/25 px-4 py-2.5 text-xs font-semibold [&::-webkit-details-marker]:hidden">
            <ListFilter className="size-4 text-muted-foreground" />
            {t('incidentReport.filters')}
            {!!Object.keys(draft.filters).length && (
              <Badge variant="secondary">{Object.keys(draft.filters).length}</Badge>
            )}
            <ChevronDown className="ml-auto size-4 text-muted-foreground transition-transform group-open:rotate-180" />
          </summary>
          <div className="space-y-3 p-4">
            <div className="overflow-x-auto">
              <SegmentedPillGroup
                className="w-max"
                value={filterSection}
                onChange={setFilterSection}
                label={t('incidentReport.filters')}
                options={(Object.keys(sections) as (keyof typeof sections)[]).map((value) => ({
                  value,
                  label: t('incidentReport.' + value),
                }))}
              />
            </div>
            <fieldset className="grid grid-cols-1 gap-3 sm:grid-cols-3 xl:grid-cols-5">
              <legend className="sr-only">{t('incidentReport.' + filterSection)}</legend>
              {sections[filterSection].map((k) => (
                <label className="grid min-w-0 gap-1 text-xs font-medium" key={k}>
                  {field(k)}
                  {choices[k] ? (
                    <Select
                      compact
                      value={draft.filters[k] || ''}
                      options={[
                        { value: '', label: t('incidentReport.any') },
                        ...choices[k].map((v) => ({ value: v, label: v })),
                      ]}
                      onValueChange={(v) => setFilter(k, v)}
                    />
                  ) : (
                    <Input
                      value={draft.filters[k] || ''}
                      maxLength={240}
                      onChange={(e) => setFilter(k, e.target.value)}
                    />
                  )}
                </label>
              ))}
            </fieldset>
          </div>
        </details>
      </form>
      {parent && (
        <Button
          size="sm"
          variant="outline"
          onClick={() => {
            apply(parent)
            setParent(undefined)
          }}
        >
          <ArrowLeft />
          {t('incidentReport.backGroup')}
        </Button>
      )}
      <StateShell
        loading={pending}
        error={error || null}
        isEmpty={false}
        onRetry={() => setVersion((v) => v + 1)}
      >
        {result && (
          <>
            <Card className="min-w-0 gap-0 overflow-hidden">
              <Table className="responsive-records">
                <TableHeader className="bg-muted/35">
                  <TableRow>
                    {(applied.first
                      ? [
                          field(applied.first),
                          ...(applied.second ? [field(applied.second)] : []),
                          t('incidentReport.events'),
                          t('incidentReport.requests'),
                          t('cybDevices.users'),
                          t('cybDevices.sessions'),
                          t('cybDevices.first'),
                          t('cybDevices.last'),
                          t('incidentReport.details'),
                        ]
                      : [
                          t('promptFilter.colTime'),
                          field('model'),
                          field('device'),
                          field('api_key_id') + ' / ' + field('account_id'),
                          field('error_code'),
                          t('incidentReport.details'),
                        ]
                    ).map((label, i) => (
                      <TableHead key={i}>{label}</TableHead>
                    ))}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {applied.first
                    ? (result.groups || []).map((g) => (
                        <TableRow key={JSON.stringify(g.values)}>
                          {g.values.map((v, i) => (
                            <TableCell
                              key={i}
                              data-label={field(i === 0 ? applied.first : applied.second)}
                              className="max-w-48 truncate font-medium"
                              title={v}
                            >
                              {v || t('incidentReport.unknown')}
                            </TableCell>
                          ))}
                          <TableCell className="tabular-nums" data-label={t('incidentReport.events')}>
                            {g.events}
                          </TableCell>
                          <TableCell data-label={t('incidentReport.requests')}>
                            <Button size="sm" variant="secondary" onClick={() => drill(g.values)}>
                              {g.requests}
                              <ArrowRight className="size-3.5" />
                            </Button>
                          </TableCell>
                          <TableCell className="tabular-nums" data-label={t('cybDevices.users')}>
                            {g.verified_users}
                          </TableCell>
                          <TableCell className="tabular-nums" data-label={t('cybDevices.sessions')}>
                            {g.sessions}
                          </TableCell>
                          <TableCell data-label={t('cybDevices.first')} className="text-xs tabular-nums">
                            {formatBeijingTime(g.first_seen)}
                          </TableCell>
                          <TableCell data-label={t('cybDevices.last')} className="text-xs tabular-nums">
                            {formatBeijingTime(g.last_seen)}
                          </TableCell>
                          <TableCell>
                            {(g.samples || []).map((s) => (
                              <div key={s.incident_id} className="flex items-center gap-1">
                                <span className="font-mono text-xs">{s.incident_id.slice(-8)}</span>
                                {detail(s.incident_id)}
                              </div>
                            ))}
                          </TableCell>
                        </TableRow>
                      ))
                    : (result.events || []).map((e) => (
                        <TableRow key={e.incident_id}>
                          <TableCell data-label={t('promptFilter.colTime')}>
                            <span className="text-xs tabular-nums">{formatBeijingTime(e.created_at)}</span>
                            <div className="text-xs text-muted-foreground">
                              {t('incidentReport.attempts')} · {e.attempt || '—'}
                            </div>
                          </TableCell>
                          <TableCell data-label={field('model')}>
                            <span className="block max-w-44 truncate font-medium" title={e.fields.model}>
                              {e.fields.model || '—'}
                            </span>
                            <span className="text-xs text-muted-foreground">
                              {[e.fields.ua_family, e.fields.ua_version].filter(Boolean).join(' / ') || '—'}
                            </span>
                          </TableCell>
                          <TableCell data-label={field('device')} title={e.fields.device}>
                            <code className="text-xs">{e.fields.device?.slice(0, 12) || '—'}</code>
                            <div className="text-xs text-muted-foreground">
                              {t('cybDevices.state.' + (e.fields.device_status || 'legacy'))}
                            </div>
                          </TableCell>
                          <TableCell data-label={field('api_key_id')}>
                            <span className="block max-w-36 truncate" title={e.fields.key_name}>
                              {e.fields.key_name || e.fields.api_key_id || '—'}
                            </span>
                            <span className="text-xs text-muted-foreground">
                              {field('account_id')} · {e.fields.account_id || '—'}
                            </span>
                          </TableCell>
                          <TableCell data-label={field('error_code')}>
                            <Badge
                              variant="outline"
                              className="border-destructive/25 bg-destructive/5 font-mono text-destructive"
                            >
                              {[e.fields.error_code, e.fields.status_code].filter(Boolean).join(' · ') || '—'}
                            </Badge>
                            <div className="mt-1 text-xs text-muted-foreground">
                              {e.fields.comparison
                                ? t('promptFilter.cyberComparisonStatus.' + e.fields.comparison, {
                                    defaultValue: e.fields.comparison,
                                  })
                                : '—'}
                            </div>
                          </TableCell>
                          <TableCell>{detail(e.incident_id)}</TableCell>
                        </TableRow>
                      ))}
                  {!(result.groups?.length || result.events?.length) && (
                    <TableRow>
                      <TableCell colSpan={10} className="py-10 text-center text-sm text-muted-foreground">
                        {t('promptFilter.noCyberIncidents')}
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
              <div className="flex flex-wrap items-center gap-2 border-t px-4 py-3">
                <Button
                  size="sm"
                  variant="outline"
                  disabled={cursors.length <= 1}
                  onClick={() => setCursors((c) => c.slice(0, -1))}
                >
                  <ArrowLeft />
                  {t('incidentReport.prev')}
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={!result.next_cursor}
                  onClick={() => {
                    if (result.next_cursor) setCursors((c) => [...c, result.next_cursor!])
                  }}
                >
                  {t('incidentReport.next')}
                  <ArrowRight />
                </Button>
                <Button size="sm" variant="ghost" className="sm:ml-auto" onClick={downloadPage}>
                  <Download />
                  {t('incidentReport.download')}
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    const u = new URL('/api/admin/prompt-policy/incidents/report', location.origin)
                    u.search = base.toString()
                    writeClipboardText(u.toString()).then(
                      () => setMessage(t('incidentReport.copied')),
                      (e) => setMessage(getErrorMessage(e)),
                    )
                  }}
                >
                  <Copy />
                  {t('incidentReport.copy')}
                </Button>
                {message && (
                  <span role="status" className="text-xs">
                    {message}
                  </span>
                )}
              </div>
            </Card>
          </>
        )}
      </StateShell>
    </div>
  )
}
