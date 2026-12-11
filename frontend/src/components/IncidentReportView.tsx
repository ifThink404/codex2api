import { writeClipboardText } from '../lib/clipboard'
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { api } from '../api'
import type { IncidentReport } from '../types'
import { formatBeijingTime } from '../utils/time'
import { getErrorMessage } from '../utils/error'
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
    <div className="space-y-3">
      <form
        className="space-y-3"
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
        <div className="flex flex-wrap items-end gap-3">
          <label className="text-xs">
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
                <label key={k} className="text-xs">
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
          <label className="text-xs">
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
              <label className="text-xs">
                {t('incidentReport.second')}
                <Select
                  compact
                  value={draft.second}
                  options={groupOptions.filter((o) => o.value !== draft.first)}
                  onValueChange={(second) => setDraft({ ...draft, second })}
                />
              </label>
              <label className="flex items-center gap-1 text-xs">
                <input
                  type="checkbox"
                  checked={draft.samples}
                  onChange={(e) => setDraft({ ...draft, samples: e.target.checked })}
                />
                {t('incidentReport.samples')}
              </label>
            </>
          )}
          <Button size="sm" type="submit">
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
            {t('incidentReport.reset')}
          </Button>
        </div>
        <details className="rounded-lg border p-2">
          <summary className="cursor-pointer text-sm">
            {t('incidentReport.filters')} · {Object.keys(draft.filters).length}
          </summary>
          {Object.entries(sections).map(([section, keys]) => (
            <fieldset key={section} className="mt-3 grid gap-2 sm:grid-cols-3 xl:grid-cols-5">
              <legend className="mb-1 text-sm font-medium">{t('incidentReport.' + section)}</legend>
              {keys.map((k) => (
                <label className="text-xs" key={k}>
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
          ))}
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
          {t('incidentReport.backGroup')}
        </Button>
      )}
      {totals && (
        <div className="grid grid-cols-2 gap-2 text-xs md:grid-cols-4">
          {(
            [
              'events',
              'requests',
              'devices',
              'repeat_devices',
              'requests_with_ua',
              'requests_with_device',
              'requests_with_text',
            ] as const
          ).map((k) => (
            <div className="rounded-md border px-3 py-2" key={k}>
              <div className="text-muted-foreground">{t('incidentReport.' + k)}</div>
              <strong className="text-base">
                {totals[k]}
                {k.startsWith('requests_with') && ` / ${totals.requests}`}
              </strong>
            </div>
          ))}
        </div>
      )}
      <StateShell
        loading={pending}
        error={error || null}
        isEmpty={false}
        onRetry={() => setVersion((v) => v + 1)}
      >
        {result && (
          <>
            <div className="overflow-x-auto rounded-md border">
              <Table>
                <TableHeader>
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
                          field('ua_family'),
                          field('device'),
                          field('api_key_id'),
                          field('account_id'),
                          field('error_code'),
                          field('comparison'),
                          t('incidentReport.attempts'),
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
                            <TableCell key={i} className="max-w-48 truncate" title={v}>
                              {v || t('incidentReport.unknown')}
                            </TableCell>
                          ))}
                          <TableCell>{g.events}</TableCell>
                          <TableCell>
                            <Button size="sm" variant="outline" onClick={() => drill(g.values)}>
                              {g.requests}
                            </Button>
                          </TableCell>
                          <TableCell>{g.verified_users}</TableCell>
                          <TableCell>{g.sessions}</TableCell>
                          <TableCell>{formatBeijingTime(g.first_seen)}</TableCell>
                          <TableCell>{formatBeijingTime(g.last_seen)}</TableCell>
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
                          <TableCell>{formatBeijingTime(e.created_at)}</TableCell>
                          <TableCell>{e.fields.model}</TableCell>
                          <TableCell>
                            {[e.fields.ua_family, e.fields.ua_version].filter(Boolean).join(' / ') || '—'}
                          </TableCell>
                          <TableCell title={e.fields.device}>
                            {e.fields.device?.slice(0, 12) || '—'}
                            <div className="text-xs">
                              {t('cybDevices.state.' + (e.fields.device_status || 'legacy'))}
                            </div>
                          </TableCell>
                          <TableCell>{e.fields.key_name || e.fields.api_key_id}</TableCell>
                          <TableCell>{e.fields.account_id}</TableCell>
                          <TableCell>
                            {e.fields.error_code} · {e.fields.status_code}
                          </TableCell>
                          <TableCell>{e.fields.comparison || '—'}</TableCell>
                          <TableCell>{e.attempt || '—'}</TableCell>
                          <TableCell>{detail(e.incident_id)}</TableCell>
                        </TableRow>
                      ))}
                  {!(result.groups?.length || result.events?.length) && (
                    <TableRow>
                      <TableCell colSpan={10}>{t('promptFilter.noCyberIncidents')}</TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                variant="outline"
                disabled={cursors.length <= 1}
                onClick={() => setCursors((c) => c.slice(0, -1))}
              >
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
              </Button>
              <Button size="sm" variant="outline" onClick={downloadPage}>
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
                {t('incidentReport.copy')}
              </Button>
              {message && (
                <span role="status" className="text-xs">
                  {message}
                </span>
              )}
            </div>
          </>
        )}
      </StateShell>
    </div>
  )
}
