import { useEffect, useMemo, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { api } from '../api'
import type { PromptDevicePage, PromptPolicyIncident } from '../types'
import { formatBeijingTime } from '../utils/time'
import { getErrorMessage } from '../utils/error'
import Pagination from './Pagination'
import StateShell from './StateShell'
import { Button } from './ui/button'
import { Select } from './ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from './ui/table'

type Filters = { endpoint: string; model: string; apiKeyId: string; q: string }
type DeviceQuery = Filters & { from: string; until: string }
type Details = (items: PromptPolicyIncident[]) => ReactNode

const pageSize = 20
const groupColumns = ['device', 'requests', 'users', 'sessions', 'first', 'last']

export default function PromptDeviceAudit({ filters, refresh, details }: { filters: Filters; refresh: number; details: Details }) {
  const { t } = useTranslation()
  const [hours, setHours] = useState(24)
  const query = useMemo(() => {
    const now = Date.now()
    return {
      endpoint: filters.endpoint,
      model: filters.model,
      apiKeyId: filters.apiKeyId,
      q: filters.q,
      from: new Date(now - hours * 3600000).toISOString(),
      until: new Date(now).toISOString(),
    }
  }, [filters, hours, refresh])

  return (
    <div className="space-y-3">
      <div className="flex items-center gap-2 text-sm" role="group" aria-label={t('cybDevices.window')}>
        <span>{t('cybDevices.window')}</span>
        <Select compact value={String(hours)} onValueChange={value => setHours(Number(value))}
          options={[1, 24, 168].map(n => ({ value: String(n), label: t('cybDevices.hours', { n }) }))} />
      </div>
      <DeviceGroups key={JSON.stringify(query)} query={query} details={details} />
    </div>
  )
}

function DeviceGroups({ query, details }: { query: DeviceQuery; details: Details }) {
  const { t } = useTranslation()
  const [page, setPage] = useState(1)
  const [chosen, setChosen] = useState('')
  const [version, setVersion] = useState(0)
  const [data, setData] = useState<PromptDevicePage>()
  const [error, setError] = useState('')

  useEffect(() => {
    const controller = new AbortController()
    setData(undefined)
    setError('')
    api.getPromptDeviceGroups({ ...query, page, pageSize }, controller.signal)
      .then(result => { if (!controller.signal.aborted) setData(result) })
      .catch(err => { if (!controller.signal.aborted) setError(getErrorMessage(err)) })
    return () => controller.abort()
  }, [query, page, version])

  return (
    <div className="space-y-3">
      <StateShell loading={!data && !error} error={error || null} isEmpty={false} onRetry={() => setVersion(v => v + 1)}>
        {data && <>
          <p className="text-sm">{t('cybDevices.coverage', {
            covered: data.groupable_requests, total: data.requests, devices: data.total, repeated: data.repeated,
          })}</p>
          {data.unresolved_events > 0 && (
            <Button size="sm" variant="outline" onClick={() => setChosen('unresolved')}>
              {t('cybDevices.unresolved', { n: data.unresolved_events })}
            </Button>
          )}
          <div className="min-w-0 overflow-hidden rounded-xl border bg-card shadow-sm">
            <Table className="responsive-records">
              <TableHeader className="bg-muted/35">
                <TableRow>{groupColumns.map(k => <TableHead key={k}>{t('cybDevices.' + k)}</TableHead>)}</TableRow>
              </TableHeader>
              <TableBody>
                {data.groups.map(group => (
                  <TableRow key={group.key}>
                    <TableCell data-label={t('cybDevices.device')}>
                      <span className="font-mono" title={group.key}>{group.key.slice(0, 12)}</span>
                      <div className="text-xs text-muted-foreground">{t('cybDevices.state.' + group.source_status)}</div>
                    </TableCell>
                    <TableCell data-label={t('cybDevices.requests')}>
                      <Button size="sm" variant="outline" onClick={() => setChosen(group.key)}
                        aria-label={t('cybDevices.show', { device: group.key.slice(0, 12), n: group.requests })}>
                        {group.requests}
                      </Button>
                    </TableCell>
                    <TableCell data-label={t('cybDevices.users')}>{group.verified_users}</TableCell>
                    <TableCell data-label={t('cybDevices.sessions')}>{group.sessions}</TableCell>
                    <TableCell data-label={t('cybDevices.first')}>{formatBeijingTime(group.first_seen)}</TableCell>
                    <TableCell data-label={t('cybDevices.last')}>{formatBeijingTime(group.last_seen)}</TableCell>
                  </TableRow>
                ))}
                {data.groups.length === 0 && <TableRow><TableCell colSpan={6}>{t('cybDevices.noGroups')}</TableCell></TableRow>}
              </TableBody>
            </Table>
          </div>
          <Pagination page={page} pageSize={pageSize} totalItems={data.total} totalPages={Math.ceil(data.total / pageSize)}
            onPageChange={n => { setPage(n); setChosen('') }} />
        </>}
      </StateShell>
      {chosen && <DeviceEvents key={chosen} chosen={chosen} query={query} details={details} close={() => setChosen('')} />}
    </div>
  )
}

function DeviceEvents({ chosen, query, details, close }: { chosen: string; query: DeviceQuery; details: Details; close: () => void }) {
  const { t } = useTranslation()
  const [page, setPage] = useState(1)
  const [version, setVersion] = useState(0)
  const [data, setData] = useState<{ incidents: PromptPolicyIncident[]; total: number }>()
  const [error, setError] = useState('')

  useEffect(() => {
    const controller = new AbortController()
    const selection = chosen === 'unresolved' ? { unresolved: true } : { deviceKey: chosen }
    setData(undefined)
    setError('')
    api.getPromptPolicyIncidents({ ...query, ...selection, page, pageSize }, controller.signal)
      .then(result => { if (!controller.signal.aborted) setData(result) })
      .catch(err => { if (!controller.signal.aborted) setError(getErrorMessage(err)) })
    return () => controller.abort()
  }, [chosen, query, page, version])

  return (
    <section className="space-y-2 rounded-lg border p-3">
      <div className="flex items-center justify-between">
        <h3 className="font-semibold">
          {chosen === 'unresolved' ? t('cybDevices.unresolvedTitle') : t('cybDevices.events', { device: chosen.slice(0, 12) })}
        </h3>
        <Button variant="outline" size="sm" onClick={close}>{t('common.close')}</Button>
      </div>
      <StateShell loading={!data && !error} error={error || null} isEmpty={false} onRetry={() => setVersion(v => v + 1)}>
        {data && <>
          {details(data.incidents)}
          <Pagination page={page} pageSize={pageSize} totalPages={Math.ceil(data.total / pageSize)} totalItems={data.total} onPageChange={setPage} />
        </>}
      </StateShell>
    </section>
  )
}
