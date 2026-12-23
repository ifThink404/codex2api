import { useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import './responsive-records.css'
import PageHeader from './PageHeader'
import Pagination from './Pagination'
import Modal from './Modal'
import { StatTile } from './StatTile'
import { Card } from './ui/card'
import { Badge } from './ui/badge'
import { SegmentedPillGroup } from './ui/segmented-pill-group'
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  Bot,
  CheckCircle2,
  CircleAlert,
  Globe,
  GripVertical,
  Network,
  Pencil,
  Plus,
  Power,
  RefreshCw,
  Save,
  Search,
  Trash2,
  Users,
  Zap,
} from 'lucide-react'
import { api } from '../api'
import { getErrorMessage } from '../utils/error'
import { formatBeijingTime } from '../utils/time'
import {
  appliedRouteOrder,
  routeOrderChanged,
  moveLine,
  partitionLines,
  previewAssignments,
  type AgentLine,
  type AgentRouteConfig,
} from '../lib/siwcRouteOrder'
import { Button } from './ui/button'
import { Input } from './ui/input'
import { Switch } from './ui/switch'
import { Select } from './ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from './ui/table'

export default function AgentRouteOrder() {
  const { t } = useTranslation()
  const tr = (key: string) => t('agentRoutes.' + key)
  const [saved, setSaved] = useState<AgentRouteConfig>()
  const [lines, setLines] = useState<AgentLine[]>([])
  const [enabled, setEnabled] = useState(false)
  const [name, setName] = useState(''),
    [url, setURL] = useState('')
  const [search, setSearch] = useState(''),
    [status, setStatus] = useState('all')
  const [memberSearch, setMemberSearch] = useState(''),
    [routeFilter, setRouteFilter] = useState('*'),
    [changed, setChanged] = useState(false)
  const [page, setPage] = useState(0)
  const [error, setError] = useState(''),
    [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false),
    [probe, setProbe] = useState('')
  const [editing, setEditing] = useState('')
  const [editorOpen, setEditorOpen] = useState(false)
  const [editorError, setEditorError] = useState('')
  const [primaryAccount, setPrimaryAccount] = useState('')
  const dragged = useRef(''),
    [dragOver, setDragOver] = useState('')
  const adopt = (c: AgentRouteConfig) => {
    setEditorOpen(false)
    setSaved(c)
    setChanged(false)
    setRouteFilter((id) => (c.lines.some((l) => l.id === id) ? id : '*'))
    setPrimaryAccount((id) => (c.members.some((m) => String(m.account_id) === id) ? id : ''))
    setEditing('')
    setName('')
    setURL('')
    setEnabled(c.enabled)
    setLines(c.lines)
    setPage(0)
    setError('')
  }
  useEffect(() => {
    const ctrl = new AbortController()
    api
      .agentRouteOrder(ctrl.signal)
      .then((c) => {
        if (!ctrl.signal.aborted) adopt(c)
      })
      .catch((e) => {
        if (!ctrl.signal.aborted) setError(getErrorMessage(e))
      })
    return () => ctrl.abort()
  }, [])
  const dirty = !!saved && routeOrderChanged(saved, enabled, lines)
  const preview = useMemo(
    () => previewAssignments(saved?.members ?? [], enabled, lines),
    [saved?.members, enabled, lines],
  )
  const counts = useMemo(() => {
    const map = new Map<string, number>()
    for (const m of preview) map.set(m.next, (map.get(m.next) ?? 0) + 1)
    return map
  }, [preview])
  const accounts = useMemo(
    () => Array.from(new Map(preview.map((m) => [String(m.account_id), m.account])).entries()),
    [preview],
  )
  const text = (l: AgentLine) => {
    if (
      ['primary', 'secondary', 'tertiary'].includes(l.id) &&
      (!l.name || l.endpoint?.endsWith('//' + l.name))
    )
      return t('siwcAgentProxies.' + l.id)
    return l.name || l.id
  }
  const changedURLs = new Set(lines.filter((l) => l.url).map((l) => l.id))
  const isChanged = (m: (typeof preview)[number]) =>
    m.current !== m.next || (enabled && changedURLs.has(m.next))
  const savedNames = new Map(saved?.lines.map((l) => [l.id, text(l)]))
  const names = new Map((saved?.lines ?? []).concat(lines).map((l) => [l.id, text(l)]))
  const routeName = (id: string) =>
    names.get(id) || (['primary', 'secondary', 'tertiary'].includes(id) ? t('siwcAgentProxies.' + id) : '—')
  const lineQuery = search.toLowerCase().trim(),
    query = memberSearch.toLowerCase().trim()
  const visible = lines.filter(
    (l) =>
      (status === 'all' || (status === 'on') === l.enabled) &&
      [text(l), l.endpoint, l.id].join(' ').toLowerCase().includes(lineQuery),
  )
  const filtered = preview.filter(
    (m) =>
      (!changed || isChanged(m)) &&
      (routeFilter === '*' || m.next === routeFilter) &&
      [m.account, m.account_id, m.id, m.label, routeName(m.next), m.gateway ? 'unified-' + m.gateway : '']
        .join(' ')
        .toLowerCase()
        .includes(query),
  )
  const last = Math.max(0, Math.ceil(filtered.length / 25) - 1),
    current = Math.min(page, last)
  const changedCount = preview.filter(isChanged).length
  const update = (fn: (ls: AgentLine[]) => AgentLine[]) => {
    setLines(fn)
    setMessage('')
    setPage(0)
  }
  const reload = async () => {
    setBusy(true)
    try {
      adopt(await api.agentRouteOrder())
      setMessage('')
    } catch (e) {
      setError(getErrorMessage(e))
    } finally {
      setBusy(false)
    }
  }
  const save = async () => {
    if (!saved) return
    setBusy(true)
    setError('')
    setMessage('')
    try {
      const { revision } = await api.saveAgentRouteOrder(saved.revision, enabled, lines)
      adopt(appliedRouteOrder(saved, revision, enabled, lines))
      setMessage(tr('saved'))
      try {
        adopt(await api.agentRouteOrder())
      } catch {
        setError(tr('reloadAfterSave'))
      }
    } catch (e) {
      setError(getErrorMessage(e))
    } finally {
      setBusy(false)
    }
  }
  const test = async (id: string) => {
    if (!saved) return
    setProbe(id)
    setError('')
    try {
      const result = await api.testAgentRoute(
        id,
        saved.revision,
        id === 'primary' ? Number(primaryAccount) : 0,
      )
      setSaved((old) => old && { ...old, probes: { ...old.probes, [id]: result } })
    } catch (e) {
      setError(getErrorMessage(e))
    } finally {
      setProbe('')
    }
  }
  const editLine = (l: AgentLine) => {
    setEditing(l.id)
    setName(text(l))
    setURL('')
    setEditorError('')
    setEditorOpen(true)
  }
  const clearEditor = () => {
    setEditorOpen(false)
    setEditorError('')
    setName('')
    setURL('')
    setEditing('')
  }
  const add = () => {
    const label = name.trim(),
      address = url.trim()
    if (!label || (!editing && !address)) return
    let endpoint = ''
    if (address) {
      try {
        const u = new URL(address)
        if (!['http:', 'https:', 'socks5:', 'socks5h:'].includes(u.protocol) || !u.hostname) throw Error()
        endpoint = u.protocol + '//' + u.host
      } catch {
        setEditorError(tr('invalid'))
        return
      }
    }
    if (editing) {
      update((ls) =>
        ls.map((l) =>
          l.id === editing
            ? { ...l, name: label, ...(address ? { url: address, endpoint, available: true } : {}) }
            : l,
        ),
      )
    } else {
      const bytes = crypto.getRandomValues(new Uint8Array(12))
      const id = 'line-' + Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
      update((ls) =>
        partitionLines([...ls, { id, name: label, url: address, endpoint, enabled: true, available: true }]),
      )
    }
    clearEditor()
    setSearch('')
    setStatus('all')
    setError('')
  }
  const resetDrag = () => {
    dragged.current = ''
    setDragOver('')
  }
  const drop = (id: string) => {
    const source = dragged.current
    if (source) update((ls) => moveLine(ls, source, id))
    resetDrag()
  }
  if (!saved)
    return (
      <div role="status">
        {error || t('common.loading')}
        {error && <Button onClick={reload}>{tr('reload')}</Button>}
      </div>
    )
  return (
    <div className="grid min-w-0 gap-5 sm:gap-6">
      <PageHeader
        title={tr('title')}
        description={tr(enabled ? 'hint' : 'legacyHint')}
        className="mb-0 sm:mb-0"
        actions={
          <>
            <label className="flex h-9 items-center gap-2 rounded-lg border bg-card px-3 text-xs font-medium">
              <Switch
                disabled={busy}
                checked={enabled}
                onCheckedChange={(v) => {
                  setEnabled(v)
                  setMessage('')
                }}
              />
              {tr('enable')}
            </label>
            <Button variant="outline" onClick={reload} disabled={busy || !!probe}>
              <RefreshCw className={busy ? 'animate-spin' : ''} />
              {dirty ? tr('discard') : tr('reload')}
            </Button>
            <Button
              disabled={!dirty || busy || !!probe || editorOpen || (enabled && !lines.some((l) => l.enabled))}
              onClick={save}
            >
              <Save />
              {tr('save')}
            </Button>
          </>
        }
      />
      {error && (
        <p
          role="alert"
          className="flex items-center gap-2 rounded-lg border border-destructive/25 bg-destructive/5 px-3 py-2 text-sm text-destructive"
        >
          <CircleAlert size={16} />
          {error}
        </p>
      )}
      {message && (
        <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground">
          <CheckCircle2 size={16} className="text-emerald-600" />
          {message}
        </p>
      )}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 sm:gap-4">
        <StatTile label={tr('routeCount')} value={lines.length} icon={<Network className="size-4" />} />
        <StatTile
          label={tr('enabledCount')}
          value={lines.filter((l) => l.enabled).length}
          icon={<Power className="size-4" />}
          tone="success"
        />
        <StatTile
          label={tr('owner')}
          value={accounts.length}
          icon={<Users className="size-4" />}
          tone="info"
        />
        <StatTile label={tr('agent')} value={preview.length} icon={<Bot className="size-4" />} />
      </div>
      <fieldset disabled={busy} className="min-w-0">
        <Card className="min-w-0 gap-0 overflow-hidden">
          <div className="flex items-center justify-between gap-2 border-b px-4 py-3">
            <h3 className="flex items-center gap-2 text-sm font-semibold">
              <ArrowUpDown className="size-4 text-muted-foreground" />
              {tr('routeOrder')}
            </h3>
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => {
                clearEditor()
                setEditorOpen(true)
              }}
            >
              <Plus />
              {tr('add')}
            </Button>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
            <label className="relative min-w-0 grow sm:max-w-xs">
              <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                className="h-9 bg-muted/30 pl-9"
                aria-label={tr('searchLine')}
                placeholder={tr('searchLine')}
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </label>
            <SegmentedPillGroup
              value={status}
              onChange={setStatus}
              label={tr('status')}
              options={['all', 'on', 'off'].map((value) => ({ value, label: tr(value) }))}
            />
          </div>
          <Table className="responsive-records">
            <TableHeader className="border-y bg-muted/35">
              <TableRow>
                {['order', 'line', 'status', 'assigned', 'lastTest', 'actions'].map((k) => (
                  <TableHead key={k}>{tr(k)}</TableHead>
                ))}
              </TableRow>
            </TableHeader>
            <TableBody>
              {visible.map((l) => {
                const observed = saved.probes[l.id]
                const result =
                    l.url ||
                    (l.id === 'primary' && primaryAccount && observed?.account_id !== Number(primaryAccount))
                      ? undefined
                      : observed,
                  group = visible.filter((v) => v.enabled === l.enabled),
                  pos = group.indexOf(l)
                return (
                  <TableRow
                    key={l.id}
                    data-route={l.id}
                    className={
                      dragOver === l.id
                        ? 'bg-primary/10 ring-1 ring-inset ring-primary/40'
                        : !l.enabled
                          ? 'bg-muted/20 text-muted-foreground'
                          : ''
                    }
                  >
                    <TableCell>
                      <div className="flex items-center">
                        <Button
                          variant="ghost"
                          size="icon-sm"
                          type="button"
                          data-route-grip
                          className="touch-none cursor-grab text-muted-foreground active:cursor-grabbing"
                          title={tr('drag')}
                          aria-label={tr('drag') + ' ' + text(l)}
                          onPointerDown={(e) => {
                            if (!e.isPrimary || e.button !== 0) return
                            e.preventDefault()
                            dragged.current = l.id
                            e.currentTarget.setPointerCapture(e.pointerId)
                          }}
                          onPointerMove={(e) => {
                            if (dragged.current !== l.id) return
                            const target = document
                              .elementFromPoint(e.clientX, e.clientY)
                              ?.closest<HTMLElement>('[data-route]')?.dataset.route
                            setDragOver(
                              lines.find((v) => v.id === target)?.enabled === l.enabled ? target || '' : '',
                            )
                            if (e.clientY < 32 || e.clientY > window.innerHeight - 32)
                              window.scrollBy(0, e.clientY < 32 ? -24 : 24)
                          }}
                          onPointerUp={(e) => {
                            if (dragged.current !== l.id) return
                            const target = document
                              .elementFromPoint(e.clientX, e.clientY)
                              ?.closest<HTMLElement>('[data-route]')?.dataset.route
                            if (target) drop(target)
                            else resetDrag()
                          }}
                          onPointerCancel={resetDrag}
                          onLostPointerCapture={resetDrag}
                        >
                          <GripVertical size={16} />
                        </Button>
                        <span className="min-w-5 text-center font-mono text-xs font-semibold tabular-nums">
                          {lines.indexOf(l) + 1}
                        </span>
                        <Button
                          size="icon-xs"
                          variant="ghost"
                          aria-label={tr('up') + ' ' + text(l)}
                          disabled={pos === 0}
                          onClick={() => update((ls) => moveLine(ls, l.id, group[pos - 1].id))}
                        >
                          <ArrowUp size={14} />
                        </Button>
                        <Button
                          size="icon-xs"
                          variant="ghost"
                          aria-label={tr('down') + ' ' + text(l)}
                          disabled={pos === group.length - 1}
                          onClick={() => update((ls) => moveLine(ls, l.id, group[pos + 1].id))}
                        >
                          <ArrowDown size={14} />
                        </Button>
                      </div>
                    </TableCell>
                    <TableCell className="max-lg:order-first record-wide">
                      <div title={l.id} className="flex items-center gap-2 font-semibold">
                        <Globe className="size-4 shrink-0 text-muted-foreground" />
                        {text(l)}
                      </div>
                      <small className="block max-w-64 break-all whitespace-normal font-mono text-muted-foreground">
                        {l.endpoint || (l.id === 'primary' ? tr('parent') : tr('unavailable'))}
                      </small>
                    </TableCell>
                    <TableCell data-label={tr('status')}>
                      <Switch
                        aria-label={tr('status') + ' ' + text(l)}
                        checked={l.enabled}
                        onCheckedChange={(v) =>
                          update((ls) =>
                            partitionLines(ls.map((x) => (x.id === l.id ? { ...x, enabled: v } : x))),
                          )
                        }
                      />
                    </TableCell>
                    <TableCell data-label={tr('assigned')}>
                      <Button
                        size="sm"
                        variant="secondary"
                        className="gap-1.5 font-mono tabular-nums"
                        onClick={() => {
                          setRouteFilter(l.id)
                          setPage(0)
                        }}
                      >
                        <Bot className="size-3.5" />
                        {counts.get(l.id) ?? 0}
                      </Button>
                    </TableCell>
                    <TableCell data-label={tr('lastTest')} className="text-xs">
                      {result ? (
                        <>
                          <div>
                            {result.account_id ? '#' + result.account_id + ' · ' : ''}
                            {result.success
                              ? [
                                  result.ip,
                                  result.location || result.region,
                                  result.latency_ms != null ? result.latency_ms + ' ms' : '',
                                ]
                                  .filter(Boolean)
                                  .join(' · ')
                              : tr('failed')}
                          </div>
                          {formatBeijingTime(new Date(result.probe_checked_at).toISOString())}
                        </>
                      ) : (
                        <Badge variant="outline" className="font-normal text-muted-foreground">
                          {t('proxies.filterUntested')}
                        </Badge>
                      )}
                    </TableCell>
                    <TableCell className="record-wide">
                      <div className="flex flex-wrap items-center gap-1">
                        {l.id === 'primary' && (
                          <Select
                            compact
                            className="max-w-36"
                            value={primaryAccount}
                            disabled={!!probe}
                            aria-label={tr('account')}
                            onValueChange={setPrimaryAccount}
                            options={[
                              { value: '', label: tr('account') },
                              ...accounts.map(([id, a]) => ({ value: id, label: '#' + id + ' ' + a })),
                            ]}
                          />
                        )}
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => test(l.id)}
                          disabled={
                            !!probe ||
                            !!l.url ||
                            !saved.lines.some((x) => x.id === l.id) ||
                            !l.available ||
                            (l.id === 'primary' && !primaryAccount)
                          }
                        >
                          <Zap className="size-3.5" />
                          {probe === l.id ? tr('testing') : tr('test')}
                        </Button>
                        <Button
                          size="icon-sm"
                          variant="ghost"
                          title={tr('edit')}
                          aria-label={tr('edit') + ' ' + text(l)}
                          onClick={() => editLine(l)}
                        >
                          <Pencil className="size-3.5" />
                        </Button>
                        {l.id.startsWith('line-') && (
                          <Button
                            size="icon-xs"
                            variant="ghost"
                            aria-label={tr('remove') + ' ' + text(l)}
                            onClick={() => {
                              update((ls) => ls.filter((x) => x.id !== l.id))
                              if (routeFilter === l.id) setRouteFilter('*')
                              if (editing === l.id) clearEditor()
                            }}
                          >
                            <Trash2 size={14} />
                          </Button>
                        )}
                      </div>
                    </TableCell>
                  </TableRow>
                )
              })}
              {!visible.length && (
                <TableRow>
                  <TableCell colSpan={6}>{tr('empty')}</TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </Card>
        <Modal
          show={editorOpen}
          title={editing ? tr('edit') + ' · ' + routeName(editing) : tr('add')}
          onClose={clearEditor}
        >
          <form
            onSubmit={(e) => {
              e.preventDefault()
              add()
            }}
            className="grid gap-4"
          >
            <label className="text-xs">
              {tr('name')}
              <Input
                autoFocus
                required
                value={name}
                maxLength={80}
                onChange={(e) => setName(e.target.value)}
              />
            </label>
            {(!editing || editing.startsWith('line-')) && (
              <label className="text-xs">
                {tr('address')}
                <Input
                  required={!editing}
                  type="password"
                  autoComplete="off"
                  placeholder={editing ? tr('keepAddress') : 'socks5://host:port'}
                  value={url}
                  onChange={(e) => setURL(e.target.value)}
                />
              </label>
            )}

            {editorError && (
              <p role="alert" className="text-sm text-destructive">
                {editorError}
              </p>
            )}
            <div className="flex justify-end gap-2">
              <Button type="button" variant="ghost" onClick={clearEditor}>
                {tr('cancel')}
              </Button>{' '}
              <Button type="submit" disabled={!name.trim() || (!editing && !url.trim())}>
                {editing ? tr('apply') : tr('add')}
              </Button>
            </div>
          </form>
        </Modal>
      </fieldset>
      <section aria-label={tr('preview')}>
        <Card className="min-w-0 gap-0 overflow-hidden">
          <div className="flex items-center justify-between gap-2 border-b px-4 py-3">
            <h3 className="flex items-center gap-2 text-sm font-semibold">
              <Bot className="size-4 text-muted-foreground" />
              {tr('preview')}
            </h3>
            <Badge
              variant="outline"
              className={changedCount ? 'border-amber-500/40 bg-amber-500/10' : 'text-muted-foreground'}
            >
              {tr('changes')} {changedCount}
            </Badge>
          </div>
          <div className="flex flex-wrap items-center gap-2 px-4 py-3">
            <Input
              className="max-w-xs"
              value={memberSearch}
              aria-label={tr('searchMember')}
              placeholder={tr('searchMember')}
              onChange={(e) => {
                setMemberSearch(e.target.value)
                setPage(0)
              }}
            />
            <Select
              compact
              className="w-auto"
              value={routeFilter}
              onValueChange={(v) => {
                setRouteFilter(v)
                setPage(0)
              }}
              options={[
                { value: '*', label: tr('allLines') },
                ...Array.from(
                  new Set([...lines.map((l) => l.id), ...preview.map((m) => m.next).filter(Boolean)]),
                ).map((id) => ({ value: id, label: routeName(id) })),
              ]}
            />
            <label className="flex items-center gap-2 text-xs font-medium">
              <Switch
                checked={changed}
                onCheckedChange={(v) => {
                  setChanged(v)
                  setPage(0)
                }}
              />
              {tr('onlyChanged')}
            </label>
          </div>
          <Table className="responsive-records">
            <TableHeader className="border-y bg-muted/35">
              <TableRow>
                {['owner', 'agent', 'current', 'after', 'gateway'].map((k) => (
                  <TableHead key={k}>{tr(k)}</TableHead>
                ))}
              </TableRow>
            </TableHeader>
            <TableBody>
              {filtered.slice(current * 25, current * 25 + 25).map((m) => (
                <TableRow key={m.id}>
                  <TableCell className="record-wide">
                    <div className="max-w-72 truncate font-medium" title={m.account}>
                      {m.account}
                    </div>
                    <span className="font-mono text-xs text-muted-foreground">#{m.account_id}</span>
                  </TableCell>
                  <TableCell title={m.id} data-label={tr('agent')} className="font-mono text-xs">
                    #{m.index + 1} · {m.label || m.id.slice(0, 8)}
                  </TableCell>
                  <TableCell data-label={tr('current')}>
                    {savedNames.get(m.current) || routeName(m.current)}
                  </TableCell>
                  <TableCell
                    data-label={tr('after')}
                    className={isChanged(m) ? 'font-medium text-primary' : ''}
                  >
                    {routeName(m.next)}
                  </TableCell>
                  <TableCell data-label={tr('gateway')}>
                    {m.gateway ? (
                      <Badge variant="outline" className="font-mono">
                        unified-{m.gateway}
                      </Badge>
                    ) : (
                      '—'
                    )}
                  </TableCell>
                </TableRow>
              ))}
              {!filtered.length && (
                <TableRow>
                  <TableCell colSpan={5}>{tr('empty')}</TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
          <div className="border-t px-4 py-2">
            <Pagination
              page={current + 1}
              totalPages={last + 1}
              pageSize={25}
              totalItems={filtered.length}
              onPageChange={(n) => setPage(n - 1)}
            />
          </div>
        </Card>
      </section>
    </div>
  )
}
