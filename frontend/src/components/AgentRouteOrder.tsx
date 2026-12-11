import { useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ArrowDown, ArrowUp, GripVertical, Trash2 } from 'lucide-react'
import { api } from '../api'
import { getErrorMessage } from '../utils/error'
import { formatBeijingTime } from '../utils/time'
import {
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
  const nameField = useRef<HTMLInputElement>(null)
  const [primaryAccount, setPrimaryAccount] = useState('')
  const dragged = useRef(''),
    [dragOver, setDragOver] = useState('')
  const adopt = (c: AgentRouteConfig) => {
    setSaved(c)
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
  const dirty = !!saved && (enabled !== saved.enabled || lines !== saved.lines)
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
  const text = (l: AgentLine) =>
    l.name || (['primary', 'secondary', 'tertiary'].includes(l.id) ? t('siwcAgentProxies.' + l.id) : l.id)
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
      await api.saveAgentRouteOrder(saved.revision, enabled, lines)
      adopt(await api.agentRouteOrder())
      setMessage(tr('saved'))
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
    nameField.current?.focus()
  }
  const clearEditor = () => {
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
        setError(tr('invalid'))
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
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold">{tr('title')}</h2>
          <p className="text-sm text-muted-foreground">{tr('hint')}</p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" onClick={reload} disabled={busy || !!probe}>
            {dirty ? tr('discard') : tr('reload')}
          </Button>
          <Button
            onClick={save}
            disabled={!dirty || busy || !!probe || !!editing || (enabled && !lines.some((l) => l.enabled))}
          >
            {tr('save')}
          </Button>
        </div>
      </div>
      {error && (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      )}
      {message && <p role="status">{message}</p>}
      <fieldset disabled={busy} className="space-y-4">
        <label className="flex items-center gap-2 font-medium">
          <Switch
            checked={enabled}
            onCheckedChange={(v) => {
              setEnabled(v)
              setMessage('')
            }}
          />
          {tr('enable')}
        </label>
        <div className="flex flex-wrap gap-2">
          <Input
            className="max-w-xs"
            aria-label={tr('searchLine')}
            placeholder={tr('searchLine')}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <Select
            value={status}
            aria-label={tr('status')}
            onValueChange={setStatus}
            options={['all', 'on', 'off'].map((value) => ({ value, label: tr(value) }))}
          />
        </div>
        <div className="overflow-auto rounded-lg border">
          <Table>
            <TableHeader>
              <TableRow>
                {['order', 'line', 'status', 'assigned', 'lastTest', 'actions'].map((k) => (
                  <TableHead key={k}>{tr(k)}</TableHead>
                ))}
              </TableRow>
            </TableHeader>
            <TableBody>
              {visible.map((l) => {
                const result = saved.probes[l.id],
                  group = visible.filter((v) => v.enabled === l.enabled),
                  pos = group.indexOf(l)
                return (
                  <TableRow key={l.id} data-route={l.id} className={dragOver === l.id ? 'bg-muted' : ''}>
                    <TableCell>
                      <div className="flex items-center">
                        <button
                          type="button"
                          data-route-grip
                          className="touch-none cursor-grab"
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
                        </button>
                        <span className="px-1 tabular-nums">{lines.indexOf(l) + 1}</span>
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
                    <TableCell>
                      <div title={l.id}>{text(l)}</div>
                      <small className="text-muted-foreground">
                        {l.endpoint || (l.id === 'primary' ? tr('parent') : tr('unavailable'))}
                      </small>
                    </TableCell>
                    <TableCell>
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
                    <TableCell>
                      <button
                        className="text-primary underline"
                        onClick={() => {
                          setRouteFilter(l.id)
                          setPage(0)
                        }}
                      >
                        {counts.get(l.id) ?? 0}
                      </button>
                    </TableCell>
                    <TableCell className="text-xs">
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
                        '—'
                      )}
                    </TableCell>
                    <TableCell>
                      <div className="flex flex-wrap items-center gap-1">
                        {l.id === 'primary' && (
                          <Select
                            compact
                            value={primaryAccount}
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
                          {probe === l.id ? tr('testing') : tr('test')}
                        </Button>
                        <Button size="sm" variant="ghost" onClick={() => editLine(l)}>
                          {tr('edit')}
                        </Button>
                        {l.id.startsWith('line-') && (
                          <Button
                            size="icon-xs"
                            variant="ghost"
                            aria-label={tr('remove') + ' ' + text(l)}
                            onClick={() => {
                              update((ls) => ls.filter((x) => x.id !== l.id))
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
        </div>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            add()
          }}
          className="flex flex-wrap items-end gap-2"
        >
          <label className="text-xs">
            {tr('name')}
            <Input
              ref={nameField}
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
          <Button type="submit" variant="outline" disabled={!name.trim() || (!editing && !url.trim())}>
            {editing ? tr('apply') : tr('add')}
          </Button>
          {editing && (
            <Button type="button" variant="ghost" onClick={clearEditor}>
              {tr('cancel')}
            </Button>
          )}
        </form>
      </fieldset>
      <section className="space-y-3">
        <h3 className="font-semibold">
          {tr('preview')} · {tr('changes')} {changedCount}
        </h3>
        <div className="flex flex-wrap items-center gap-2">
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
          <label className="flex gap-1 text-sm">
            <input
              type="checkbox"
              checked={changed}
              onChange={(e) => {
                setChanged(e.target.checked)
                setPage(0)
              }}
            />
            {tr('onlyChanged')}
          </label>
        </div>
        <Table>
          <TableHeader>
            <TableRow>
              {['owner', 'agent', 'current', 'after', 'gateway'].map((k) => (
                <TableHead key={k}>{tr(k)}</TableHead>
              ))}
            </TableRow>
          </TableHeader>
          <TableBody>
            {filtered.slice(current * 25, current * 25 + 25).map((m) => (
              <TableRow key={m.id}>
                <TableCell>
                  #{m.account_id} {m.account}
                </TableCell>
                <TableCell title={m.id}>
                  #{m.index + 1} · {m.label || m.id.slice(0, 8)}
                </TableCell>
                <TableCell>{savedNames.get(m.current) || routeName(m.current)}</TableCell>
                <TableCell className={isChanged(m) ? 'font-medium text-primary' : ''}>
                  {routeName(m.next)}
                </TableCell>
                <TableCell>{m.gateway ? 'unified-' + m.gateway : '—'}</TableCell>
              </TableRow>
            ))}
            {!filtered.length && (
              <TableRow>
                <TableCell colSpan={5}>{tr('empty')}</TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
        <div className="flex items-center gap-2">
          <Button size="sm" variant="outline" disabled={current === 0} onClick={() => setPage(current - 1)}>
            {tr('prev')}
          </Button>
          <span>
            {current + 1} / {last + 1} · {filtered.length}
          </span>
          <Button
            size="sm"
            variant="outline"
            disabled={current === last}
            onClick={() => setPage(current + 1)}
          >
            {tr('next')}
          </Button>
        </div>
      </section>
    </div>
  )
}
