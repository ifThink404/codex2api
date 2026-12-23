import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { api } from '../api'
import type { RedisPersistenceSettings as Snapshot } from '../lib/redisPersistence'

const parameters = ['appendonly', 'appendfsync', 'auto-aof-rewrite-percentage', 'auto-aof-rewrite-min-size', 'rdbcompression', 'rdb-save-incremental-fsync', 'aof-rewrite-incremental-fsync']

export default function RedisPersistenceSettings() {
  const { t } = useTranslation()
  const [data, setData] = useState<Snapshot>()
  const [draft, setDraft] = useState<Record<string,string>>({})
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [limits, setLimits] = useState<Record<string,string>>({})
  const load = useCallback(async (signal?: AbortSignal) => {
    const reply = await api.getRedisPersistence(signal)
    if (!signal?.aborted) { setData(reply); setDraft(reply.record?.draft ?? {}); setLimits({}); setError('') }
  }, [])
  useEffect(() => {
    const controller = new AbortController()
    void load(controller.signal).catch(e => { if (!controller.signal.aborted) setError(String(e)) })
    return () => controller.abort()
  }, [load])
  if (!data?.available && !error) return null
  const record = data?.record
  const current = data?.runtime ?? {}
  const label = (key: string) => t('redisPersistence.' + key)
  const update = (key:string, value:string | undefined) => setDraft(prev => {
    const next = { ...prev }
    if (value === undefined) delete next[key]
    else next[key] = value
    return next
  })
  const dirty = JSON.stringify(draft) !== JSON.stringify(record?.draft ?? {})
  const submit = async (action:string) => {
    if (!record) return
    setBusy(true); setError('')
    try { await api.changeRedisPersistence({ revision:record.revision, action, values:action === 'draft' ? draft : undefined }); await load() }
    catch (e) { setError(e instanceof Error ? e.message : String(e)) }
    finally { setBusy(false) }
  }
  const rules = (draft.save ?? current.save ?? '').split(' ').filter(Boolean)
  const editRule = (i:number, value:string) => { const next = [...rules]; next[i] = value; update('save', next.join(' ')) }
  const ruleMode = draft.save === undefined ? 'inherit' : draft.save === '' ? 'off' : 'custom'
  return <details className="rounded-xl border bg-card p-4">
    <summary className="cursor-pointer text-sm font-semibold">{label('title')} <span className="ml-2 text-xs font-normal text-muted-foreground">{record && label(record.operation ? 'pending' : data?.drift ? 'conflict' : record.status)}</span></summary>
    <div className="mt-4 space-y-4">
      {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
      {record && <>
        <div className="flex flex-wrap items-center gap-2 text-sm"><span>{label(data?.managed ? 'managed' : 'readOnly')}</span>
          {data?.read_error && <span className="text-muted-foreground">{label('unavailable')}</span>}
          {record.last_result && <span role="status">{label(record.last_result)}</span>}</div>
        <label className="flex flex-wrap items-center gap-3 text-sm font-medium">{label('save')}
          <Select className="max-w-48" value={ruleMode}
            options={['inherit','custom','off'].map(value => ({ value, label:label(value) }))}
            onValueChange={value => update('save', value === 'inherit' ? undefined : value === 'off' ? '' : current.save || '300 100')} />
        </label>
        {ruleMode !== 'inherit' && current.save !== undefined && <span className="text-xs text-muted-foreground">{label('runtimeRules')} · {current.save || label('off')}</span>}
        {rules.filter((_,i) => i % 2 === 0).map((_,i) => <div key={i} className="flex items-center gap-2 text-xs">
          <Input type="number" min={1} aria-label={label('seconds')} className="w-24" disabled={ruleMode !== 'custom'} value={rules[i*2]} onChange={e => editRule(i*2, e.target.value || '0')} />{label('seconds')}
          <Input type="number" min={0} aria-label={label('changes')} className="w-24" disabled={ruleMode !== 'custom'} value={rules[i*2+1]} onChange={e => editRule(i*2+1,e.target.value || '0')} />{label('changes')}
          {ruleMode === 'custom' && <Button type="button" size="sm" variant="ghost" onClick={() => update('save', rules.filter((_,j) => Math.floor(j/2)!==i).join(' '))}>{label('remove')}</Button>}
        </div>)}
        {ruleMode === 'custom' && <Button type="button" size="sm" variant="outline" onClick={() => update('save',[...rules,'300','100'].join(' '))}>{label('add')}</Button>}
        <details><summary className="cursor-pointer text-sm">{label('advanced')}</summary>
        <div className="mt-3 grid gap-3 sm:grid-cols-2">{parameters.map(k => {
          const numeric = k.startsWith('auto-')
          return <label className="grid gap-1 text-xs" key={k}><span>{label(k)} <span className="text-muted-foreground">({current[k] ?? '—'})</span></span>
          {numeric ? <Input type="number" min={0} placeholder={label('inherit')} value={draft[k] ?? ''} onChange={e => update(k,e.target.value || undefined)} /> :
            <Select value={draft[k] ?? ''} onValueChange={value => update(k, value || undefined)}
              options={[{value:'',label:label('inherit')},...(k === 'appendfsync' ? ['always','everysec','no'] : ['yes','no']).map(value=>({value,label:value}))]} />}</label>
        })}</div></details>
        {(draft.save === '' || draft.appendonly === 'no' || draft.appendfsync === 'no') && <p className="text-xs text-amber-600">{label('durability')}</p>}
        <details><summary className="cursor-pointer text-sm">{label('childLimits')}</summary>
          {data?.child_io?.available ? (['rdb','aof'] as const).map(kind => {
            const observed = data.child_io?.[kind] ?? 'max'
            const value = observed === 'max' ? observed : String(Number(observed) / 1048576)
            return <div className="mt-2 flex items-center gap-3 text-xs" key={kind}>
              <label>{kind.toUpperCase()} · MiB/s <Input className="w-28" value={limits[kind] ?? value} disabled={!data.child_io?.writable} onChange={e=>setLimits(prev=>({...prev,[kind]:e.target.value}))} /></label>
              {data.child_io?.writable && <Button type="button" size="sm" variant="outline" disabled={busy || limits[kind]===undefined || limits[kind]===value} onClick={async()=>{
                setBusy(true); try {await api.changeRedisChildIO({kind,expected:observed,limit:limits[kind]});await load()} catch(e){setError(String(e))} finally {setBusy(false)}
              }}>{label('apply')}</Button>}
            </div>
          }) : <p className="mt-2 text-xs text-muted-foreground">{label('noChildIO')}</p>}
        </details>
        {Object.keys(record.owned ?? {}).filter(k=>draft[k]===undefined).map(k=>
          <div className="text-xs text-muted-foreground" key={k}>{label('restoreInherited')} · {k} = {record.original?.[k] || '""'}</div>)}
        {data?.export && <details><summary className="cursor-pointer text-xs">{label('export')}</summary><pre className="mt-2 overflow-auto rounded bg-muted p-2 text-xs">{data.export}</pre></details>}
        <div className="flex flex-wrap gap-2">
          <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => void load().catch(e=>setError(String(e)))}>{label('refresh')}</Button>
          <Button type="button" size="sm" disabled={busy || !dirty || !!record.operation} onClick={() => void submit('draft')}>{label('saveDraft')}</Button>
          {data?.managed && !record.operation && <>
            <Button type="button" size="sm" disabled={busy || dirty || (!Object.keys(record.draft ?? {}).length && !Object.keys(record.owned ?? {}).length) || !record.baseline} onClick={() => void submit('apply')}>{label('apply')}</Button>
            {!!Object.keys(record.previous ?? {}).length && <Button type="button" size="sm" variant="outline" disabled={busy || dirty} onClick={() => void submit('rollback')}>{label('rollback')}</Button>}
            {data.allow_persist && !!record.applied && <Button type="button" size="sm" variant="outline" title={label('persistAll')} disabled={busy || dirty} onClick={() => void submit('persist')}>{label('persist')}</Button>}
          </>}
          {record.operation && <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => void submit('reconcile')}>{label('reconcile')}</Button>}
        </div>
      </>}
    </div>
  </details>
}
