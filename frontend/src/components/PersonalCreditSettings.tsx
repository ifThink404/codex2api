import { useEffect, useRef, useState } from 'react'
import type { AccountRow } from '../types'
import { api } from '../api'
import { Switch } from './ui/switch'
import { Button } from './ui/button'
import { getErrorMessage } from '../utils/error'
import { personalCreditPresentation, personalCreditDiagnosticSummary, type SIWCCreditDiagnostics as Diagnostic } from '../lib/personalCredits'
import SIWCCreditDiagnostics from './SIWCCreditDiagnostics'

export function PersonalCreditStatus({ account }: { account: AccountRow }) {
  if (!account.siwc && !account.siwc_enabled) return null
  const view = personalCreditPresentation(account.personal_credits)
  return <span className={`ml-1 rounded px-1 text-[10px] ${view.className}`} title={[view.label, account.personal_credits?.error, account.personal_credits?.checked_at && `最后确认：${account.personal_credits.checked_at}`, `本地积分使用：${account.credit_enabled && account.credit_skip_usage_window ? '开启' : '关闭'}`].filter(Boolean).join('；')}>{view.label}</span>
}

export default function PersonalCreditSettings({ account, onSaved }: { account: AccountRow; onSaved?: () => void }) {
  const [current, setCurrent] = useState(account)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [diagnostic, setDiagnostic] = useState<Diagnostic | null>(null)
  const pending = useRef(false)
  const identity = useRef(account.id)
  identity.current = account.id
  useEffect(() => { setCurrent(account); setError('') }, [account])
  useEffect(() => {
    let active = true
    setDiagnostic(null)
    if (account.siwc || account.siwc_enabled) api.getSIWCCreditDiagnostics(account.id).then(v => { if (active) setDiagnostic(v) }).catch(e => { if (active) setError(getErrorMessage(e)) })
    return () => { active = false }
  }, [account.id, account.siwc, account.siwc_enabled])
  if (!account.siwc && !account.siwc_enabled) return null
  const enabled = !!current.credit_enabled && !!current.credit_skip_usage_window
  const perform = async (action: boolean | 'enable' | 'disable' | 'refresh') => {
    if (pending.current) return
    const id = account.id
    pending.current = true; setBusy(true); setError('')
    try {
      if (typeof action === 'boolean') await api.updateAccountCredit(id, { credit_enabled: action, credit_skip_usage_window: action })
      else await api.personalCreditsAction(id, action)
    } catch (err) { if (identity.current === id) setError(getErrorMessage(err)) }
    finally {
      // Local detail read only; never automatically query the upstream setting.
      const [next, info] = await Promise.allSettled([api.getAccount(id), api.getSIWCCreditDiagnostics(id)])
      if (identity.current === id) {
        if (next.status === 'fulfilled') setCurrent(next.value)
        else setError(value => value || '状态刷新失败，请重新打开账号详情')
        if (info.status === 'fulfilled') setDiagnostic(info.value)
        else { setDiagnostic(null); setError(value => value || '诊断信息读取失败，请重新打开账号详情') }
      }
      pending.current = false; setBusy(false); onSaved?.()
    }
  }
  return <section className="space-y-3 rounded-xl border border-border p-4">
    <h3 className="font-semibold">积分使用设置</h3>
    <label className="flex items-center justify-between gap-3"><span>使用积分顶替限流</span><Switch aria-label="使用积分顶替限流" checked={enabled} disabled={busy} onCheckedChange={value => void perform(value)} /></label>
    <p className="text-xs text-muted-foreground">仅修改本地积分使用设置，不查询或修改上游积分许可，也不额外探测额度。</p>
    <label className="flex items-center justify-between gap-3"><span>上游允许使用积分</span><Switch aria-label="上游允许使用积分" checked={current.personal_credits?.status === 'enabled'} disabled={busy || (current.personal_credits?.status !== 'enabled' && current.personal_credits?.status !== 'disabled')} onCheckedChange={value => void perform(value ? 'enable' : 'disable')} /></label>
    <p className="text-xs text-muted-foreground">仅手动操作此处才修改上游许可。关闭时同时关闭本地积分；回读确认成功后才更新显示。</p>
    <div className="text-sm">本地：{enabled ? '允许' : '关闭'} <PersonalCreditStatus account={current} /></div>
    {current.personal_credits?.checked_at && <p className="text-xs text-muted-foreground">上次查询：{new Date(current.personal_credits.checked_at).toLocaleString()}</p>}
    {(error || current.personal_credits?.error) && <p role="alert" className="text-xs text-red-600">{error || current.personal_credits?.error}</p>}
    {current.personal_credits?.diagnostic && <p className="break-all text-xs text-muted-foreground">{personalCreditDiagnosticSummary(current.personal_credits.diagnostic)}</p>}
    {current.personal_credits?.diagnostic?.upstream_body && <details className="text-xs">
      <summary className="cursor-pointer">上游错误原文（已脱敏{current.personal_credits.diagnostic.body_truncated ? '，内容已截断' : ''}）</summary>
      <pre className="mt-2 max-h-64 overflow-auto whitespace-pre-wrap break-all rounded bg-muted p-3 select-text">{current.personal_credits.diagnostic.upstream_body}</pre>
    </details>}
    <div className="flex gap-2">
      {current.personal_credits?.status !== 'enabled' && current.personal_credits?.status !== 'disabled' && <>
        <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => void perform('enable')}>手动开启上游／重试</Button>
        <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => void perform('disable')}>手动关闭上游／重试</Button>
      </>}
      <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => void perform('refresh')}>{busy ? '处理中…' : '刷新上游状态'}</Button>
    </div>
    {diagnostic && <SIWCCreditDiagnostics data={diagnostic} />}
    <p className="text-xs text-muted-foreground">页面刷新只读取本地诊断，上游状态只在手动操作后更新。</p>
  </section>
}
