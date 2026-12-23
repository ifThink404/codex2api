import { useEffect, useState } from 'react'
import { api } from '../api'
import { getErrorMessage } from '../utils/error'
import { Switch } from './ui/switch'

export default function CreditQuotaCondition() {
  const [enabled, setEnabled] = useState<boolean | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  useEffect(() => {
    let active = true
    api.getSIWCCreditPolicy().then(value => { if (active) setEnabled(value.require_full_quota) })
      .catch(e => { if (active) setError(getErrorMessage(e)) })
    return () => { active = false }
  }, [])
  const save = async (value: boolean) => {
    setBusy(true); setError('')
    try { setEnabled((await api.updateSIWCCreditPolicy({ require_full_quota: value })).require_full_quota) }
    catch (e) { setError(getErrorMessage(e)) }
    finally { setBusy(false) }
  }
  return <div className="col-span-full space-y-2">
    <label className="flex min-h-[48px] items-center justify-between gap-3 rounded-lg border border-border/60 bg-muted/20 px-3 py-2.5">
      <span className="text-sm font-medium">积分使用须额度达到 100%</span>
      <Switch aria-label="积分使用须额度达到 100%" checked={enabled ?? false} disabled={busy || enabled === null} onCheckedChange={value => void save(value)} />
    </label>
    <p className="text-xs leading-5 text-muted-foreground">开启后，SIWC 账号原有的积分顶替限流判断还须满足有效额度已用到 100%；关闭沿用原逻辑。使用已有记录判断，不自动查询或修改上游积分许可。</p>
    {error && <p role="alert" className="text-xs text-destructive">{error}</p>}
  </div>
}
