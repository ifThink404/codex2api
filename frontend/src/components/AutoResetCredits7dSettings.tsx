import { useEffect, useState } from 'react'
import { api } from '../api'
import type { AccountRow } from '../types'
import { getErrorMessage } from '../utils/error'
import { Switch } from './ui/switch'

export default function AutoResetCredits7dSettings({ account, onSaved }: { account: AccountRow; onSaved?: () => void }) {
  const [enabled, setEnabled] = useState(account.auto_reset_credits_7d ?? false)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  useEffect(() => setEnabled(account.auto_reset_credits_7d ?? false), [account.id, account.auto_reset_credits_7d])
  const save = async (next: boolean) => {
    if (saving) return
    setSaving(true); setError('')
    try {
      await api.updateAccountCredit(account.id, { auto_reset_credits_7d: next })
      setEnabled(next); onSaved?.()
    } catch (err) { setError(getErrorMessage(err)) }
    finally { setSaving(false) }
  }
  return <div className="mt-5 rounded-2xl border bg-card p-4">
    <label className="flex items-center justify-between gap-4 text-sm font-semibold">
      <span>7 天额度耗尽自动使用重置卡</span>
      <Switch aria-label="7 天额度耗尽自动使用重置卡" checked={enabled} disabled={saving || account.openai_responses_api} onCheckedChange={next => void save(next)} />
    </label>
    <p className="mt-2 text-xs leading-5 text-muted-foreground">默认关闭。仅在账号已启用、同账号 Codex OAuth 查询确认 7 天用量达到 100%，且有可用重置卡时使用一张。5 小时耗尽、月度窗口和普通 429 不会触发；同一窗口不重复使用。</p>
    {account.siwc && !account.codex_oauth_available && <p className="mt-2 text-xs text-amber-700 dark:text-amber-400">需要补充同账号的 Codex OAuth 授权，SIWC 授权不用于查询额度或使用重置卡。</p>}
    {error && <p role="alert" className="mt-2 text-xs text-destructive">{error}</p>}
  </div>
}
