import { useRef, useState } from 'react'
import { api } from '../api'
import type { AccountListSummary } from '../types'
import { useConfirmDialog } from '../hooks/useConfirmDialog'
import { useToast } from '../hooks/useToast'
import { getErrorMessage } from '../utils/error'
import { Switch } from './ui/switch'

type Field = 'credit_enabled' | 'auto_reset_credits_7d'

export default function AccountBulkCreditSwitches({ summary, onChanged }: {
  summary: AccountListSummary | null
  onChanged: () => Promise<unknown>
}) {
  const { confirm, confirmDialog } = useConfirmDialog()
  const { showToast } = useToast()
  const [busy, setBusy] = useState(false)
  const pending = useRef(false)
  const total = summary?.credit_accounts
  const items: { field: Field; label: string; count: number | undefined; effect: string }[] = [
    { field: 'auto_reset_credits_7d', label: '自动使用重置卡', count: summary?.auto_reset_enabled_accounts,
      effect: '开启后，账号在 7 天额度耗尽时可自动消耗重置卡。' },
    { field: 'credit_enabled', label: '使用积分', count: summary?.credit_enabled_accounts,
      effect: '仅修改本地积分使用设置；不查询或修改上游积分许可。已有上游许可的账号满足本地条件时可用积分顶替限流。' },
  ]

  const change = async (item: typeof items[number], enabled: boolean) => {
    if (pending.current || !total) return
    pending.current = true
    setBusy(true)
    let submitted = false
    try {
      const accepted = await confirm({
        title: `确认${enabled ? '开启' : '关闭'}全部账号的「${item.label}」？`,
        description: <div className="space-y-2">
          <p>将批量修改当前全部支持该功能的 Codex / SIWC 账号（列表统计 {total} 个），包括禁用账号，不受当前筛选、分页或勾选影响。</p>
          <p>{enabled ? item.effect : `关闭后，这些账号将停止自动${item.field === 'credit_enabled' ? '使用积分顶替限流' : '在 7 天额度耗尽时使用重置卡'}。`}</p>
          <p>覆盖各账号原有的此项设置；不改变账号启用状态，也不修改未来导入账号的默认值。</p>
        </div>,
        confirmText: `确认全部${enabled ? '开启' : '关闭'}`,
        cancelText: '取消', tone: 'warning',
      })
      if (!accepted) return
      submitted = true
      const result = await api.batchUpdateAccounts({
        selector: { channel: 'codex', credit_accounts_only: true },
        ...(item.field === 'credit_enabled'
          ? { credit_enabled: enabled, credit_skip_usage_window: enabled }
          : { auto_reset_credits_7d: enabled }),
      })
      showToast(`批量修改完成：成功 ${result.success}，失败 ${result.failed}${result.personal_credit_failures?.length ? "；" + result.personal_credit_failures.slice(0, 3).map(item => `账号 ${item.id}：${item.error}`).join("；") : ""}`, result.failed ? 'error' : 'success')
    } catch (error) {
      showToast(`批量修改失败：${getErrorMessage(error)}`, 'error')
    } finally {
      // A failed/aborted HTTP response can still follow partial server writes.
      try {
        if (submitted) await onChanged()
      } finally {
        pending.current = false
        setBusy(false)
      }
    }
  }

  return <>
    <div className="flex flex-wrap items-center gap-2" aria-label="全部账号积分与重置卡设置">
      {items.map(item => {
        const known = total !== undefined && item.count !== undefined
        const mixed = known && item.count! > 0 && item.count! < total!
        const state = !known ? '读取中' : mixed ? '部分开启' : item.count! > 0 ? '全部开启' : '全部关闭'
        return <label key={item.field} className="flex items-center gap-2 rounded-md border border-border bg-muted/20 px-2.5 py-1.5 text-xs"
          title={`${state}${known ? `（${item.count}/${total}）` : ''}；点击后需确认，修改所有账号。`}>
          <span>{item.label}</span>
          <span className="text-muted-foreground">{state}</span>
          <Switch aria-label={`全部账号${item.label}（${state}）`} checked={known && item.count! > 0}
            disabled={busy || !known || !total} onCheckedChange={value => void change(item, value)} />
        </label>
      })}
    </div>
    {confirmDialog}
  </>
}
