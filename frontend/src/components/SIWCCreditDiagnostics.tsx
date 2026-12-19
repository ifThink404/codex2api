import { creditDiagnosticTime, creditPolicyReason, type SIWCCreditDiagnostics as Diagnostic } from '../lib/personalCredits'

export default function SIWCCreditDiagnostics({ data }: { data: Diagnostic }) {
  const v = data.runtime
  return <details className="rounded-lg border border-border p-3 text-xs">
    <summary className="cursor-pointer font-medium">积分与额度排查</summary>
    <p className="mt-3">{creditPolicyReason(v.reason)}</p>
    <div className="mt-3 overflow-x-auto"><table className="w-full text-left"><thead><tr className="border-b border-border"><th className="py-2 pr-3">额度窗口</th><th className="pr-3">已使用</th><th className="pr-3">重置时间</th><th>快照时间</th></tr></thead><tbody>
      {([['5h', v.window_5h], ['7d／长窗口', v.window_7d]] as const).map(([label, w]) => <tr key={label} className="border-b border-border"><td className="py-2 pr-3">{label}</td><td className="pr-3">{w.valid ? `${w.percent}%` : '未知'}</td><td className="pr-3">{creditDiagnosticTime(w.reset_at)}</td><td>{creditDiagnosticTime(w.updated_at)}</td></tr>)}
    </tbody></table></div>
    <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-4 gap-y-2">
      <dt className="text-muted-foreground">本地额度条件</dt><dd>{!v.policy.require_full_quota ? '关闭，沿用原逻辑' : v.condition_met ? '已满足' : '未满足'}</dd>
      <dt className="text-muted-foreground">上游实际限流</dt><dd>{v.upstream_limited ? `暂停中，已知恢复时间：${creditDiagnosticTime(v.upstream_reset_at)}` : '未记录有效限流'}</dd>
      <dt className="text-muted-foreground">最近 7 天的重置</dt><dd>{data.reset_history_available ? data.last_reset_at ? creditDiagnosticTime(data.last_reset_at) : '无记录' : '查询失败'}</dd>
      <dt className="text-muted-foreground">上游积分许可</dt><dd>仅手动管理，不自动查询或修改</dd>
    </dl>
    <p className="mt-3 text-muted-foreground">额度来自 Codex 快照，可能不同于应用自身的上游限额。积分许可仅表示允许扣费，不能据此确认每次请求实际使用了积分还是额度。</p>
  </details>
}
