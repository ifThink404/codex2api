export type PersonalCreditEvidence = { status: 'unknown' | 'enabled' | 'disabled' | 'failed'; checked_at?: string; error?: string }
export function personalCreditPresentation(state?: PersonalCreditEvidence) {
  switch (state?.status) {
    case 'enabled': return { label: '上游已开启', className: 'text-emerald-700 bg-emerald-50 dark:text-emerald-300 dark:bg-emerald-950' }
    case 'disabled': return { label: '上游未开启', className: 'text-amber-700 bg-amber-50 dark:text-amber-300 dark:bg-amber-950' }
    case 'failed': return { label: '设置／查询失败', className: 'text-red-700 bg-red-50 dark:text-red-300 dark:bg-red-950' }
    default: return { label: '上游未确认', className: 'text-muted-foreground bg-muted' }
  }
}

export type PersonalCreditDiagnostic = { stage: string; kind: string; http_status?: number; egress: string; proxy_scheme?: string; proxy_host?: string; request_id?: string; upstream_code?: string; upstream_message?: string; upstream_body?: string; body_truncated?: boolean; header_profile?: string; tls_profile?: string; header_attempts?: number; credential_kind: string; account_id_overridden?: boolean }
export function personalCreditDiagnosticSummary(d?: PersonalCreditDiagnostic): string {
 if (!d) return ''
 const stage: Record<string,string> = { query:'查询上游许可',enable:'开启上游许可',disable:'关闭上游许可',verify:'回读确认' }
 const route = d.egress === 'direct' ? '直连' : d.egress === 'proxy' ? `${d.proxy_scheme || '代理'}://${d.proxy_host || '未知地址'}` : d.egress === 'resin' ? 'Resin 出口' : '出口未知'
 const headers = d.header_profile === 'browser' ? '浏览器' : d.header_profile === 'codex' ? 'Codex' : d.header_profile
 const tls = d.tls_profile === 'utls_chrome' ? 'Chrome TLS' : d.tls_profile === 'resin_managed' ? '由 Resin 管理' : d.tls_profile
 return `失败阶段：${stage[d.stage] || d.stage}；请求出口：${route}${headers ? `；请求头：${headers}` : ''}${tls ? `；TLS：${tls}` : ''}${d.header_attempts ? `；请求头尝试：${d.header_attempts} 次` : ''}${d.account_id_overridden ? '；使用了工作区覆盖配置' : ''}${d.request_id ? `；上游请求 ID：${d.request_id}` : ''}`
}

export type SIWCCreditPolicy = { require_full_quota: boolean }
export type CreditWindow = { valid: boolean; percent: number; reset_at: string; updated_at: string }
export type SIWCCreditDiagnostics = {
  runtime: {
    policy: SIWCCreditPolicy; local_enabled: boolean; quota_full: boolean; condition_met: boolean; reason: string
    window_5h: CreditWindow; window_7d: CreditWindow; upstream_limited: boolean; upstream_reset_at: string
  }
  personal_credits: PersonalCreditEvidence & { diagnostic?: PersonalCreditDiagnostic; operation?: string }
  last_reset_at: string; reset_history_available: boolean
  billing_source: 'unknown'; quota_source: 'codex_usage_snapshot'
}

export function creditPolicyReason(reason: string): string {
  const labels: Record<string, string> = {
    legacy: '沿用原有积分顶替限流逻辑', local_disabled_no_probe: '本地积分关闭，不自动查询上游',
    quota_condition_not_met: '有效额度未到 100% 或未知，不用积分顶替本地限流',
    quota_condition_met: '额度已到 100%，满足本地积分使用条件；实际限流仍按原规则处理',
    upstream_limit_active: '额度条件已满足，但上游实际限流仍生效',
  }
  return labels[reason] ?? '状态未确认'
}

export function creditDiagnosticTime(value?: string): string {
  if (!value || value.startsWith('0001-')) return '未知'
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString()
}
