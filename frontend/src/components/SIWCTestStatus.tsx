import { useTranslation } from 'react-i18next'

type Props = { account: { cooldown_reason?: string; cooldown_until?: string; siwc_usage_probe_status?: number; siwc?: boolean; siwc_enabled?: boolean; siwc_agent_count?: number; siwc_agent_available?: number; siwc_test_result?: {
  status: string; at: string; model: string; transport?: string; error?: string; websocket_close_code?: number
} } }

export default function SIWCTestStatus({ account }: Props) {
  const { t } = useTranslation()
  if (!account.siwc) return null
  const result = account.siwc_test_result
  if ((!result && !account.siwc_enabled) || result?.status === 'rate_limited' ||
      account.siwc_usage_probe_status === 401 || account.siwc_usage_probe_status === 429 ||
      (account.cooldown_reason === 'siwc_usage_limit' && Date.parse(account.cooldown_until || '') > Date.now())) return null
  const success = result?.status === 'success'
  const label = !result ? 'siwc.testPending'
    : success ? 'siwc.testPassed'
    : result.status === 'siwc_unavailable' ? 'siwc.testUnavailable'
    : result.status === 'banned' ? 'siwc.testAuthorizationFailed'
    : 'siwc.testFailed'
  const detail = result ? [result.model, result.transport?.toUpperCase(), result.at,
    result.websocket_close_code ? `WS ${result.websocket_close_code}` : '', result.error].filter(Boolean).join('\n') : t('siwc.testPendingHint')
  return <span title={detail} className={`block min-w-0 max-w-full basis-full whitespace-normal break-words text-xs ${!result ? 'text-muted-foreground' : success ? 'text-emerald-600' : 'text-amber-600'}`}>
    {t(label)}
  </span>
}
