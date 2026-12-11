import { useTranslation } from 'react-i18next'
import { Badge } from './ui/badge'
import type { SIWCAgent } from '../lib/siwcAgents'
import { formatBeijingTime } from '../utils/time'

export default function SIWCAgentRouteBadges({ agent, unavailable }: { agent: SIWCAgent; unavailable?: boolean }) {
  const { t, i18n } = useTranslation()
  const route = agent.model_egress
  const gateway = agent.last_gateway
  const group = agent.route_group
  const prefix = agent.route_label || t(`siwcAgentProxies.${group ?? 'modelEgress'}`)
  const country = route?.country && /^[A-Z]{2}$/.test(route.country)
    ? new Intl.DisplayNames([i18n.resolvedLanguage || 'en'], { type: 'region' }).of(route.country)
    : undefined
  const location = [country, route?.region].filter(Boolean).join(' · ')
  const target = route?.kind === 'proxy'
    ? (group === 'secondary' || group === 'tertiary' ? route.label || location : location || route.label) || t('siwcAgentProxies.proxyNode')
    : route && t(`siwcAgentProxies.egress_${route.kind}`)
  const gatewayName = gateway && `unified-${gateway.server_number}`
  const gatewayInfo = gateway && `${t('siwcAgentProxies.lastServer', { server: gatewayName })} · ${formatBeijingTime(gateway.observed_at)} · ${gateway.transport}`
  return <div className="flex min-w-0 flex-wrap items-center gap-1">
    {(route || group) && <Badge variant="secondary" className="max-w-full" title={[prefix, route?.label, location].filter(Boolean).join(' · ')}>
      <span className="truncate">{[...new Set([prefix, target].filter(Boolean))].join(' · ')}</span>
    </Badge>}
    {gateway ? <Badge variant="outline" className="font-mono" title={gatewayInfo} aria-label={gatewayInfo}>{gatewayName}</Badge>
      : <span className="text-[11px] text-muted-foreground">{t(unavailable ? 'siwcAgentProxies.serverUnavailable' : 'siwcAgentProxies.noServerObserved')}</span>}
  </div>
}
