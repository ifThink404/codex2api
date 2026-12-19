import { useTranslation } from 'react-i18next'
import type { SIWCProxyAssignment } from '../lib/siwcProxyBindings'

export default function SIWCAgentProxySummary({ assignment, showIDs = true }: { assignment: SIWCProxyAssignment; showIDs?: boolean }) {
  const { t } = useTranslation()
  const { mode, ids } = assignment
  if (mode === 'inherit') return <span className="block">{t('siwcAgentProxies.inherit')}</span>
  const summary = t(mode === 'manual' ? 'siwcAgentProxies.manualCount' : ids.length ? 'siwcAgentProxies.automaticCount' : 'siwcAgentProxies.unassignedCount', { count: ids.length })
  return <span className="block min-w-0 whitespace-normal">
    <span>{summary}</span>
    {showIDs && ids.length > 0 && <span className="mt-0.5 block break-words font-mono text-[11px] text-muted-foreground" title={ids.map(id => `#${id}`).join(', ')}>
      {ids.slice(0, 5).map(id => `#${id}`).join(', ')}{ids.length > 5 && ` · ${t('siwcAgentProxies.moreExits', { count: ids.length - 5 })}`}
    </span>}
  </span>
}
