import { useCallback, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { CheckCircle2 } from 'lucide-react'
import type { ProxyRow } from '../api'
import type { OpenAIGrant } from '../lib/openaiAuthorization'
import CodexOAuthAuthorization from './CodexOAuthAuthorization'
import SIWCAuthorization from './SIWCAuthorization'

export default function OpenAIAuthorizationFlow({ initialMode, proxies, accountId, registrationId, initialProxyURL, onBusyChange, onSaved, onComplete }: {
  initialMode: OpenAIGrant
  proxies: ProxyRow[]
  accountId?: number
  registrationId?: string
  initialProxyURL?: string
  onBusyChange: (busy: boolean) => void
  onSaved: () => void
  onComplete: () => void
}) {
  const { t } = useTranslation()
  const [step, setStep] = useState(initialMode)
  const [target, setTarget] = useState(accountId)
  const [saved, setSaved] = useState<{ kind: OpenAIGrant; email?: string; siwcEnabled?: boolean } | null>(null)
  const busyChange = useCallback((busy: boolean) => onBusyChange(busy), [onBusyChange])
  function completed(kind: OpenAIGrant, id: number | undefined, email?: string, siwcEnabled?: boolean) {
    if (!id) throw new Error(t('siwc.flowMissingAccount'))
    if (target && id !== target) throw new Error(t('siwc.flowAccountMismatch'))
    onSaved()
    if (saved) { onComplete(); return }
    setTarget(id)
    setSaved({ kind, email, siwcEnabled })
    setStep(kind === 'codex' ? 'siwc' : 'codex')
  }
  return <div className="space-y-4" data-testid="openai-authorization-flow">
    {saved && <div role="status" className="space-y-2 rounded-xl border border-emerald-500/25 bg-emerald-500/5 p-4">
      <p className="flex items-center gap-2 font-semibold"><CheckCircle2 className="size-4 shrink-0 text-emerald-600" />{t('siwc.flowSaved', { provider: saved.kind === 'codex' ? 'Codex OAuth' : 'SIWC', email: saved.email || `#${target}` })}</p>
      <p className="text-sm text-muted-foreground">{t(saved.kind === 'codex' ? 'siwc.flowAfterCodex' : saved.siwcEnabled ? 'siwc.flowAfterSIWC' : 'siwc.flowAfterSIWCNotGranted')}</p>
      {saved.kind === 'siwc' && !saved.siwcEnabled && <p className="text-sm text-amber-600">{t('siwc.notGranted')}</p>}
    </div>}
    <p className="text-sm font-semibold">{t(saved ? 'siwc.flowOptionalStep' : 'siwc.flowFirstStep', { provider: step === 'codex' ? 'Codex OAuth' : 'SIWC' })}</p>
    {step === 'codex' ? <CodexOAuthAuthorization key="codex" proxies={proxies} accountId={target} initialProxyURL={saved ? '' : initialProxyURL} autoStart={!!saved}
      onBusyChange={busyChange} onAuthorized={(result) => completed('codex', result.id, result.email)} /> :
      <SIWCAuthorization key="siwc" proxies={proxies} accountId={target} initialRegistrationId={saved ? '' : registrationId} initialProxyURL={saved ? '' : initialProxyURL} autoStart={!!saved}
        onBusyChange={busyChange} onAuthorized={(result) => completed('siwc', result.account_id, result.email, result.inference_enabled)} />}
  </div>
}
