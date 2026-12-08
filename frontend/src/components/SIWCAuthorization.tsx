import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { RefreshCw } from 'lucide-react'
import { api, type ProxyRow } from '../api'
import { Button } from './ui/button'
import { ProxyField } from './ProxyField'
import { getErrorMessage } from '../utils/error'
import { isSIWCAuthURL, isSIWCCallback, type SIWCSession, type SIWCRegistration } from '../lib/siwcOAuth'
import OAuthAuthorizationLink from './OAuthAuthorizationLink'

// This is the authorization step in Add Account, not a second account manager.
export default function SIWCAuthorization({ proxies, onBusyChange, initialRegistrationId = '', initialProxyURL = '', accountId, newRegistration = false, activateInference = true, autoStart = false, onAuthorized }: {
  proxies: ProxyRow[]
  onBusyChange: (busy: boolean) => void
  initialRegistrationId?: string
  initialProxyURL?: string
  newRegistration?: boolean
  activateInference?: boolean
  accountId?: number
  autoStart?: boolean
  onAuthorized: (result: SIWCRegistration) => void
}) {
  const { t } = useTranslation()
  const [proxyURL, setProxyURL] = useState(initialProxyURL)
  const [proxyEdited, setProxyEdited] = useState(false)
  const [currentProxies, setCurrentProxies] = useState(proxies)
  const [childPoolEnabled, setChildPoolEnabled] = useState<boolean>()
  const inheritParentProxy = !!accountId && childPoolEnabled === false
  const [session, setSession] = useState<SIWCSession | null>(null)
  const [callback, setCallback] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const mounted = useRef(false)
  const running = useRef(false)
  const started = useRef(false)
  const pending = useRef<string | null>(null)
  useEffect(() => {
    let cancelled = false
    // The Accounts page's original proxy list can predate a completed OAuth
    // import/binding. Refresh counts when this authorization dialog opens.
    void api.listProxies().then((res) => {
      if (!cancelled) {
        setCurrentProxies(res.proxies ?? [])
        setChildPoolEnabled(res.siwc_child_pool_enabled)
      }
    }).catch(() => {})
    return () => { cancelled = true }
  }, [])
  useEffect(() => {
    mounted.current = true
    return () => { mounted.current = false; if (pending.current) void api.cancelSIWCSession(pending.current).catch(() => {}); onBusyChange(false) }
  }, [onBusyChange])
  async function run(task: () => Promise<void>) {
    if (running.current) return
    running.current = true; setBusy(true); onBusyChange(true); setError('')
    try { await task() } catch (err) { if (mounted.current) setError(getErrorMessage(err)) }
    finally { running.current = false; if (mounted.current) { setBusy(false); onBusyChange(false) } }
  }
  const start = () => run(async () => {
    if (pending.current) await api.cancelSIWCSession(pending.current)
    pending.current = null; setSession(null); setCallback('')
    const next = await api.generateSIWCURL({ registration_id: initialRegistrationId || undefined, account_id: accountId, new_registration: newRegistration, proxy_url: !inheritParentProxy && (!accountId || proxyEdited) ? proxyURL.trim() || undefined : undefined })
    if (!mounted.current || !isSIWCAuthURL(next.auth_url)) {
      void api.cancelSIWCSession(next.session_id).catch(() => {})
      if (mounted.current) throw new Error(t('siwc.invalidAuthURL'))
      return
    }
    pending.current = next.session_id; setSession(next)
  })
  useEffect(() => {
    if (autoStart && !started.current) { started.current = true; void start() }
  }, [autoStart])
  const complete = () => run(async () => {
    if (!session || !isSIWCCallback(callback, session)) throw new Error(t('siwc.invalidCallback'))
    const result = await api.exchangeSIWCCode({ session_id: session.session_id, callback_url: callback.trim(), enable_inference: activateInference })
    pending.current = null
    if (mounted.current) onAuthorized(result)
  })
  return <div className="space-y-4" data-testid="siwc-authorization">
    <p className="rounded-xl border bg-muted/30 px-4 py-3 text-sm text-muted-foreground">{t('siwc.description')}</p>
    {error && <p role="alert" className="rounded-lg border border-destructive/30 bg-destructive/5 p-3 text-sm text-destructive break-words">{error}</p>}
    {!session ? <>
      {inheritParentProxy ? <p className="text-sm">{t('accounts.oauthProxyUrl')} · {t('siwcAgentProxies.inherit')}</p>
        : <ProxyField value={proxyURL} onChange={(value) => { setProxyURL(value); setProxyEdited(true) }} proxies={currentProxies} disabled={busy} label={t('accounts.oauthProxyUrl')} />}
      {accountId && !inheritParentProxy && <p className="text-xs text-muted-foreground">{t('siwc.accountProxyHint')}</p>}
      <Button type="button" disabled={busy} onClick={() => void start()}>
        {busy && <RefreshCw className="size-4 animate-spin" />}{t(initialRegistrationId ? 'siwc.reauthorize' : 'siwc.generate')}
      </Button>
    </> : <>
      <OAuthAuthorizationLink url={session.auth_url} />
      <p className="text-sm text-muted-foreground">{t('siwc.callbackHint')}</p>
      <label className="block space-y-2 text-sm font-semibold">
        <span>{t('accounts.oauthCallbackUrlLabel')}</span>
        <textarea value={callback} onChange={(event) => setCallback(event.target.value)} disabled={busy} autoComplete="off" spellCheck={false} className="w-full min-h-24 rounded-lg border bg-background p-3 text-sm font-normal" />
      </label>
      <div className="flex gap-2">
        <Button type="button" disabled={busy || !callback.trim()} onClick={() => void complete()}>{t('siwc.complete')}</Button>
        <Button type="button" variant="outline" disabled={busy} onClick={() => void start()}>{t('siwc.restart')}</Button>
      </div>
    </>}
  </div>
}
