import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { RefreshCw } from 'lucide-react'
import { api, type ProxyRow } from '../api'
import type { OAuthExchangeResponse, OAuthURLResponse } from '../types'
import { parseCodexOAuthCallback } from '../lib/openaiAuthorization'
import { getErrorMessage } from '../utils/error'
import OAuthAuthorizationLink from './OAuthAuthorizationLink'
import { ProxyField } from './ProxyField'
import { Button } from './ui/button'
import { Input } from './ui/input'

export default function CodexOAuthAuthorization({ proxies, accountId, initialProxyURL = '', autoStart = false, onBusyChange, onAuthorized }: {
  proxies: ProxyRow[]
  accountId?: number
  initialProxyURL?: string
  autoStart?: boolean
  onBusyChange: (busy: boolean) => void
  onAuthorized: (result: OAuthExchangeResponse) => void
}) {
  const { t } = useTranslation()
  const [proxyURL, setProxyURL] = useState(initialProxyURL)
  const [proxyEdited, setProxyEdited] = useState(false)
  const [name, setName] = useState('')
  const [session, setSession] = useState<OAuthURLResponse | null>(null)
  const [callback, setCallback] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const mounted = useRef(false)
  const running = useRef(false)
  const started = useRef(false)
  const pending = useRef<string | null>(null)
  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
      if (pending.current) void api.cancelOAuthSession(pending.current).catch(() => {})
      onBusyChange(false)
    }
  }, [onBusyChange])
  async function run(task: () => Promise<void>) {
    if (running.current) return
    running.current = true; setBusy(true); onBusyChange(true); setError('')
    try { await task() } catch (err) { if (mounted.current) setError(getErrorMessage(err)) }
    finally { running.current = false; if (mounted.current) { setBusy(false); onBusyChange(false) } }
  }
  const start = () => run(async () => {
    if (pending.current) await api.cancelOAuthSession(pending.current)
    pending.current = null; setSession(null); setCallback('')
    const next = await api.generateOAuthURL({ account_id: accountId, proxy_url: !accountId || proxyEdited ? proxyURL.trim() || undefined : undefined })
    let valid = false
    try {
      const url = new URL(next.auth_url)
      valid = url.origin === 'https://auth.openai.com' && url.pathname === '/oauth/authorize' && !url.username && !url.password
    } catch { /* Reject a malformed link and cancel the server session. */ }
    if (!mounted.current || !valid) {
      void api.cancelOAuthSession(next.session_id).catch(() => {})
      if (mounted.current) throw new Error(t('siwc.invalidAuthURL'))
      return
    }
    pending.current = next.session_id; setSession(next)
  })
  useEffect(() => {
    if (autoStart && !started.current) { started.current = true; void start() }
  }, [autoStart])
  const complete = () => run(async () => {
    if (!session) return
    const parsed = parseCodexOAuthCallback(callback, session.auth_url)
    if (!parsed) throw new Error(t('accounts.oauthParseError'))
    const request = { session_id: session.session_id, ...parsed }
    const result = accountId ? await api.updateOAuthAccount(accountId, request) : await api.exchangeOAuthCode({ ...request, name: name.trim() || undefined })
    pending.current = null
    if (mounted.current) onAuthorized(result)
  })
  return <div className="space-y-4" data-testid="codex-authorization">
    {error && <p role="alert" className="rounded-lg border border-destructive/30 bg-destructive/5 p-3 text-sm text-destructive break-words">{error}</p>}
    {!session ? <>
      <p className="rounded-xl border bg-muted/30 px-4 py-3 text-sm text-muted-foreground">{t('accounts.oauthStep1Desc')}</p>
      {!accountId && <label className="block space-y-2 text-sm font-semibold"><span>{t('accounts.oauthNameLabel')}</span><Input value={name} onChange={(event) => setName(event.target.value)} placeholder={t('accounts.oauthNamePlaceholder')} disabled={busy} /></label>}
      <ProxyField value={proxyURL} onChange={(value) => { setProxyURL(value); setProxyEdited(true) }} proxies={proxies} disabled={busy} label={t('accounts.oauthProxyUrl')} />
      {accountId && <p className="text-xs text-muted-foreground">{t('siwc.accountProxyHint')}</p>}
      <Button type="button" onClick={() => void start()} disabled={busy}>{busy && <RefreshCw className="size-4 animate-spin" />}{t('accounts.oauthGenerateBtn')}</Button>
    </> : <>
      <p className="rounded-xl border bg-muted/30 px-4 py-3 text-sm text-muted-foreground">{t('accounts.oauthStep2Desc')}</p>
      <OAuthAuthorizationLink url={session.auth_url} />
      <label className="block space-y-2 text-sm font-semibold"><span>{t('accounts.oauthCallbackUrlLabel')}</span>
        <textarea value={callback} onChange={(event) => setCallback(event.target.value)} disabled={busy} autoComplete="off" spellCheck={false} placeholder={t('accounts.oauthCallbackUrlPlaceholder')} className="w-full min-h-24 rounded-lg border bg-background p-3 text-sm font-normal" />
      </label>
      <div className="flex flex-wrap gap-2">
        <Button type="button" disabled={busy || !callback.trim()} onClick={() => void complete()}>{t('accounts.oauthCompleteBtn')}</Button>
        <Button type="button" variant="outline" disabled={busy} onClick={() => void start()}>{t('siwc.restart')}</Button>
      </div>
    </>}
  </div>
}
