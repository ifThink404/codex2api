import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Network } from 'lucide-react'
import { api, type ProxyRow } from '../api'
import type { LocalProxyRoute } from '../types'
import { formatProxyDisplayURL, formatProxyShortName } from '../lib/accountProxyBinding'
import { getErrorMessage } from '../utils/error'
import { Button } from './ui/button'
import { Select } from './ui/select'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from './ui/dialog'
import { Tooltip, TooltipTrigger, TooltipContent } from './ui/tooltip'

const changedEvent = 'account-local-proxy-changed'

export default function LocalProxyBadge({ accountID, route: initialRoute, purposes }: { accountID: number; route: LocalProxyRoute; purposes: string }) {
  const { t } = useTranslation()
  const [route, setRoute] = useState(initialRoute)
  const [open, setOpen] = useState(false)
  const [proxies, setProxies] = useState<ProxyRow[]>([])
  const [value, setValue] = useState(0)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  useEffect(() => setRoute(initialRoute), [initialRoute])
  useEffect(() => {
    const changed = (event: Event) => {
      const detail = (event as CustomEvent<{ accountID: number; route: LocalProxyRoute }>).detail
      if (detail.accountID === accountID) setRoute(detail.route)
    }
    window.addEventListener(changedEvent, changed)
    return () => window.removeEventListener(changedEvent, changed)
  }, [accountID])
  const load = async () => {
    setOpen(true); setBusy(true); setError(''); setValue(route.proxy_id)
    try { setProxies((await api.listProxies('local')).proxies) }
    catch (e) { setError(getErrorMessage(e)) }
    finally { setBusy(false) }
  }
  const save = async () => {
    setBusy(true); setError('')
    try {
      const updated = await api.setAccountLocalProxy(accountID, value)
      window.dispatchEvent(new CustomEvent(changedEvent, { detail: { accountID, route: updated } }))
      setOpen(false)
    } catch (e) { setError(getErrorMessage(e)) }
    finally { setBusy(false) }
  }
  const text = route.url
    ? `${route.label || formatProxyShortName(null, route.url)}${route.latency_ms > 0 ? ` · ${route.latency_ms}ms` : ''}`
    : t(`localProxy.${route.reason === 'local_pool_no_healthy_proxy' ? 'noHealthy' : route.reason === 'local_pool_empty' ? 'empty' : 'direct'}`)
  const title = [t('localProxy.localPool'), purposes, route.url ? formatProxyDisplayURL(route.url) : text,
    !route.enabled && t('proxyUsage.localPoolDisabledBinding'), t('localProxy.badgeHint')].filter(Boolean).join('\n\n')
  return <>
    <Tooltip>
      <TooltipTrigger asChild>
        <Button type="button" variant="ghost" className="h-auto inline-flex min-w-0 max-w-full items-center gap-1 self-start rounded-md bg-violet-50 px-1.5 py-0.5 text-left text-[10px] font-semibold text-violet-700 ring-1 ring-inset ring-violet-600/20 hover:bg-violet-100 hover:text-violet-700 dark:bg-violet-950 dark:text-violet-300 dark:hover:bg-violet-900 dark:hover:text-violet-300" onClick={event => { event.stopPropagation(); void load() }}>
          <Network className="size-2.5 shrink-0" /><span className="truncate">{t('proxyUsage.localBadge', { proxy: text })}</span>
        </Button>
      </TooltipTrigger>
      <TooltipContent side="top" align="start" sideOffset={6} className="max-w-sm whitespace-pre-line break-words text-left leading-relaxed">{title}</TooltipContent>
    </Tooltip>
    <Dialog open={open} onOpenChange={next => { if (!busy) setOpen(next) }}>
      <DialogContent className="max-w-md" onClick={event => event.stopPropagation()}>
        <DialogHeader><DialogTitle>{t('localProxy.edit', { id: accountID })}</DialogTitle><DialogDescription>{t('localProxy.bindingHint')}</DialogDescription></DialogHeader>
        <label className="space-y-2 text-sm"><span>{t('localProxy.localPool')}</span>
          <Select value={String(value)} onValueChange={next => setValue(Number(next))} disabled={busy} options={[
            { value: '0', label: t('localProxy.automatic') },
            ...proxies.map(proxy => ({ value: String(proxy.id), label: `${formatProxyShortName(proxy, proxy.url)}${!proxy.enabled || proxy.test_status === 'error' ? ` · ${t('localProxy.unhealthy')}` : ''}` })),
          ]} />
        </label>
        {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
        <div className="flex justify-end"><Button onClick={() => void save()} disabled={busy}>{busy ? t('maintenancePolicy.saving') : t('common.save')}</Button></div>
      </DialogContent>
    </Dialog>
  </>
}
