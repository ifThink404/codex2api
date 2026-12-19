import { useState } from 'react'
import { Settings } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { api, type ProxyPurposePolicy } from '../api'
import { Button } from './ui/button'
import { Switch } from './ui/switch'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from './ui/dialog'
import { getErrorMessage } from '../utils/error'

const purposes: (keyof ProxyPurposePolicy)[] = ['native_refresh', 'siwc_refresh', 'usage', 'personal_credits', 'subscription', 'models']

export default function ProxyPurposeSettings({modelEnabled, modelSaving, onModelToggle}: {
  modelEnabled: boolean; modelSaving: boolean; onModelToggle: (enabled: boolean) => Promise<void>
}) {
  const {t} = useTranslation()
  const [open, setOpen] = useState(false)
  const [policy, setPolicy] = useState<ProxyPurposePolicy | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const load = async () => {
    setBusy(true); setError(''); setPolicy(null)
    try { setPolicy(await api.getProxyPurposePolicy()) } catch(e) { setError(getErrorMessage(e)) } finally { setBusy(false) }
  }
  const save = async (purpose: keyof ProxyPurposePolicy, enabled: boolean) => {
    setBusy(true); setError('')
    try { setPolicy(await api.updateProxyPurposePolicy({[purpose]: enabled})) } catch(e) { setError(getErrorMessage(e)) } finally { setBusy(false) }
  }
  return <>
    <Button variant="outline" aria-label={t('maintenancePolicy.title')} title={t('maintenancePolicy.title')} onClick={() => {setOpen(true); void load()}}><Settings className="size-4" />{t('maintenancePolicy.title')}</Button>
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogContent className="max-w-xl">
        <DialogHeader><DialogTitle>{t('maintenancePolicy.title')}</DialogTitle><DialogDescription>{t('maintenancePolicy.description')}</DialogDescription></DialogHeader>
        <div className="max-h-[65vh] overflow-y-auto divide-y divide-border">
          <div className="flex items-center justify-between gap-4 py-4"><div><div className="font-semibold">{t('proxies.modelProxyEnabled')}</div><p className="mt-1 text-sm text-muted-foreground">{t('maintenancePolicy.modelHint')}</p></div><Switch aria-label={t('proxies.modelProxyEnabled')} checked={modelEnabled} disabled={modelSaving || busy} onCheckedChange={v => void onModelToggle(v)} /></div>
          {policy && purposes.map(purpose => <div key={purpose} className="flex items-center justify-between gap-4 py-4"><div><div className="font-semibold">{t(`maintenancePolicy.${purpose}`)}</div><p className="mt-1 text-sm text-muted-foreground">{t(`maintenancePolicy.${purpose}Hint`)}</p></div><Switch aria-label={t(`maintenancePolicy.${purpose}`)} checked={policy[purpose]} disabled={busy || modelSaving} onCheckedChange={v => void save(purpose, v)} /></div>)}
        </div>
        {busy && <p role="status" className="text-sm text-muted-foreground">{t('maintenancePolicy.saving')}</p>}
        {error && <div role="alert" className="text-sm text-destructive">{error}{!policy && <Button variant="ghost" onClick={() => void load()}>{t('maintenancePolicy.retry')}</Button>}</div>}
        <p className="rounded-lg bg-muted p-3 text-sm text-muted-foreground">{t('maintenancePolicy.footer')}</p>
      </DialogContent>
    </Dialog>
  </>
}
