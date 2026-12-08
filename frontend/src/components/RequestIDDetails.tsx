import { useRef } from 'react'
import { Copy } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui/button'
import { writeClipboardText } from '../lib/clipboard'
import { useToast } from '../hooks/useToast'

export default function RequestIDDetails({ request_id, newapi_request_id, upstream_request_id }: {
  request_id?: string
  newapi_request_id?: string
  upstream_request_id?: string
}) {
  const { t } = useTranslation()
  const { showToast } = useToast()
  const container = useRef<HTMLDivElement>(null)
  const values = [
    ['forwardedRequestID', newapi_request_id],
    ['gatewayRequestID', request_id],
    ['upstreamRequestID', upstream_request_id],
  ].filter((entry): entry is [string, string] => Boolean(entry[1]))
  if (!values.length) return null
  return (
    <div ref={container} className="space-y-2 rounded-lg border bg-muted/20 p-3">
      {values.map(([kind, value]) => <div key={kind} className="flex min-w-0 items-center gap-2 text-xs">
        <span className="w-28 shrink-0 text-muted-foreground">{t(`logSearch.${kind}`)}</span>
        <span className="min-w-0 flex-1 break-all font-geist-mono">{value}</span>
        <Button type="button" variant="ghost" size="icon" className="size-7 shrink-0" aria-label={t('logSearch.copyID', { kind: t(`logSearch.${kind}`) })} onClick={async () => {
          try {
            await writeClipboardText(value, container.current)
            showToast(t('opsErrors.copySuccess'))
          } catch { showToast(t('opsErrors.copyFailed'), 'error') }
        }}><Copy className="size-3.5" /></Button>
      </div>)}
    </div>
  )
}
