import { useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Copy, ExternalLink } from 'lucide-react'
import { writeClipboardText } from '../lib/clipboard'
import { Button } from './ui/button'

export default function OAuthAuthorizationLink({ url }: { url: string }) {
  const { t } = useTranslation()
  const [message, setMessage] = useState('')
  const container = useRef<HTMLDivElement>(null)
  async function copy() {
    try { await writeClipboardText(url, container.current); setMessage(t('common.copied')) }
    catch { setMessage(t('common.copyFailed')) }
  }
  return <div ref={container} className="rounded-xl border border-primary/30 bg-primary/5 px-4 py-3" data-testid="oauth-link">
    <p className="mb-2 text-xs font-semibold text-muted-foreground">{t('accounts.oauthOpenLink')}</p>
    <div className="flex min-w-0 flex-col gap-2 sm:flex-row sm:items-start">
      <a href={url} target="_blank" rel="noopener noreferrer" referrerPolicy="no-referrer" title={url}
        className="inline-flex min-h-10 min-w-0 max-w-full flex-1 items-start gap-1.5 overflow-hidden rounded-lg border bg-background px-3 py-2 text-sm font-semibold text-primary hover:bg-muted/50">
        <ExternalLink className="mt-0.5 size-3.5 shrink-0" />
        <span className="block min-w-0 flex-1 break-all leading-relaxed [overflow-wrap:anywhere]">{url}</span>
      </a>
      <Button type="button" variant="outline" onClick={() => void copy()} className="w-full shrink-0 sm:w-auto">
        <Copy className="size-4" />{t('common.copy')}
      </Button>
    </div>
    {message && <p role="status" className="mt-2 text-xs text-muted-foreground">{message}</p>}
  </div>
}
