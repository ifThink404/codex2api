import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Input } from '@/components/ui/input'
import { Button } from '@/components/ui/button'

export default function ExactStatusFilter({ value, onValueChange, errorsOnly = false }: {
  value: string
  onValueChange: (value: string) => void
  errorsOnly?: boolean
}) {
  const { t } = useTranslation()
  const [draft, setDraft] = useState(/^\d{3}$/.test(value) ? value : '')
  useEffect(() => setDraft(/^\d{3}$/.test(value) ? value : ''), [value])
  return (
    <form className="flex items-center gap-1.5" onSubmit={event => {
      event.preventDefault()
      onValueChange(draft)
    }}>
      <Input
        value={draft}
        onChange={event => setDraft(event.target.value)}
        inputMode="numeric"
        pattern={errorsOnly ? '[45][0-9]{2}' : '[1-5][0-9]{2}'}
        maxLength={3}
        aria-label={t('logSearch.exactStatus')}
        placeholder={t('logSearch.exactStatusPlaceholder')}
        title={t('logSearch.exactStatusHint', { min: errorsOnly ? 400 : 100 })}
        className="h-8 w-36 text-[13px]"
      />
      <Button type="submit" size="sm" variant="outline" className="h-8">{t('logSearch.applyStatus')}</Button>
    </form>
  )
}
