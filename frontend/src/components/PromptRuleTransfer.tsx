import { useRef, useState } from 'react'
import { Download, Upload } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { api } from '../api'
import type { PromptFilterRulesResponse, PromptRuleBundle } from '../types'
import { useConfirmDialog } from '../hooks/useConfirmDialog'
import { useToast } from '../hooks/useToast'
import { getErrorMessage } from '../utils/error'
import { Button } from './ui/button'

export default function PromptRuleTransfer({ disabled, onImported }: {
  disabled: boolean
  onImported: (rules: PromptFilterRulesResponse) => void
}) {
  const { t } = useTranslation()
  const { showToast } = useToast()
  const { confirm, confirmDialog } = useConfirmDialog()
  const input = useRef<HTMLInputElement>(null)
  const running = useRef(false)
  const [busy, setBusy] = useState(false)

  const exportRules = async () => {
    if (running.current || disabled) return
    running.current = true
    setBusy(true)
    try {
      const { bundle } = await api.exportPromptFilterRules()
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = 'codex2api-prompt-rules.json'
      document.body.appendChild(link)
      link.click()
      link.remove()
      window.setTimeout(() => URL.revokeObjectURL(url), 1000)
    } catch (error) {
      showToast(getErrorMessage(error), 'error')
    } finally {
      running.current = false
      setBusy(false)
    }
  }

  const importRules = async (file: File) => {
    if (running.current || disabled) return
    running.current = true
    setBusy(true)
    try {
      // Leave room for the request envelope within the server's 8 MiB limit.
      if (file.size > 8 * 1024 * 1024 - 1024) throw new Error(t('ruleTransfer.tooLarge'))
      const bundle: PromptRuleBundle = JSON.parse((await file.text()).replace(/^\uFEFF/, ''))
      if (!bundle || bundle.format !== 'codex2api-prompt-rules' || bundle.version !== 1
        || !Array.isArray(bundle.custom_patterns) || !Array.isArray(bundle.builtin_overrides)
        || !Array.isArray(bundle.disabled_patterns)) throw new Error(t('ruleTransfer.invalid'))
      const current = await api.exportPromptFilterRules()
      const approved = await confirm({
        title: t('ruleTransfer.confirmTitle'),
        description: t('ruleTransfer.confirmDescription', {
          custom: bundle.custom_patterns.length, builtin: bundle.builtin_overrides.length,
          disabled: bundle.disabled_patterns.length, currentCustom: current.bundle.custom_patterns.length,
          currentBuiltin: current.bundle.builtin_overrides.length, currentDisabled: current.bundle.disabled_patterns.length,
        }),
        confirmText: t('ruleTransfer.replace'),
        tone: 'warning',
      })
      if (!approved) return
      const rules = await api.importPromptFilterRules(bundle, current.revision)
      onImported(rules)
      showToast(t('ruleTransfer.success'), 'success')
    } catch (error) {
      showToast(getErrorMessage(error), 'error')
    } finally {
      running.current = false
      setBusy(false)
    }
  }

  return <>
    {confirmDialog}
    <input ref={input} type="file" accept=".json,application/json" className="hidden" aria-label={t('ruleTransfer.import')} onChange={(event) => {
      const file = event.target.files?.[0]
      event.target.value = ''
      if (file) void importRules(file)
    }} />
    <Button variant="outline" disabled={disabled || busy} onClick={() => void exportRules()}><Download className="size-4" />{t('ruleTransfer.export')}</Button>
    <Button variant="outline" disabled={disabled || busy} onClick={() => input.current?.click()}><Upload className="size-4" />{t('ruleTransfer.import')}</Button>
  </>
}
