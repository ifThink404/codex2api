import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { api, type ProxyPurposePolicy } from '../api'
import type { ProxyBindingAccount } from '../lib/accountProxyBinding'
import { TooltipProvider } from './ui/tooltip'

const purposes = ['native_refresh', 'siwc_refresh', 'usage', 'personal_credits', 'subscription', 'models'] as const

type PurposeState =
  | { status: 'loading' | 'error' }
  | { status: 'ready'; modelEnabled: boolean; policy: ProxyPurposePolicy }

const PurposeContext = createContext<PurposeState>({ status: 'loading' })

// One snapshot for the entire account page, including child rows and dialogs.
// Returning from another tab refreshes it without polling for every proxy badge.
export function AccountProxyPurposesProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<PurposeState>({ status: 'loading' })
  useEffect(() => {
    let cancelled = false
    let pending = false
    const load = async () => {
      if (pending) return
      pending = true
      setState({ status: 'loading' })
      try {
        const [settings, policy] = await Promise.all([api.getSettings(), api.getProxyPurposePolicy()])
        if (typeof settings.model_proxy_enabled !== 'boolean' || purposes.some(key => typeof policy[key] !== 'boolean')) {
          throw new Error('Incomplete proxy purpose settings')
        }
        if (!cancelled) setState({ status: 'ready', modelEnabled: settings.model_proxy_enabled, policy })
      } catch {
        if (!cancelled) setState({ status: 'error' })
      } finally {
        pending = false
      }
    }
    const onFocus = () => { void load() }
    void load()
    window.addEventListener('focus', onFocus)
    return () => {
      cancelled = true
      window.removeEventListener('focus', onFocus)
    }
  }, [])

  return <PurposeContext.Provider value={state}>
    <TooltipProvider delayDuration={250}>{children}</TooltipProvider>
  </PurposeContext.Provider>
}

export function useAccountProxyPurposes(account: ProxyBindingAccount | null | undefined) {
  const state = useContext(PurposeContext)
  const { t } = useTranslation()
  if (state.status !== 'ready') {
    const message = t(state.status === 'error' ? 'proxyUsage.unavailable' : 'proxyUsage.loading')
    return { normal: message, local: message }
  }

  const assigned: { normal: string[]; local: string[] } = { normal: [], local: [] }
  const add = (normal: boolean, label: string) => assigned[normal ? 'normal' : 'local'].push(label)
  add(state.modelEnabled, t('proxyUsage.model'))
  if (account?.grok_api || account?.antigravity_api || account?.claude_api) {
    // The five maintenance switches apply only to Codex / SIWC.
    add(true, t('proxyUsage.otherMaintenance'))
  } else if (!account?.openai_responses_api) {
    for (const purpose of purposes) add(state.policy[purpose], t(`maintenancePolicy.${purpose}`))
  }

  const describe = (items: string[]) => items.length
    ? `${t('proxyUsage.assigned')}\n${items.map(item => `• ${item}`).join('\n')}`
    : t('proxyUsage.unassigned')
  return { normal: describe(assigned.normal), local: describe(assigned.local) }
}
