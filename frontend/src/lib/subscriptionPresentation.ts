import type { SubscriptionStatus } from '../types.ts'

export type SubscriptionTone = 'neutral' | 'amber' | 'orange' | 'red' | 'blue' | 'gray'
const dateFormatters = new Map<string, Intl.DateTimeFormat>()

type Translate = (key: string, options?: Record<string, unknown>) => string

export function subscriptionDate(value: string | undefined, timezone: string, detailed = false, locale = 'zh-CN'): string {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return '—'
  try {
    const key = `${timezone}:${detailed ? locale : 'en-CA'}:${detailed}`
    let formatter = dateFormatters.get(key)
    if (!formatter) {
      formatter = new Intl.DateTimeFormat(detailed ? locale : 'en-CA', { timeZone: timezone, year: 'numeric', month: '2-digit', day: '2-digit', ...(detailed ? { hour: '2-digit', minute: '2-digit' } as const : {}) })
      if (dateFormatters.size >= 16) dateFormatters.clear()
      dateFormatters.set(key, formatter)
    }
    if (detailed) return formatter.format(date)
    const parts = formatter.formatToParts(date)
    return ['year', 'month', 'day'].map(type => parts.find(part => part.type === type)?.value).join('-')
  } catch {
    return timezone === 'UTC' ? date.toISOString().slice(0, detailed ? 16 : 10).replace('T', ' ') : subscriptionDate(value, 'UTC', detailed, 'en-US')
  }
}

export function describeSubscription(sub: SubscriptionStatus | undefined, t: Translate, canRefresh: boolean): { label: string; tone: SubscriptionTone } | null {
  if (!sub) return canRefresh ? { label: t('accounts.subscriptionStatusUnknown'), tone: 'gray' } : null
  if (sub.business_status === 'unknown' && !canRefresh && !sub.last_checked_at && !sub.last_successful_at && !sub.expires_at) return null
  const date = subscriptionDate(sub.display_date || sub.expires_at, sub.timezone || 'Asia/Shanghai')
  switch (sub.business_status) {
    case 'active':
    case 'expiring_today': {
      const key = sub.auto_renew === 'enabled' ? 'subscriptionStatusActiveAutoRenewEnabled' : sub.auto_renew === 'disabled' ? 'subscriptionStatusActiveAutoRenewDisabled' : 'subscriptionStatusActive'
      return { label: t(`accounts.${key}`, { date }), tone: sub.days_remaining <= 3 ? 'amber' : 'neutral' }
    }
    case 'grace_period': return { label: t(sub.billing_status === 'delinquent' ? 'accounts.subscriptionDelinquentGrace' : 'accounts.subscriptionGraceUnknownBilling', { date: subscriptionDate(sub.grace_until, sub.timezone || 'Asia/Shanghai').slice(5) }), tone: 'orange' }
    case 'grace_ended': return { label: t('accounts.subscriptionGraceEnded'), tone: 'red' }
    case 'delinquent': return { label: t('accounts.subscriptionDelinquent'), tone: 'orange' }
    case 'inactive': return { label: t('accounts.subscriptionInactive'), tone: 'gray' }
    case 'no_record': return { label: t('accounts.subscriptionNoRecord'), tone: 'gray' }
    case 'conflict': return { label: t('accounts.subscriptionConflict'), tone: 'amber' }
    case 'active_unknown_date': return { label: t('accounts.subscriptionActiveUnknownDate'), tone: 'blue' }
    case 'expired': return { label: t('accounts.subscriptionStatusExpired'), tone: 'amber' }
    default: return { label: t(sub.sync_state === 'pending' ? 'accounts.subscriptionStatusPending' : 'accounts.subscriptionStatusUnknown'), tone: 'gray' }
  }
}

export function buildSubscriptionTooltip(sub: SubscriptionStatus, t: Translate, locale: string): string {
  const format = (value?: string) => subscriptionDate(value, sub.timezone || 'Asia/Shanghai', true, locale)
  const billing = t(`accounts.subscriptionBilling_${sub.billing_status || 'unknown'}`)
  const lines = [t('accounts.subscriptionDetailBilling') + ': ' + billing]
  if (sub.auto_renew === 'enabled' || sub.auto_renew === 'disabled') lines.push(t('accounts.subscriptionDetailAutoRenew') + ': ' + t(sub.auto_renew === 'enabled' ? 'accounts.subscriptionAutoRenewOn' : 'accounts.subscriptionAutoRenewOff'))
  if (sub.expires_at) lines.push(t('accounts.subscriptionTipExpiresAt', { value: format(sub.expires_at) }))
  if (sub.grace_until) lines.push(t('accounts.subscriptionTipGraceUntil', { value: format(sub.grace_until) }))
  if (sub.last_successful_at) lines.push(t('accounts.subscriptionLastSuccessful', { value: format(sub.last_successful_at) }))
  else lines.push(t('accounts.subscriptionTipLastChecked', { value: format(sub.last_checked_at) }))
  if (sub.sync_state === 'failed') lines.push(t('accounts.subscriptionStale'))
  lines.push(t('accounts.subscriptionOpenDetails'))
  return lines.join('\n')
}
