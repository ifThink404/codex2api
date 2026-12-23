import { Copy, Fingerprint, ShieldAlert } from 'lucide-react'
import { Button } from './ui/button'
import { Badge } from './ui/badge'
import { writeClipboardText } from '../lib/clipboard'
import { useTranslation } from 'react-i18next'
import type { IncidentRequestEvidence, PromptPolicyIncidentDetailResponse } from '../types'

const excerptStyle =
  'mt-1 max-h-60 overflow-auto whitespace-pre-wrap break-words rounded-md border border-border bg-muted/30 p-3 text-xs leading-relaxed'

export function PromptIncidentContent({
  evidence,
  savedText,
  upstreamError,
}: {
  evidence?: IncidentRequestEvidence
  savedText?: string
  upstreamError?: string
}) {
  const { t } = useTranslation()
  const prompt = evidence ? evidence.prompt_text : savedText
  const context = evidence?.context ?? []
  return (
    <section className="space-y-3 rounded-xl border bg-card p-3 text-xs sm:p-4">
      <div className="flex items-center justify-between">
        <h3 className="font-semibold">
          {t(
            evidence?.kind === 'saved_excerpt' || !evidence
              ? 'promptFilter.incidentInput.saved'
              : 'promptFilter.incidentInput.prompt',
          )}
        </h3>
        {prompt ? (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={() => void writeClipboardText(prompt).catch(() => {})}
          >
            <Copy className="size-3.5" />
            {t('common.copy')}
          </Button>
        ) : null}
      </div>
      {prompt ? (
        <pre className={excerptStyle}>{prompt}</pre>
      ) : (
        <p className="text-muted-foreground">
          {t(`promptFilter.incidentInput.empty.${evidence?.kind || 'not_recorded'}`, {
            defaultValue: t('promptFilter.incidentInput.empty.not_recorded'),
          })}
        </p>
      )}
      {evidence?.recent_user ? (
        <div>
          <div className="font-medium">{t('promptFilter.incidentInput.recentUser')}</div>
          <pre className={excerptStyle}>{evidence.recent_user}</pre>
        </div>
      ) : null}
      {context.length ? (
        <details open={!prompt}>
          <summary className="cursor-pointer font-medium">
            {t('promptFilter.incidentInput.context')} ({context.length})
          </summary>
          {context.map((segment, index) => (
            <div key={index} className="mt-2">
              <span className="text-muted-foreground">
                {t(
                  segment.origin === 'history' && segment.role === 'assistant'
                    ? 'promptFilter.incidentInput.assistantHistory'
                    : `promptFilter.origins.${segment.origin}`,
                )}
              </span>
              <pre className={excerptStyle}>{segment.text}</pre>
            </div>
          ))}
        </details>
      ) : null}
      {evidence?.tools?.length ? (
        <div>
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-muted-foreground">{t('incidentReport.tools')}</span>
            {evidence.tools.map((tool) => (
              <Badge key={tool} variant="secondary" className="font-mono">
                {tool}
              </Badge>
            ))}
          </div>
        </div>
      ) : null}
      {evidence?.truncated ? (
        <p className="text-muted-foreground">{t('promptFilter.incidentInput.truncated')}</p>
      ) : null}
      {upstreamError ? (
        <details>
          <summary className="cursor-pointer font-medium">{t('promptFilter.incidentInput.upstream')}</summary>
          <pre className={excerptStyle}>{upstreamError}</pre>
        </details>
      ) : null}
    </section>
  )
}

export function IncidentAuditDetail({ detail }: { detail: PromptPolicyIncidentDetailResponse }) {
  const { t } = useTranslation()
  const i = detail.incident
  const verified = i.newapi_policy_status === 'verified' || i.newapi_policy_status === 'signed_response'
  const a = i.audit
  const fields: Record<string, string | number | undefined> = {
    client_ua: a
      ? (a.client_ua || '') + (a.client_ua_truncated ? '…' : '')
      : detail.usage_correlation?.client_ua,
    upstream_ua: a
      ? (a.upstream_ua || '') + (a.upstream_ua_truncated ? '…' : '')
      : detail.usage_correlation?.upstream_ua,
    ua_source: a?.ua_source || (detail.usage_correlation?.client_ua ? 'usage_log' : undefined),
    ua_state: a?.ua_state,
    originator: a?.originator,
    ua_family: a?.ua_family,
    ua_version: a?.ua_version,
    os: a?.os,
    request_type: a?.request_type,
    thread_source: a?.thread_source,
    registration: a?.registration,
    route: a?.route,
    proxy: a?.proxy_node,
    region: a?.region,
    gateway: a?.gateway,
    egress_kind: a?.egress_kind,
    public_ip_status: a?.public_ip_status,
    rule_version: a?.rule_version,
    upstream_request_id: a?.upstream_request_id,
    request_id: i.request_correlation_id,
    session: i.session_hash,
    device: i.device_key,
    device_source: i.device_source,
    device_status: i.device_status,
    verified_platform: verified ? i.newapi_platform : undefined,
    verified_user: verified ? i.newapi_user_id : undefined,
    fingerprint: i.prompt_fingerprint,
  }
  return (
    <div className="space-y-3">
      <div className="rounded-xl border border-destructive/20 bg-destructive/5 p-3 text-xs">
        <Badge variant="outline" className="border-destructive/20 bg-card text-destructive">
          <ShieldAlert />
          {i.upstream_error_code} · HTTP {i.status_code}
        </Badge>
        <span className="ml-2 inline-block leading-6">
          {t('incidentReport.field.local_state')} ·{' '}
          {t('promptFilter.cyberState.' + i.local_evaluation_state, {
            defaultValue: i.local_evaluation_state,
          })}{' '}
          · {t('promptFilter.cyberOutcome.' + i.local_outcome, { defaultValue: i.local_outcome })}
        </span>
        {i.upstream_error && (
          <div className="mt-1 line-clamp-2 break-words">{i.upstream_error.slice(0, 320)}</div>
        )}
      </div>
      <PromptIncidentContent
        evidence={detail.request_evidence}
        savedText={i.prompt_text || i.prompt_preview}
        upstreamError={i.upstream_error}
      />
      <details className="rounded-xl border bg-card px-4 py-3 text-xs">
        <summary className="cursor-pointer font-semibold">
          <Fingerprint className="mx-1 inline size-4 text-muted-foreground" />
          {t('incidentReport.attribution')}
        </summary>
        <dl className="mt-3 grid gap-x-4 sm:grid-cols-2">
          {Object.entries(fields).map(([key, value]) => (
            <div key={key} className="min-w-0 border-t py-2">
              <dt className="text-muted-foreground">{t('incidentReport.field.' + key)}</dt>
              <dd className="mt-0.5 break-all font-mono">{value || '—'}</dd>
            </div>
          ))}
        </dl>
      </details>
      {!!detail.attempts?.length && (
        <details className="rounded-xl border bg-card px-4 py-3 text-xs">
          <summary className="cursor-pointer font-medium">
            {t('incidentReport.attempts')} ({detail.attempts.length}
            {detail.attempts_truncated ? '+' : ''})
          </summary>
          <ol className="mt-2 space-y-1">
            {detail.attempts.map((a, n) => (
              <li key={a.usage_id || a.incident_id || n}>
                #{a.attempt} · {t('incidentReport.field.account_id')} {a.account_id} · HTTP {a.status} ·{' '}
                {a.incident_id || (a.usage_id && '#' + a.usage_id)}
              </li>
            ))}
          </ol>
        </details>
      )}
    </div>
  )
}
