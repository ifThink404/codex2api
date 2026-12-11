import { writeClipboardText } from '../lib/clipboard'
import { useTranslation } from 'react-i18next'
import type { IncidentRequestEvidence, PromptPolicyIncidentDetailResponse } from '../types'

const excerptStyle =
  'mt-1 max-h-60 overflow-auto whitespace-pre-wrap break-words rounded-md border border-border bg-muted/30 p-2 text-xs leading-relaxed'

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
    <section className="space-y-2 text-xs">
      <div className="flex items-center justify-between">
        <h3 className="font-semibold">
          {t(
            evidence?.kind === 'saved_excerpt' || !evidence
              ? 'promptFilter.incidentInput.saved'
              : 'promptFilter.incidentInput.prompt',
          )}
        </h3>
        {prompt ? (
          <button
            type="button"
            className="text-primary hover:underline"
            onClick={() => void writeClipboardText(prompt).catch(() => {})}
          >
            {t('common.copy')}
          </button>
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
          {t('incidentReport.tools')} · {evidence.tools.join(', ')}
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
      <div className="rounded-md border px-3 py-2 text-xs">
        <strong>
          {i.upstream_error_code} · HTTP {i.status_code}
        </strong>
        <span className="ml-3">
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
      <details className="rounded-md border px-3 py-2 text-xs">
        <summary className="cursor-pointer font-medium">{t('incidentReport.attribution')}</summary>
        <dl className="mt-2 grid gap-2 sm:grid-cols-2">
          {Object.entries(fields).map(([key, value]) => (
            <div key={key}>
              <dt className="text-muted-foreground">{t('incidentReport.field.' + key)}</dt>
              <dd className="break-all">{value || '—'}</dd>
            </div>
          ))}
        </dl>
      </details>
      {!!detail.attempts?.length && (
        <details className="rounded-md border px-3 py-2 text-xs">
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
