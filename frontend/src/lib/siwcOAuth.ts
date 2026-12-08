export interface SIWCSession {
  session_id: string
  auth_url: string
  redirect_uri: string
  ext_agent_host_id: string
  authorization_profile?: 'openclaw-v1' | 't3-v1'
  expires_at: string
}

// Management responses deliberately exclude access/refresh/ID tokens.
export interface SIWCRegistration {
  id: string
  type: 'chatgpt_siwc'
  email?: string
  client_id: string
  ext_agent_host_id: string
  redirect_uri: string
  scopes: string[]
  expires_at: string
  saved_at: string
  revision: number
  plan_usage_enabled: boolean
  reauthorization_required?: boolean
  refresh_retry_after?: string
  authorization_profile?: 'openclaw-v1' | 't3-v1'
  authorization_scope?: string
  account_id?: number
  inference_enabled: boolean
  models?: string[]
  allowed_models?: string[]
  transport?: 'auto' | 'http' | 'ws'
  model_catalog_updated_at?: string
}

export function isSIWCAuthURL(raw: string): boolean {
  try {
    const url = new URL(raw)
    return url.origin === 'https://auth.openai.com' && !url.username && !url.password &&
      url.pathname === '/api/accounts/authorize' && !url.hash && url.searchParams.getAll('state').length === 1 &&
      !!url.searchParams.get('state')
  } catch { return false }
}

export function isSIWCCallback(raw: string, session: SIWCSession): boolean {
  try {
    const callback = new URL(raw.trim())
    const expected = new URL(session.redirect_uri)
    const authorize = new URL(session.auth_url)
    if (!isSIWCAuthURL(session.auth_url) || callback.username || callback.password || callback.hash ||
        callback.origin !== expected.origin || callback.pathname !== expected.pathname) return false
    for (const name of ['state', 'code', 'client_id', 'error']) {
      if (callback.searchParams.getAll(name).length > 1) return false
    }
    return callback.searchParams.get('state') === authorize.searchParams.get('state') &&
      !!(callback.searchParams.get('code') || callback.searchParams.get('error'))
  } catch { return false }
}
