export type OpenAIGrant = 'codex' | 'siwc'

export function parseCodexOAuthCallback(raw: string, authURL: string): { code: string; state: string } | null {
  try {
    const authorization = new URL(authURL)
    const expected = new URL(authorization.searchParams.get('redirect_uri') ?? '')
    const callback = new URL(raw.trim())
    if (authorization.origin !== 'https://auth.openai.com' || authorization.pathname !== '/oauth/authorize' ||
        callback.username || callback.password || callback.hash || callback.origin !== expected.origin || callback.pathname !== expected.pathname) return null
    if (callback.searchParams.getAll('code').length !== 1 || callback.searchParams.getAll('state').length !== 1 || callback.searchParams.has('error')) return null
    const code = callback.searchParams.get('code') ?? ''
    const state = callback.searchParams.get('state') ?? ''
    if (!code || !state || state !== authorization.searchParams.get('state')) return null
    return { code, state }
  } catch { return null }
}
