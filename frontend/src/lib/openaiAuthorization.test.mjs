import assert from 'node:assert/strict'
import test from 'node:test'
import { parseCodexOAuthCallback } from './openaiAuthorization.ts'

const auth = 'https://auth.openai.com/oauth/authorize?state=bound-state&redirect_uri=http%3A%2F%2Flocalhost%3A1455%2Fauth%2Fcallback'
const callback = 'http://localhost:1455/auth/callback?code=opaque%2Bcode&state=bound-state'
test('Codex callback retains the opaque code and binds the expected redirect/state', () => {
  assert.deepEqual(parseCodexOAuthCallback(callback, auth), {code: 'opaque+code', state: 'bound-state'})
  for (const invalid of [callback.replace('bound-state', 'other-state'), callback+'&state=other', callback+'&code=other', callback.replace('localhost:1455', 'other.invalid'), callback.replace('/auth/callback', '/other'), callback+'&error=access_denied', 'code=x&state=bound-state']) {
    assert.equal(parseCodexOAuthCallback(invalid, auth), null)
  }
})
