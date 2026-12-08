import assert from 'node:assert/strict'
import test from 'node:test'
import { isSIWCAuthURL, isSIWCCallback } from './siwcOAuth.ts'

const session = {
  auth_url: 'https://auth.openai.com/api/accounts/authorize?state=bound-state',
  redirect_uri: 'http://127.0.0.1:54321/auth/callback',
}

test('OpenClaw fixed callback retains localhost and rejects another port', () => {
  const current = { ...session, authorization_profile: 'openclaw-v1', redirect_uri: 'http://localhost:8080/auth/callback' }
  const callback = `${current.redirect_uri}?code=code&state=bound-state&client_id=oaiapp_test`
  assert.equal(isSIWCCallback(callback, current), true)
  assert.equal(isSIWCCallback(callback.replace('localhost', '127.0.0.1'), current), false)
  assert.equal(isSIWCCallback(callback.replace('8080', '8081'), current), false)
})

test('SIWC callback stays bound to its own origin, path and state', () => {
  const valid = `${session.redirect_uri}?code=code&state=bound-state&client_id=issued`
  assert.equal(isSIWCCallback(valid, session), true)
  assert.equal(isSIWCCallback(` ${valid} `, session), true)
  assert.equal(isSIWCCallback(`${session.redirect_uri}?code=returning&state=bound-state`, session), true)
  assert.equal(isSIWCCallback(`${session.redirect_uri}?error=access_denied&state=bound-state`, session), true)
  for (const invalid of [
    valid.replace('127.0.0.1', 'localhost'), valid.replace('/auth/', '/auth/siwc/'),
    valid.replace('bound-state', 'other-state'), valid.replace(':54321', ':9999'),
    valid + '&state=bound-state', valid + '&code=another', valid + '#fragment',
    `${session.redirect_uri}?state=bound-state`, 'not-a-url',
  ]) assert.equal(isSIWCCallback(invalid, session), false, invalid)
  const legacy = { ...session, redirect_uri: 'http://127.0.0.1:1455/auth/siwc/callback' }
  assert.equal(isSIWCCallback(`${legacy.redirect_uri}?code=code&state=bound-state`, legacy), true)
})

test('SIWC links cannot navigate to an arbitrary host or legacy authorize path', () => {
  assert.equal(isSIWCAuthURL(session.auth_url), true)
  for (const invalid of [
    'javascript:alert(1)', 'https://evil.invalid/api/accounts/authorize?state=x',
    'https://auth.openai.com.evil.invalid/api/accounts/authorize?state=x',
    'http://auth.openai.com/api/accounts/authorize?state=x',
    'https://auth.openai.com/oauth/authorize?state=x',
    'https://user:pass@auth.openai.com/api/accounts/authorize?state=x',
    session.auth_url + '&state=other', session.auth_url + '#hash',
  ]) assert.equal(isSIWCAuthURL(invalid), false, invalid)
})
