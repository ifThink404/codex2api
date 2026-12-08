import test from 'node:test'
import assert from 'node:assert/strict'
import { personalCreditPresentation, personalCreditDiagnosticSummary, creditPolicyReason, creditDiagnosticTime } from './personalCredits.ts'
test('missing evidence is not mistaken for enabled or zero balance', () => {
 assert.equal(personalCreditPresentation().label, '上游未确认')
 assert.equal(personalCreditPresentation({status:'disabled'}).label, '上游未开启')
 assert.match(personalCreditPresentation({status:'disabled'}).className, /amber/)
 assert.match(personalCreditPresentation({status:'failed'}).className, /red/)
 assert.equal(personalCreditPresentation({status:'enabled'}).label, '上游已开启')
})

test('disable diagnostics and quota states do not claim a billing receipt', () => {
 assert.match(personalCreditDiagnosticSummary({stage:'disable',egress:'direct',kind:'http_rejection',credential_kind:'codex_oauth'}), /关闭上游许可/)
 assert.match(creditPolicyReason('local_disabled_no_probe'), /不自动查询/)
 assert.match(creditPolicyReason('quota_condition_not_met'), /未到 100% 或未知/)
 assert.match(creditPolicyReason('quota_condition_met'), /满足本地积分使用条件/)
 assert.match(creditPolicyReason('upstream_limit_active'), /实际限流仍生效/)
 assert.match(creditPolicyReason('legacy'), /原有/)
 assert.equal(creditPolicyReason('unknown-new-code'), '状态未确认')
 assert.equal(creditDiagnosticTime('0001-01-01T00:00:00Z'), '未知')
 assert.equal(creditDiagnosticTime(''), '未知')
})

test('diagnostic summary distinguishes stages and selected route', () => {
 assert.equal(personalCreditDiagnosticSummary(), '')
 assert.match(personalCreditDiagnosticSummary({stage:'verify',egress:'proxy',proxy_scheme:'socks5',proxy_host:'127.0.0.1:1080',kind:'challenge',credential_kind:'codex_oauth'}), /回读确认.*socks5:\/\/127.0.0.1:1080/)
 assert.match(personalCreditDiagnosticSummary({stage:'query',egress:'direct',kind:'http_rejection',credential_kind:'unknown'}), /查询上游许可.*直连/)
 assert.match(personalCreditDiagnosticSummary({stage:'query',egress:'direct',kind:'challenge',credential_kind:'codex_oauth',header_profile:'browser',tls_profile:'utls_chrome',header_attempts:2}), /请求头：浏览器.*TLS：Chrome TLS.*请求头尝试：2 次/)
})
