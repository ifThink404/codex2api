# 子任务换号后误报正文无法解析

2026-10-14 的错误组在约 97 秒内记录 18 次 `400 codex_session_failover_context_required`，提示“换号重开无法解析请求正文”。请求在 `window / ownership_validation` 阶段停止，`upstream.transport=not_started`。主会话已从账号 69 换到账号 24，使用 `preserve_input` 模式；该错误不是上游模型拒绝，也不是并发槽位耗尽。

## 原因与复现

后台窗口检查通过 `ingressRequestBody(request, nil)` 获取正文，但该快照由可选的 Prompt Guard / NewAPI 身份流程保存。关闭相关功能时，入口仍正常读取请求正文，却不会建立这个快照。

另外，`waitForBackgroundRootWithFallback` 虽然接收了正文参数，调用 `waitForBackgroundRootAccount` 时没有向下传递。换号后的完整上下文校验最终对 `nil` 做 JSON 解析，误报正文错误。

本地测试使用合法完整 input、已持久化的 SIWC 换号记录和不存在的 Guard 快照，修复前复现了相同错误码、消息、`after_switch` 以及 `missing_request_context`。日志没有原始正文，因此这证明了一个与日志吻合的代码路径，而非对该线上请求的逐字重放。

## 修复

- Responses、Responses Compact、Chat Completions、Messages 和 Responses WebSocket 入口显式提供当前正文作为快照缺失时的后备值。
- 正文沿后台主会话等待、窗口等待传到迁移校验和账号匹配校验。
- 已有 ingress 快照仍优先使用。只传递现有字节切片，不复制整段正文、不重新读取网络请求流，也不为所有请求强制开启 Guard 快照。
- 归属、换号代次和上下文检查保持有效；缺少正文、无法跨账号复用的 previous_response_id 仍拒绝。

回归测试覆盖 Responses/Compact/Chat/Messages 正文、已有快照的优先级、真实缺失正文和未知旧账号续写引用，以及现有后台等待、换号和 Guard 关闭行为。未调用真实上游、未刷新 RT。
