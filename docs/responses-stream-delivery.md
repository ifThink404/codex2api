# Responses 生成与下游交付诊断

原生 Codex、SIWC 和 Responses API 中转的 `/v1/responses` HTTP/SSE 下游，在请求诊断的 `upstream.stream_delivery` 中记录终态与本地交付状态，覆盖 HTTP 或 WebSocket 上游。其他协议转换路径缺失此段不代表成功。

- `terminal_event`、`response_status`、`incomplete_reason`：最终进入转发回调的终态及生成状态。`incomplete` 不等于完整生成成功。
- `terminal_received_at_unix_ms`：转发回调观察到终态的时刻。
- `usage_source`：终态中是否存在上游 usage 对象，取值 `upstream` 或 `missing`，不是本地账单估算来源。
- `usage_received_after_cancel`：终态用量是否在已观察到下游请求取消后取得。
- `cancel_observed_at_unix_ms`：观察到取消的时刻，不保证是取消实际发生时间。
- `terminal_write`：`not_attempted`、`not_seen`、`accepted`、`flushed`、`buffered`、`failed`。
- `terminal_write_at_unix_ms`：本地写入调用／缓冲提交结果的记录时刻。
- `terminal_flushed_at_unix_ms`：SSE 终态完成本地刷新时记录；私有重试缓冲和非流式 JSON 不设置。
- `downstream_status`：`write_accepted`、`write_flushed`、`client_canceled`、`write_failed`、`buffered`、`terminal_not_written`。
- `write_error`：经过脱敏并限制长度的本地写回错误。
- `gateway_terminal_event`、`gateway_terminal_write`：上游缺少终态时，本地补发的失败事件及写入结果。此时 `terminal_event` 仍为空，不能误认为上游生成成功；私有重试缓冲不记为已交付。

`accepted` 仅代表本地写入调用成功；`flushed` 代表本地 SSE 刷新成功，两者都不代表对端应用收到或消费了完成帧。连续重试的私有缓冲不能算作交付，只有提交到下游后才更新该状态。终态已成功刷新后观察到的取消仍记录时间，但不再将该次交付改写为失败；实际写入或刷新错误仍记为 `write_failed`。

Responses SSE 使用 `event: <type>` 和 `data: <JSON>` 加空行封装，事件名取自现有 Responses `type`。为兼容只识别 EOF / `[DONE]` 的 NewAPI r42 扫描器，HTTP SSE 在真实终态后追加一次 `data: [DONE]`，并在日志和账号收尾前排空合并缓冲及输出过滤安全窗。该标记只结束传输，生成结果仍由前面的 completed / incomplete / failed 等事件决定；不会因 EOF 或仅有 created 而伪造 completed，也不修改工具参数和上游用量。WebSocket 下游、非流式 JSON、Chat Completions 与原始字节透传保留原有封装。

已输出后的断流会补发 `response.failed`，与上游终态共用封装、过滤器收尾和结束标记。首包前失败仍返回对应 HTTP 错误。客户端已经取消的请求不能再可靠补发终态；这些记录保留 `client_canceled`，不能由网关保证上层已接收，也不能据输入估算计费认定上游成功。

现有“上游生成终态优先”的用量日志状态码和断线后最多五秒提取用量机制不变；请结合新增交付状态判断。该诊断不改变重试、连接池、账号粘性和收费策略，也不记录模型正文。

使用 NewAPI 的请求 ID 与 Codex2API `diagnostics.newapi_request_id` 对照。历史请求没有这些字段，无法据此恢复其最终帧或精确断线时序。

## 下游保活与首响应超时

普通 Responses SSE 及 SIWC / Responses API 转发分支，在响应已开始发送后，每 10 秒发送标准 SSE 保活注释，覆盖 HTTP 和 WebSocket 上游。保活与正文写入串行，终止事件或取消后停止；保活写入失败时停止当前上游并释放租约。它不产生上游模型调用、不改变用量，也不计作用户复用。

首个响应字节前仍保留 HTTP 错误与透明重试窗口，不用注释提前提交 200。开启整轮缓冲式持续重试时，由已有请求级心跳负责。前置事件是否立即发送仍遵循下方的独立开关。

首响应超时看门狗不再被 created / in_progress、response.metadata、responsesapi.response.metadata 或 codex 元数据事件解除；结构、推理及内容事件继续视为真实进展。宽松首字统计独立于超时判定；超时配置为 0 和上下文压缩轮的既有豁免保持生效。下游先取消或写失败时保留 499，不因收尾期间看门狗触发而改判上游故障。

NewAPI r42 会消费 SSE 注释来维持本段读取，但不会将注释作为模型数据转发给最终客户端；其下游连接需要在「系统设置 → 模型 → 全局模型配置」单独开启「保持连接心跳」。心跳用于防止空闲链路中断，不能延长客户端的硬性总超时或挽救上游中途关闭的响应。

## 可选的前置事件立即透传

系统设置的 Codex「压缩与兼容开关」新增「前置事件立即透传（含 response.created）」。API 字段为 `codex_early_sse_passthrough_enabled`，默认 `false`，保存在 PostgreSQL / SQLite 系统设置中，重启保留；保存成功后，后续流转发尝试使用新值，已经开始转发的流不会中途切换。

开启后，Responses HTTP/SSE 下游可提前收到上游的 `response.created`、`response.in_progress` 和前置元数据。覆盖原生 Codex（包括 BPS 共享转发路径）及 Responses API 中转；HTTP / WebSocket 上游均由同一流转发逻辑处理。只转发上游实际发送的事件，不伪造 `response.created`。非流式 JSON 和 Chat / Claude 等协议转换不新增 Responses 事件。输出过滤仍按原策略执行。

- 提前发出响应体会提交 HTTP 200。此后错误通过流内错误或断流表现，无法改回 HTTP 错误，也不能再透明切号或进行超窗压缩重试。开关关闭时保留原有前置缓冲。
- 「持续重试」优先：开启时必须保留整次尝试的私有缓冲，因此本开关即使保存为开启，也不会提前发送前置事件。界面会显示提示；要立即透传需关闭持续重试。
- 独立于「向 NewAPI 上报宽松首响应」（旧字段 `codex_preflight_sse_passthrough_enabled`）与首字统计口径。旧开关仍只上报计时；新开关不会把 `response.created` 算作模型 token，也不改变 token 提取或计费计算。
- 立即透传可能让 NewAPI 按首个 SSE 事件统计的首包时间缩短，但不让模型更早生成正文。提前提交响应头后，后续元数据中的计时或 turn-state 响应头不能再补发。
