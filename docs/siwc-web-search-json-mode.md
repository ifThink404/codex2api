# SIWC Web Search 与 JSON mode 冲突

2026-10-14 的请求 `01a139aa-a52f-78ea-bb42-2940d1ecfd0c` 在上游返回：

```text
HTTP 400 invalid_request_error
Web Search cannot be used with JSON mode.
```

该请求从 Chat Completions 转为 Responses WS。连接获取总耗时约 21 秒，其中 transport queue 约 20 秒；同一连接的执行锁等待为 0。发送后约 151 ms 收到错误。因此参数拒绝与连接资源排队是两个问题，此修复不解决其他有效请求的握手队列等待。

附件没有原始请求体，不能确认其具体输出格式。官方文档区分 `json_object`（JSON mode）与 `json_schema`（Structured Outputs）：

- https://developers.openai.com/api/docs/guides/structured-outputs
- https://developers.openai.com/api/docs/guides/tools-web-search

当前文档没有为这一 SIWC 请求提供可确认、同时保持搜索能力和 JSON mode 的自动转换方案。不能据此声称所有 JSON schema 与搜索组合都不支持。JSON mode 本身是调用方的输出格式契约，移除后可能导致程序解析失败，因此兼容策略优先保留 JSON mode。

## 本次修改

- 对明确的 `json_object` 和顶层 hosted `web_search` 工具组合，在现有请求适配阶段移除搜索声明，包括强制搜索，保留 JSON mode、其他函数工具和历史。覆盖已知 preview/日期版本工具类型。代价是这一轮不再具备内置联网搜索能力。
- 未指定 `tool_choice`、`auto`、`none` 保持原值；`required` 在移除搜索后仍有其他可用工具时保留，否则改为 `none`。指定 function/custom 工具不误判成内置搜索，即使函数名就是 `web_search`。
- `allowed_tools` 同步移除搜索引用；无论 `auto` 还是 `required`，列表清空后都设为 `none`，避免选择列表之外的工具。还有其他选择时保留原来的模式和其他选择。
- 明确强制某个搜索工具时，改为 `auto`（有其他可用工具）或 `none`（没有其他可用工具）。工具声明已被其他环节移除但强制搜索引用残留时，也清理该引用。不再生成本地 `web_search_json_mode_conflict` 错误；执行入口和 Chat 转换前的冲突预检查已移除。
- 适配诊断记录 `web_search_tools_omitted_for_json_mode` 数量以及 `web_search_tool_choice_adjusted` 标记，记录不含提示词、工具参数或域名。
- 不删除 JSON 约束、不改成 `json_schema`、不改写上下文或工具结果；兼容输入中的 `response_format: json_object` 在发生该冲突时映射为 `text.format`，避免其作为未知字段被丢弃。
- 不拦截 `json_schema`、自定义 function 名称、历史搜索结果或业务数据中的同名字段。
- 工具协议诊断增加 `output_format` 和 `web_search_tools`。仅记录格式枚举及数量，不记录 schema、域名、提示词或工具输出；未知格式记录为 `other`。

## 使用限制和验证边界

此策略让该冲突组合以“JSON mode、无内置搜索”继续执行，包括原本强制搜索的请求。它不承诺联网结果，不会把其他错误伪装成成功。任务必须联网且必须输出 JSON 时，调用方仍应先搜索、再用独立请求生成 JSON。网关不自动拆分调用，以免增加费用和时延。

测试覆盖 HTTP/WS/auto、Chat/Responses 流式及非流式、强制搜索继续执行且仅一次上游调用、允许列表、工具类型变体、同名函数、大整数、历史不变及重复适配。使用本地模拟端点，不使用真实令牌、不刷新 RT；没有该线上请求的原始正文，未进行逐字真实上游重放。

性能：复用请求适配器现有的 RawMessage 解析，不增加历史解析、整份历史复制或模型请求；移除了旧的请求正文冲突预检查。适配函数微基准使用 2 MiB 历史，不代表整条请求性能。重现：`go test ./proxy -run '^$' -bench '^BenchmarkSIWCWebSearchJSONFallback$' -benchmem`。
