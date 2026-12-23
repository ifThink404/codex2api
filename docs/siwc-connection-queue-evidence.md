# SIWC 409 连接排队证据

`session_connection_busy` 表示请求在 Codex2API 内等待 SIWC 连接执行租约超时。排队上限由 `SIWCTransportQueueTimeoutSeconds` 决定，不是上游 HTTP 409，也不能据此判断全局连接池已满。

## 下次如何提供日志

部署后，在「服务错误」筛选 **409**，导出出错时间段内的 JSON；已有的当前页导出也会携带本次新增证据。推荐切到逐条查看，保留前后几分钟：分组视图只保存每组最近一次现场，不能用代表记录推断整组每次失败。

- 服务错误路径：`upstream.siwc.connection_queue`。
- 使用日志路径：`diagnostics.upstream.siwc.connection_queue`。
- 新证据带 `evidence_version: 1`。已有历史日志不能补采。
- `holder.request_id` 是占用连接的 Codex2API 请求 ID；`holder.request.newapi_request_id` 是其已脱敏的透传请求 ID，可分别在使用日志和服务错误中继续查询。

## 新字段

仅真正出现连接争用时扩展排队记录，普通无等待请求保持简短诊断。`request` 描述等待者；`initial_holder` 和 `holder` 分别描述开始等待和结束等待时的占用者，它们可能是不同请求。

| 字段 | 含义 |
| --- | --- |
| `lookup_source` | `transport_session`：按执行会话定位；`previous_response_id`：通过已完成响应的连接映射定位。 |
| `requested_scope_kind/hash` | 本次请求期望的执行作用域。原有 `scope_kind/hash` 是实际选中连接的作用域。 |
| `request.request_type/request_kind/thread_source/subagent_kind` | 已有入口分类的副本，可对比主请求、压缩、关联后台等请求。 |
| `request.session_hash/thread_hash/turn_hash/parent_thread_hash/window_hash` | 入口中已采集标识的摘要；`conflict` 或 `invalid` 不能当作相同身份的证据；未提供时省略。 |
| `request.client_request_hash/idempotency_hash` | 客户端请求标识或幂等标识摘要，只用于分析重试，不参与选号或连接调度。 |
| `request.prompt_cache_key_hash/previous_response_hash` | 缓存标识和本次实际续接响应标识的摘要。 |
| `request.body_edge_hash` | 正文长度及首尾合计最多 1 KiB 的采样摘要。相等不能证明完整正文相同，也不能单独认定重复请求。 |
| `request.input_items/json_bytes` | 复用已有入口结构统计，不重新扫描历史。 |
| `request.metadata_captured` | 是否有入口采集结果；`false` 时不能把缺失字段解释为客户端没传。 |
| `holder.downstream.state` | `not_canceled`：本次上游尝试的取消观察器尚未看到下游取消；`canceled`：已看到；`unobserved`：此执行路径没有该观察器，例如直接内部探测。 |
| `holder.downstream.observed_at_unix_ms/age_ms/reason/drain_timeout_ms` | 取消发生时间、距快照时长、原因和允许收尾的时长。 |
| `holder.downstream.upstream_cancel_at_unix_ms` | 本次上游尝试的取消函数被调用的时间；不同重试尝试各自记录，不互相污染。 |
| `holder.terminal.event/at_unix_ms` | 已接收的终止事件及时间，在历史保存和下游写出之前记录。终止事件已接收不代表已成功交付客户端。 |
| `holder.phase/activity` | 原有处理阶段及数据帧、Ping 等计数，可与上述状态一起区分上游继续输出、仅心跳、缓存写入和下游写入。 |
| `surrounding_diagnostics_omitted` | 服务错误的上游诊断超过 8 KiB 时，省略周边可选诊断以保留完整排队证据。 |

## 根据证据选择修复

| 证据组合 | 下一步修复方向 |
| --- | --- |
| 两条明确 `thread_hash` 不同，却选到同一执行连接 | 核对入口字段冲突、根会话与具体线程分离，以及 previous-response 连接映射是否绕过线程隔离。 |
| 同线程，主请求与压缩或后台类型重叠 | 核对业务操作是否可独立执行；确认后拆执行连接，继续沿用原账号、子智能体和缓存身份。不能只凭请求类型强行并行。 |
| 同线程同轮次，幂等标识/采样/请求大小相近 | 优先关联 NewAPI 和客户端重试链路；相同轮次可能仍包含不同工具调用，不能直接当作重复请求取消。 |
| 已观察到取消，且超过收尾时长仍占用 | 比较上游取消调用时间和 `phase`，排查取消传播、阻塞读取/写入和租约释放。 |
| 已收到终止事件，仍在 `history_cache` 或 `downstream_write` | 定位历史保存、响应投递和关闭收尾是否阻塞；无需先猜上游推理超时。 |
| 无终止、持续新增数据、未观察到取消 | 旧请求仍有活动；进一步核对重叠是否合理，再决定排队策略，避免中止正常长推理。 |
| 无数据推进，只有 Ping | 只能说明连接有心跳，不能证明推理在推进；结合等待时长、取消状态和占用请求最终日志判断。 |

观察边界是 **NewAPI → Codex2API**。即使 `not_canceled`，也不能推断用户没有在客户端点停止：NewAPI 可能没有转发取消。新字段不自动改变选号、缓存键、传输方式、串行规则、超时值或取消策略。

## 性能与数据保留

- 复用已解析、限长的入口元数据和输入统计，不重新解析大历史。
- 正文采样最多读取 1 KiB，只保存 24 字符摘要；不保存正文、原始会话标识或凭据。
- 取消采集复用现有收尾协程和计时器；不新增逐请求协程、轮询或网络请求。
- 流处理中只在终止事件处记录一次时间；不增加逐 Token 的诊断写入。
- 身份、取消状态、终止事件都是固定数量字段；结束后跟随请求/租约释放，不创建长期索引或全局无界映射。
- 沿用现有异步错误日志队列、数据库表和 8 KiB 上游诊断限制。队列满时沿用现有丢弃计数，不阻塞模型请求。
- 争用成功、失败、取消、终止和错误导出均有回归测试；另提供 `BenchmarkSIWCQueueCaptureCachedMetadata` 和 `BenchmarkSIWCQueueHolderEvidenceSnapshot`，验证大正文不放大这部分采集成本。
