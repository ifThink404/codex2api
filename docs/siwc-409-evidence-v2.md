# SIWC 409 诊断与缓存亲和分流

## 已知与未知

2026-10-14 提供的样本是 conversation_admission 等待 60 秒后返回 409。入口有 38 个使用者、37 个等待者；initial_holder 与 holder 的请求 ID 不同，两个采样时刻都在 upstream_read，且下游未取消。因此该条不能直接归因于同一条死锁请求，也不能仅凭列表中子智能体显示 1/1 就断定它在等待智能体容量。错误分组 count=1300 是聚合数量，不证明这 1300 条属于同一会话。

旧版只写 affinity_source=explicit_session，没有把实际 identity_carrier 放进连接排队证据。只提供 prompt_cache_key 与真正的 Session-Id 都可能显示这个值，这是现场根因仍不能唯一确认的缺口。activity 的帧数/字节数为连接生命周期累计值，不是单次请求消耗。

## 确认并修复的分支

仅共享 prompt_cache_key、不含真实会话/线程标识且没有 previous_response_id 的独立完整输入，被当成同一严格串行会话。复现采用 Go HTTP 客户端形态、两个 input、JSON 输出格式、约 476 KB / 2 MB 请求体；保持首条执行，另起 38 条。旧代码 38/38 返回 session_connection_busy；修改后 38/38 完成，保留首条时共 39 条抵达本地模拟上游。

修复只把此类传输身份标为 cache_affinity：空闲连接仍可复用，已有连接忙时使用独立连接。选号亲和、上游缓存键和用户输入保持原规则。真实 Session/Thread 标识继续串行；显式 previous_response_id 继续走原续接和归属检查。没有提高等待超时，也没有把所有同会话请求强行拆开。

以上证明本地具体缺陷，不证明已覆盖现场全部 1300 条。

## 管理员日志新增字段

HTTP/SSE/WS 的 conversation_admission 和实际 WS 连接租约排队证据均使用 evidence_version=2，仍在 upstream.siwc.connection_queue 下。

| 字段 | 用途 |
| --- | --- |
| request.identity_carrier | 明确来自 body.prompt_cache_key、Session-Id、Conversation-Id、其他会话头或签名身份；值为字段名称，不记录原值 |
| request.root_hash / session_hash / previous_response_hash | 关联真实身份来源及续接；同时补全旧版遗漏的兼容会话头 |
| scheduler_engine | 确认运行的调度路径，避免把 legacy 等待智能体与 indexed 立即拒绝混为一谈 |
| agent_capacity_at_entry / agent_capacity_at_result | 入队和结束时的子智能体池快照，包含总占用、有效总容量、等待智能体数量、有剩余接收能力的智能体数量（若绑定者仍有余量也计入） |
| 上述快照的 bound_agent | 实际绑定子智能体 ID、当前占用/上限、busy/cooldown/disabled/reauthorization_required/model_unsupported/request_interval 状态及是否预热 |
| holder.agent | 持有者实际取得的子智能体 ID、取得时占用/上限及选号原因；尚未取得时不伪造 |
| holder.phase | 区分 agent_admission、credentials、connection_acquisition、handshake、upstream_read、downstream_write 等阶段 |
| admission_progress.users_at_entry | 本请求进入该串行入口时已有多少使用者 |
| admission_progress.arrivals_during_wait / grants_during_wait | 等待期间新到达数量和已放行数量，区分完全不动与持续处理但积压 |
| admission_progress.later_arrival_admitted | 是否有更晚到达该入口的请求先被放行；不单凭这个布尔值断言饥饿原因 |

admission_progress 只描述会话入口，连接租约排队不伪造入口统计。各快照是取样，不承诺所有字段在不同锁下绝对同一时刻。

## 已验证的可区分情形

- legacy 路径：绑定子智能体 1/1，另一个有空位。持有者 phase=agent_admission，waiting_for_agent>0，后续请求 409。释放占用后持有者恢复。
- 已经取得智能体且只有 1/4 占用：模拟下游未读取，phase=downstream_write，waiting_for_agent=0。该 409 不能归为智能体满载。
- 串行队列持续处理：一秒模拟窗口内放行 10 条，持有者已更换，后排仍超时。grants_during_wait>0 能区分它与单持有者卡死。
- 缓存键错误归并：上面的 38 请求修复前后对照。
- 真正明确的 Session/Conversation 及兼容会话头：仍保持串行，不因共用缓存键而改变语义。
- 数据库错误日志保存：加入最坏长度身份字段和额外诊断后，裁剪结果约 5.7 KB，实际入库后仍可读取子智能体状态和身份来源。

只写管理员诊断，不把内部路由、凭据或这些容量详情返回调用方。没有新增模型请求、成功响应全文扫描或历史复制；容量诊断只在发生争用时读取，使用短锁且不复制智能体请求列表。入口进度使用计数器，不存无限增长的请求历史。
