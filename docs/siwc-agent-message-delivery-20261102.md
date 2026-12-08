# Codex 子代理任务传递修复

Codex v2 的实际子代理请求包含两个内容块：`input_text` 只有 `Message Type`、`Sender`、`Payload` 等消息头，任务正文位于 `encrypted_content`。父代理的 `collaboration.spawn_agent`、`send_message`、`followup_task` 工具声明带有 `parameters.properties.message.encrypted: true`，上游因此生成加密的 `message` 参数。

原兼容层只读取文本块，丢弃加密块，导致子代理能启动但收到空的 Payload。最初修复仅去掉“历史消息、不是指令”的描述，手工构造的明文测试可以通过，却没有覆盖实际 Codex v2 的加密内容块；`00b8ccd5` / `1c5f4101` 未完整解决这个问题。

## 兼容处理

- 仅对明确声明加密消息参数的 Codex collaboration 工具启用适配。上游使用避开现有工具名的临时命名空间，并去掉这三个消息参数的加密标记；直接修改保留命名空间的 schema 会被上游拒绝。
- 返回客户端时恢复工具名称，将消息封装为 `c2a-msg-v1:` 加 Base64 UTF-8 文本。该封装用于跨请求传递，不提供加密或鉴权，也不授予额外权限。
- Codex 将此参数放入下一请求的 `encrypted_content`。网关只解包自身格式，还原任务文本，保持 user 优先级。首轮、补发、历史重放采用同一处理。
- 只缓冲这三个工具的参数增量，在原来的最后一个参数增量事件中发出完整参数，保持其序号；参数 done、条目 done、最终响应和缓存内容保持一致。普通文本、其他工具、工具结果及错误处理不变。
- 无法解包的旧格式内容保留可读文字，并明确标记正文不可恢复；不能因为这些消息出现在历史中就拒绝整个请求。此前按消息头返回 `agent_message_context_unavailable` 的校验会误拦普通用户回合、子代理和压缩请求，现已移除。缺失正文仍需重新派发，但不要求丢弃整段会话。

不增加模型调用；新增处理限于工具声明、对应调用的参数和 agent_message 内容块，不扫描普通用户正文来猜测任务内容。HTTP/WS 共用同一协议适配，直通模式保留必要的任务传递处理。

## 实际客户端验证

使用本机 Codex CLI 0.153.4、隔离的临时配置和实际子代理工具。父代理派发两名子代理，禁止继承父会话，随后向第一名子代理发送新的补充任务。抓取请求确认全部使用 `gpt-6.1-sol`、`medium`。

| 路径 | 子代理一 | 子代理二 | 新的后续任务 |
| --- | --- | --- | --- |
| 原网关 `00b8ccd5`，Codex v2 | Payload 为空 | Payload 为空 | 补发仍为空 |
| 修复后的本地完整网关，Codex v2 | `2 DELIVERY_ONE_A91F` | `357 DELIVERY_TWO_B72E` | `15 FOLLOWUP_C83D` |
| 修复后的本地完整网关，旧版子代理协议 | `2 DELIVERY_ONE_A91F` | `357 DELIVERY_TWO_B72E` | `15 FOLLOWUP_C83D` |

修复版本测试链路为实际 Codex → 本地修复版 Handler/执行器 → 用户提供的网关 → 真实模型。第二层网关仅作为模型访问入口，测试传输层使用普通 API 请求头，避免把后端专用会话头再次解释为客户端身份。该测试未部署远端服务；测试密钥未写入源码或报告。

自动回归覆盖 HTTP/WS 执行器的完整参数流、终态缺失 output 时的恢复、Unicode/转义字符跨块、任务原文、名称碰撞、普通工具保持不变、扁平工具名、仅在历史中声明的工具，以及旧密文历史后的用户消息、工具结果、重新派发和 previous_response_id 续接。直通模式同样覆盖旧历史继续对话。

协议背景：[OpenAI Multi-agent 文档](https://developers.openai.com/api/docs/guides/responses-multi-agent) 描述了 `agent_message` 的加密内容块；具体兼容行为以本次客户端请求记录和回归测试为准。
