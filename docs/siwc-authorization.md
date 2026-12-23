# ChatGPT SIWC：OpenClaw 授权与推理

此实现位于 `sever`。SIWC 是普通 OAuth 账号的一种授权来源和账号级推理路径，授权完成后直接加入现有账号表。新账号默认 SIWC 开启、Codex 关闭、BPS 关闭，无需先去另一个列表同步或启用。分组、代理、并发、启停、用量查询和刷新沿用原账号管理流程。同邮箱授权关联同一账号，两种凭据独立保存，不互相覆盖。

## OpenClaw 授权对齐

新授权移植自 OpenClaw 提交 `b3196dfda33555857eae9cd52ea29367a91bd9ea` 的 `extensions/openai/token-sharing.ts`、`token-sharing-oauth.runtime.ts`、`openai-oauth-http.runtime.ts` 及 PKCE、回调和 OIDC 依赖。源码已下载并核对，来源和 MIT 许可在 `THIRD_PARTY_NOTICES/OpenClaw-SIWC.txt`。

| 项目 | 新授权行为 |
| --- | --- |
| 授权入口 | `https://auth.openai.com/api/accounts/authorize` |
| 首次注册 | `client_id=dynamic_agent_client`，`agent_name_hint=OpenClaw` |
| 回调 | 固定 `http://localhost:8080/auth/callback`；脚本监听 `127.0.0.1:8080` |
| scope | `openid email profile resource.invoke chatgpt.tokens.use.direct offline_access` |
| resource | `https://api.openai.com/v1` |
| PKCE | 32 随机字节、base64url 无填充、S256 |
| state、nonce | 各自独立生成 32 随机字节，每次更新 |
| 名称提示 | 仅首次注册发送；之后使用该授权实际签发的 client ID |
| 其他提示 | 不加 ext_agent_host_id、login_hint、id_token_hint 或 prompt |
| Token 入口 | `https://auth.openai.com/api/accounts/oauth/token` |
| 限制 | 授权 5 分钟；授权 HTTP 30 秒；响应最多 1 MiB；禁止重定向 |

兑换使用回调签发的 client ID、code、PKCE verifier、原 redirect URI 和 resource。刷新表单仅发送 grant_type、client_id、refresh_token、resource。校验 state、重复参数、RS256 ID token 签名、issuer、audience、有效期和账号身份；登录还校验 nonce。

应用层的参数集合、顺序、编码、随机数规格、表单、请求头和校验行为有对照测试。Go 和 Node/Undici 的 TLS 实现不同，不宣称网络指纹完全相同。本地 authorization_profile 区分 OpenClaw 与旧 T3 注册，不发给上游；旧 T3 保留原 client ID、主机标识、回调及校验规则。名称相同不代表已获订阅使用资格。

## 使用入口

**账号管理 → 添加账号 → OAuth 授权 → ChatGPT SIWC**。生成链接后完成浏览器授权。远程部署时，localhost 指向当前电脑；没有本机监听时，可复制失败回调页的完整 URL，粘贴回面板完成兑换。保存后出现在现有账号管理页，不需要重启。

页面采用两个独立保存的步骤：可先选 Codex OAuth 或 SIWC，第一步确认成功即保存账号，然后自动生成另一种授权链接。第二步可以跳过、关闭或重试，第一步的授权不会回滚；两种授权都提供完整链接和复制按钮。第二步绑定第一步的账号 ID，邮箱不同会拒绝关联。已有账号的 OAuth 重新授权也复用此流程。

仅完成 Codex OAuth 的新账号沿用默认 BPS。页面成功完成 SIWC 且获得 plan usage scope 时，默认启用 SIWC、关闭 Codex/BPS；之后补充 OAuth 不改变这一选择。已有账号也采用此规则，但代理、分组、并发、模型范围等设置不变。SIWC 回调未授予 plan usage 时保存凭据并提示缺少权限，不激活已有账号的 SIWC 路径。仅生成链接、失败或跳过均不切换路径。

不再保留上方 SIWC 测试列表。账号行的菜单提供刷新 AT 和 SIWC 凭据导出；原“编辑配置 → 请求路径”中配置 Codex、BPS、SIWC 及重新授权。支持模型使用原模型编辑器，可分别限制三个路径。SIWC 模型范围为空时不额外限制；同步模型后同时遵守账号模型清单。

开启 SIWC 只改变推理路径，不排除原有 WHAM 额度、套餐、用量与账号维护流程。SIWC AT 能否通过 ChatGPT 后端额度查询或原生/BPS 调用，仍取决于上游实际权限；查询失败不会伪造剩余额度，单独的普通 WHAM 401 不判定账号失效。新请求同时匹配多个路径时优先 SIWC，已有会话保留原路径，避免混用上游上下文。

自动回调可在浏览器所在电脑运行 Python 3.10+：

```sh
python tools/siwc/authorize.py --server https://codex.example.com --output ./siwc-account.json
```

脚本交互输入管理密钥，先占用 IPv4 8080，再打开浏览器，兑换成功后才显示完成。端口占用不随机改端口。同一电脑同时只能进行一次自动回调授权，已保存账号数量不受此限制。

- `--registration-id <id>`：重新授权原记录，保留注册身份。
- `--proxy`：交互输入后端授权代理，空值直连；不改变浏览器代理。
- `--host-key`：仅旧 T3 兼容流程，新 OpenClaw 授权拒绝此参数。

凭据保存到服务器及指定的新 JSON 文件，不输出到终端，不覆盖旧文件。Windows 文件继承目录 ACL，POSIX 文件使用 0600。SIWC 凭据不能导出成 Codex CLI 的 auth.json，使用 SIWC 专用导出。

## 推理、工具与附件

模型目录固定 `GET https://api.openai.com/v1/models`；推理固定 `https://api.openai.com/v1/responses`，WS 使用相同主机和路径。Bearer 使用 SIWC AT，连接池与 ChatGPT backend-api/BPS 独立。

### 推理连接容量

系统设置 → Codex → **SIWC 连接与传输**提供以下独立设置，保存后无需重启：

| 设置 | 默认值 | 范围 | 作用域 |
| --- | ---: | --- | --- |
| WS 连接池上限 | 256；保留已有配置 | 1–16384 | 当前实例的 SIWC WS 池，包含活动及空闲条目 |
| HTTP 推理连接上限 | 6144 | 1–16384 | 每个代理 URL 与上游主机；直连账号共用同一池 |
| WS 同时握手上限 | 512 | 1–2048 | 每个代理 URL 与上游主机，仅统计尚未完成 Upgrade 的连接 |
| 上游连接等待上限 | 5 秒 | 1–300 秒 | HTTP／WS 握手从获取连接开始，到 `GotConn` 为止 |

HTTP 推理、WS 握手和 OAuth 凭据刷新使用独立 transport。HTTP 长流不再挤占新 WS 握手额度，已升级的 WS 不占握手额度。HTTP／握手上限变化后，新请求使用新池，旧请求自然结束；这段过渡期的活动总数可能高于新上限。空闲 transport 定期在后续请求中清理，监控不初始化连接或读取凭据。

获取连接超时返回 503，内部错误码为 `siwc_connection_queue_timeout`，日志保留 `transport_queue_ms`；普通客户端仍经过既有错误脱敏。此超时不代表上游拒绝 WS，不触发永久 HTTP 回退。获得连接后撤销等待计时，不限制响应头等待或模型生成时长。调用方取消照常释放，已发送请求仍遵循现有有界收尾策略。

活动并发近似 `RPM × 平均完整耗时秒 / 60`。5000 RPM、60 秒完整耗时约需 5000 条活动连接，因此可从 WS 8192、HTTP 6144 开始验收；120 秒则约需 10000 条，必须同时核对 CPU／内存及空闲保留。上限不会预先分配全部连接，也不保证上游或机器能承载对应流量。原有 WS 上限不会被升级过程自动改写。

对外支持 Responses、Chat Completions 的流/非流，以及 Responses WS。上游 HTTP 固定 stream:true、store:false；非流式聚合真实终态。按官方最小推理示例构造请求头，不再发送 `x-openai-chatpass-test` 测试头，也不透传调用方 Codex 账号、设备或认证头。

SIWC 推理默认 User-Agent 为 `OpenAI/JS 7.23.0`，对应上述 OpenClaw 固定版本使用的 OpenAI JS SDK 默认值。系统设置 → Codex → 客户端与指纹 → SIWC User-Agent 可编辑；点击“保存身份配置”后对新请求生效，留空恢复默认。复用现有 `codex_user_agent_config.siwc_user_agent` 设置并持久保存；不影响 Codex/BPS 的 UA，也不改变 OAuth 兑换/刷新使用的 `undici`。WS 按握手 UA 隔离连接，修改后新请求恢复历史并使用新连接，已有请求继续完成。

保留工具名称、namespace、call_id、参数、大整数、图片和内联/URL 文件。system 转 developer；平铺 function/custom 声明移到 `additional_tools`，并填写官方要求的 `role: "developer"`，命名空间声明保持原结构。旧历史中的 `additional_tools` 如果缺少 role、为 null 或空字符串，同样补齐；不会给 function_call / function_call_output 强行添加消息角色。修复数量记录于 `upstream.siwc.adaptation.tool_roles_repaired`。已知不支持的控制参数移除并记录字段名。音视频、Files 上传引用及不支持的 hosted 工具明确报错，不静默删除内容。

懒加载选号同时识别独立的 SIWC 凭据，不要求再授权 Codex OAuth 才能使用 SIWC。账号状态、授权范围、冷却和额度门禁继续执行。选号拒绝样本的 `availability_check` 区分 standard / lazy / indexed；SIWC 样本额外记录启用、授权和凭据是否存在的布尔值，不记录令牌、注册 ID 或用户身份。可据此区分懒加载判断、路由未启用和凭据缺失。

2026-10-14 实测，此授权路线拒绝 `compaction_trigger` 输入，独立上游 `/responses/compact` 也未获授权。显式压缩改用官方 [服务端自动压缩](https://developers.openai.com/api/docs/guides/compaction)：仅移除直接输入中的控制触发器，按下面的规则设置 `context_management` 中的 `compact_threshold`。普通请求原有的 `context_management` 保留；工具结果中的同名字段及历史正文不改动。专用下游 `/responses/compact` 及非流式触发器请求仍聚合为 `response.compaction` JSON，保持原账号、子智能体、鉴权作用域和账号传输设置，不自动消耗父账号的 Codex 凭据。诊断记录 `adaptation.compaction_mode=server_auto`。

在「设置 → Codex → 连接与传输 → SIWC 连接与传输」中修改「SIWC 压缩触发阈值（token）」。字段 `siwc_compaction_fallback_tokens` 接受 1,000 到 2,147,483,647 的整数。sever 沿用原来的 1,000 作为默认值，清空也恢复 1,000。保存后对下一次显式压缩生效，进行中的历史重放和传输回退沿用原值。

- 客户端明确传入不低于 1,000 的整数时保留该值，非法值或重复规则返回参数错误。
- 未传、传入 `null` 或空白字符串时，HTTP 和 WS 首次请求直接使用后台设置。无需读取上轮用量、计算比例或额外预热。
- 阈值只决定何时触发压缩，摘要长度由上游决定。`upstream.siwc.adaptation` 中的 `compact_threshold` 记录实际发送值，`compact_threshold_source` 为 `client` 或 `fallback_setting`。

仅在显式压缩时，网关设置低推理档，临时移除顶层托管搜索，追加本轮维护指令，并指定随机命名的空参数确认函数。网关不执行该函数。只有名称匹配、带调用编号、参数为空对象且已完成的确认才会被移除。私有指令、声明、参数和确认不会进入公开事件或续聊历史。普通对话和调用方主动启用的自动压缩沿用原有流程。

在同一账号、授权和请求内，只允许以下两种恢复。两种恢复都要求完整历史可核验、没有拒绝和业务动作。不能用未完成结果替换历史。

1. 若已收到成功终态和私有确认、实际输入超过 1,000、没有压缩项且后台阈值高于 1,000，可仅对本次请求降到 1,000 纠正一次。客户端明确传值或后台已填 1,000 时不做这次纠正。
2. 若上游在压缩项和临时推理之后明确返回 `max_messages` 未完成终态，丢弃本轮结果，保留原输入，仅用维护指令重做一次。保留客户端明确传入的阈值，后台阈值在本次恢复中使用 1,000。该恢复可以接在第一种纠正之后，之后不再重发。

恢复时客户端仍只看到一个响应编号，只有最终交付的结果携带相应用量。内部分次用量保留在诊断中，上游仍可能计量。`upstream.siwc.adaptation.compaction_control` 为 `forced_ack_v2`。发生纠正或消息上限恢复时，阈值来源可变为 `ack_floor` 或 `message_limit_floor`。`upstream.compaction_result` 记录首次压缩项和终态耗时、加密保留的后缀数量、未交付用量及恢复标记。

显式压缩在上游成功终态才确认。网关按输出索引核对分项与终态，选择最后一个有效的原生检查点，给客户端发送一对 `added`、`done` 及完成事件。终态未带输出数组时，只有索引从零开始连续、所有已开始的条目都有完整结果，才能从分项恢复。空 JSON 确认可以由多个文本片段组成。

没有业务后缀的检查点保持原 ID、密文和扩展字段。若检查点后还有完成的助手文本或成对的工具调用与结果，网关用调用方绑定的 `c2c:window1:` 封装保留原始检查点和这些条目。封装前最多 1 MiB，后缀最多 128 项。续写会核对原账号和授权。缺少真实检查点、拒绝回答、索引冲突、工具未配对、越界或断流均不能替换历史。上述恢复结束后仍缺少有效压缩结果时，阻止继续重发，原请求方应保留完整历史。普通自动压缩继续保留正常输出。旧 `c2c:v1:` 摘要仍按原调用方和数据库密钥读取。

压缩后再声明托管搜索时，若请求仍走 WS 且可以完整恢复历史，网关会在同一租约下更换上游连接，保留图文搜索声明和域名限制，诊断原因为 `post_compaction_search`。已有的 HTTP 路由策略不变。纯文本可继续复用连接，仅剩原连接持有历史时不会为恢复搜索而丢弃该连接。

同一服务的副本要共享原数据库密钥。旧版本不能读取 `c2c:window1:`，发布或回滚期间需保证携带此类状态的续写仍由支持该版本的副本接收。

工具声明格式依据：[OpenAI additional_tools 文档](https://developers.openai.com/api/docs/guides/tools-tool-search#add-tools-at-a-specific-point-in-the-input)。

响应沿用内部 metadata 和敏感头过滤，业务工具内容、usage 和错误排查信息保留。用量采用实际返回值，不扣减 BPS 固定开销；未返回的缓存写入、订阅余额不伪造。授权和模型列表成功不等于某次推理已获资格。

## SIWC 字段隐私

官方 SIWC HTTP 最小示例使用 Bearer AT、Content-Type、model、input、store:false、stream:true；没有要求另传设备 ID、邮箱、Codex task/turn/session ID。AT 本身仍由 OpenAI 签发并绑定授权账号，不是匿名凭据。授权/刷新与推理分开：推理不携带 RT、ID token、client ID、主机 ID 或回调地址。

- 出站头主动设置 Authorization、Content-Type、Accept、已配置的 SIWC User-Agent，以及按下述会话规则保留或生成的 Session-Id、Thread-Id、X-Client-Request-Id；WS 库另加握手所需字段。实际地址始终是 api.openai.com/v1/responses。
- 请求体采用推理字段白名单；清除顶层和 input 条目外层的身份、设备、metadata、路由及 Turn-State。reasoning、text、access_programs、prompt_cache_options 也只保留对应功能字段。只处理协议外层，不改提示词、工具参数/输出、JSON schema、namespace、call_id、图片或文件正文。
- prompt_cache_key 优先采用调用方提供的种子；缺失时可采用显式会话标识或对话开头推导的种子。发往上游前按账号、SIWC 注册身份和鉴权调用方生成稳定的 HMAC 键，AT 刷新不改变它；没有可用种子时不随机补造。comparison_response_id 只在本地缓存确认同调用方、同账号及同注册后保留；无法确认则省略这项可选诊断，继续正常推理。
- 返回给用户的协议地址将 https://api.openai.com/v1/responses 显示为 https://chatgpt.com/backend-api/codex/responses，WS、base_url 等对应投影；不更改真正出站地址及管理员诊断。生成的正常回答、工具参数、文件链接中的业务 URL 不替换。
- 响应头仅保留类型、模型、请求 ID、重试/限流信息和已保护的 Turn-State。Cookie、账号/设备/UA、内部路由、Location、Link、trailer 等不透传。响应的内部 metadata 和身份字段同样清理。
- 上游实际返回 x-codex-turn-state 时，沿用已有加密存储与本地签名映射，作用域另加 SIWC 注册身份，并绑定账号、调用方及会话。符合原协议形状的 780 字符票据映射后仍为 780 字符，但不是原值。头部、SSE 与 JSON 中使用同一映射；不能跨账号或回流成 Codex/BPS 凭据。SIWC 本身不靠该票据续接，仍使用同 WS 的 previous_response_id。上游未返回则不补造；映射存储失败时省略可选票据，不中断推理。
- 管理诊断保留真实路径、上游错误和票据映射信息。错误分类、重试和封禁判断使用原始错误，用户错误出口继续使用已有公开错误投影。诊断仅记录移除字段名，最多 32 项、每项 128 字节，其余计数，不记录其值。

这些措施隔离协议身份信息，不自动删除用户主动写在提示词、源码、工具输出或附件中的个人信息；也不改变真实 token 统计或计费。

SIWC 推理请求现保留稳定的 `session-id` 和 `thread-id`，HTTP 请求与 WS 握手使用同一身份规则。优先使用调用方的有效会话／线程 ID（兼容 Session_id、原始 Chat client_metadata 和 WS 当前帧 metadata）；缺失时按调用方、账号、注册身份、模型和准确子会话生成稳定标识。逐请求的 Idempotency-Key 和 turn_id 不参与生成。已校验的响应历史与现存 WS 保存该标识，避免仅凭 previous_response_id 续接时重新生成；本地账号、智能体、连接池和历史所有权仍使用隔离作用域。

本次实测，同账号、同报文和同 prompt_cache_key 的 HTTP 请求在缺少 session-id 时可能持续零缓存；补齐稳定 session-id 后可以持续命中。WS → HTTP 和 WS 重连时也保留该标识。开启 Plus 共享缓存会话（`plus_shared_cache_session_enabled`）时，无显式会话头的请求在 WS 与 HTTP（含 `supplemented_session_http` 及 WS 降级 HTTP）下统一复用同一 `(owner, model)` 的 20 万轮 unknown-session 分配结果；显式会话在两种传输下均按相同 `(owner, clientSession, clientThread)` 派生共享 `Session-Id` / `Thread-Id`。它不是缓存命中保证：模型前缀、缓存可用性及上游路由仍有影响。日志 `cache_session_hash`、`cache_session_id_prefix` 与 `cache_session_source` 记录实际出站标识的摘要、8 位 UUID 前缀与来源（Plus：`unknown_session_ws` / `unknown_session_http` / `unknown_session_pending` / `explicit_shared` / `generated_shared`；非 Plus：`unknown_convergence` / `client` / `generated`），不直接记录该字段完整原值。turn_id 的子会话对照未发现稳定的缓存收益，因此不额外透传；仍由现有本地日志记录轮次，子线程继续按 thread_id 分开续接。

## HTTP / WS 续接

| 情况 | 行为 |
| --- | --- |
| HTTP | 按鉴权调用方从本地缓存恢复完整历史，不向 SIWC HTTP 发 previous_response_id |
| 同一有效 WS | 历史前缀匹配后发送新增 input 和该连接的 previous_response_id |
| 自动模式 | 首次回退前优先 WS，按实际待发帧判断；超出阈值等原因回退 HTTP 后，同一会话继续 HTTP，不因报文缩小或提高阈值自动切回 WS |
| 手动选择 HTTP / WS | HTTP 固定 SSE；WS 固定 WebSocket，不自动改 HTTP |
| 从 HTTP 回到 WS | 只使用仍有效的 WS 响应 ID，并补发旧 WS 未见过的输入及助手输出；HTTP 响应 ID 不发给 WS |
| 上游忘记 previous ID | 明确拒绝旧 ID 且有完整本地历史时，新建 WS 完整重放一次；自动模式下恢复帧超限则用 HTTP |
| WS 不受支持或帧过大 | 自动模式下，握手 404/405/426/501，或推理事件前收到 1009，可回退 HTTP 一次；401/403/429/503 不触发传输回退 |
| 切号 / 换注册 | 不复用原 WS 和上游 ID；重放消息与工具，去掉账号绑定的加密推理/压缩条目 |
| 换代理 / 模型 | 使用独立连接作用域 |
| 主线程 / 子线程 | 跟随根会话选择账号与智能体，但按稳定 thread_id 隔离 WS 历史，避免交错请求覆盖前缀；无法确认子线程身份时不借用父连接 |
| 本地缓存失效 | 原连接仍持有匹配上下文时可续接，否则要求完整 input |

自动模式首次回退后保留 HTTP 选择，释放不再使用的 WS 槽位；排队请求取得租约后再次检查，避免回退期间又建立 WS。状态按调用方、账号、注册身份、模型、准确子会话和 Chat/Responses 入口隔离，不修改上游缓存键。手动固定 WS 可覆盖选择；恢复 auto 仍沿用已有 HTTP 状态。单独的搜索 HTTP 请求不锁定父会话传输。

HTTP 选择独立于 WS 空闲时间、池回收及大小阈值。保留最近 65,536 个本地状态，每次使用续期，24 小时无活动后过期；可写入共享运行缓存，成功响应历史也携带内部选择用于只传 previous ID 的续接。未配置共享缓存时，重启会丢失仅存于进程的状态；历史仍可用时可恢复。日志 `http_affinity.reason` 保留最初原因，`source` 区分 fallback/session/response_history；后续固定 HTTP 不重复计入新回退。这个选择减少传输切换，不保证上游缓存命中。

系统设置的 `siwc_ws_max_payload_mib` 控制 SIWC 自动模式的 WS 回退阈值，默认 15 MiB，可设 1–15 MiB 整数；按实际待发、压缩前的 JSON 计算，已有续接只计算增量。保存后下一次请求生效，不关闭现有连接；写入数据库失败不发布运行配置。15 MiB 是给实测上游消息体限制保留余量的本地门槛，不是上游通用规格。若首包超过门槛且没有已有 WS 前缀，自动模式仍需 HTTP 全量发送；提高连接池或历史缓存容量不能改变这个限制。上传中收到上游关闭时，保留读取端的真实 Close 码（例如 1009）和写入失败阶段，不自动重放部分写出的请求。`transport_scope_kind` / `transport_scope_hash` 仅记录本地连接分区类型及摘要，不暴露线程正文。

WS 历史前缀先比较原始字节指纹；最近 8 项、单项不超过 16 KiB 的完整证据可进一步确认等价 JSON（字段顺序、等价字符串转义，以及相同加密 reasoning 的可选空 `content: []` 被省略）。比较保留全部未知字段，保留大整数及数组顺序，不解析工具参数字符串；重复键、超出结构预算、密文或正文变化均不认定等价。证据只存指纹，不保留额外正文。接受等价项时记录 `continuation.reason=matched_equivalent` 和 `equivalent_items`；显式 previous ID 搭配完整历史也使用同一规则，避免重复拼接历史。

若上游返回已知的 HTTP 507 文本 `exceeded request buffer limit while retrying upstream`，用量日志分类为 `request_buffer_limit` 并显示缓冲区超限原因。它是请求级错误：停止本地重试（包括持续重试），保留原会话归属，不降低账号健康度。HTTP 对外保留 507、附 `X-Should-Retry: false`，正文仍使用通用脱敏。等价历史修复减少不必要的全量上传，但不能消除新连接或真正大请求遇到的上游缓冲限制。

SIWC WS 连接池默认上限 256 条，可设 1–16384 条；空闲保留默认 15 分钟，可设 1–60 分钟，每条连接串行执行。历史使用网关现有有界进程内缓存；SIWC 保存完整历史及带条目数的归属元数据，不使用原生工具缓存的 200 项尾部裁剪。仍遵守原有内存上限（默认单条 8 MiB、总计 64 MiB）和重建上限（默认 64 MiB），SIWC 每份完整历史最多 8,192 项。超限不缓存残缺历史，不把它当作完整历史继续。

超过单条内存限制的 SIWC 历史落入受限临时文件缓存：进程最多 64 份、合计 256 MiB（含文件帧开销），有效期沿用响应缓存 TTL（默认 10 分钟），超额按最近使用淘汰。复用现有私有临时文件实现，在系统临时目录创建；Unix 使用 0600 并立即 unlink，其他系统在关闭时删除。过期、淘汰和正常关闭都会清理，Go 堆不额外保留附件副本。临时目录不可写或空间不足时记录 `storage_error`，不截断已经成功生成的回复。

配置共享 Redis 时，SIWC 在发送 `response.completed` 前同步确认历史写入，等待受调用方取消和 2 秒上限约束；共享写失败仍可使用当前实例的内存/文件或原 WS。重启、淘汰、过期，以及未成功写入共享缓存时切换实例，仍可能影响只带 previous ID 的调用。store:false 不提供上游持久历史保证；调用方带完整历史更稳妥。SIWC 使用账号自己的 `siwc_transport` 设置，默认 `auto`；原生 Codex 的强制 WS、压缩、分帧开关不改变该选择。WS 连接保活开关和间隔由 Codex / SIWC 共用。

诊断 `upstream.siwc.history_lookup/history_source` 标明恢复结果及 memory/tempfile/shared 来源，`history_cache` 记录保存结果、条目数、字节数、本地状态和共享写入状态，不含提示词、文件正文、归属凭据或临时路径。已被旧版本裁掉归属头或缺少正文的历史无法补回；完整旧版 v1 条目仍兼容读取。

HTTP 多轮可保留旧图片与文件的上下文，但这不是上游增量续接：历史中的 `input_image`、内联 `file_data` 或 `file_url` 仍随完整 `input` 发送。不能借普通 API 的 Files 上传接口创建可省略正文的文件引用；SIWC 预览不支持该接口。带 URL 只省本地传输正文，不保证上游不会重新下载。是否返回 WS 每次重新判断，不永久锁定 HTTP；如果未进入 WS 的历史本身仍超限，继续用 HTTP 保留完整内容。

SIWC 生产流可能在 `output_item.done` 中提供完整消息/工具调用，但在 `response.completed.output` 返回空数组。HTTP 和 WS 都用现有有界输出收集器补齐终态，再保存历史和生成非流式结果；保留 `namespace`、`call_id`、加密推理和精确参数，不仅缓存用户输入。

隔离包括鉴权调用方、账号、注册身份、模型及代理。API Key 授权组和分流先执行；选中 SIWC 后重试保持 SIWC 类型及允许组，不自动混入原生/BPS。已输出或结果不明的网络失败不由传输层自动重放。

## 刷新、保存与日志

- siwc_credentials 保存唯一 RT；siwc_accounts 一对一关联调度账号。重新授权、刷新保留账号 ID、分组和限额。
- 复用 CODEX_CRED_ENCRYPTION_KEY 加密能力；未配置时沿用明文存储。解密失败的密文不作为 token 或代理发出。
- 原后台刷新任务、推理和管理按钮共享 revision + 数据库租约。AT 到期前 5 分钟进入刷新，使用该授权签发的 client ID 和 SIWC 刷新端点，保存新 AT/RT；不使用旧 Codex 的刷新参数。并发请求重读新 AT，已被其他请求刷新过的旧 AT 不重复轮换 RT。
- 推理前临近过期会刷新；确认 token 过期的 401 最多刷新重试一次。403、429、503 保留状态及 Retry-After，不作为正常传输回退条件。
- 临时刷新失败退避 30 秒；invalid_grant/invalid_client/unauthorized_client 标记重新授权。成功轮换即使调用方断开也尽力原子保存。
- 推理、模型同步和关联账号的重新授权以账号当前代理为准，遵守账号 → 分组 → 代理池 → 全局的选择顺序；清空代理不恢复旧授权代理。代理池无可用出口时不直连回退。授权窗口预填账号绑定的代理，打开时刷新代理绑定数量；显式选择另一代理只用于本次授权，不改变账号绑定。
- 诊断标注 upstream_route.mode=siwc，记录传输、条目/字节、恢复、切号、连接复用、回退和字段适配名称；不记录 AT/RT、完整授权 URL 或文件正文。
- 普通调用方收到的 `subscription_sharing_*`、`chatpass_v2_*` 及网关本地 `siwc_*` 错误统一为 `code=upstream_error`、`type=upstream_error`、`message=上游请求失败，请稍后重试。`，不返回原来的权限字段、参数和详情。Anthropic `/v1/messages` 使用该协议的 `type=api_error` 和相同的通用文字，覆盖 HTTP、首字前失败和输出后的流内错误。HTTP 状态码、已有的 Retry-After、SSE/WS 事件格式保留；资格不足的 403 不改成 503。Chat Completions 的流内 error 保留真实错误分类后再脱敏，不将其误报为普通断流。错误分类、刷新和重试仍使用原始错误，管理端诊断及受保护的 NewAPI 诊断仍保留原始原因。模型文本和工具结果不按错误码关键词改写。
- pending 授权仅在内存，重启需要重来；已保存记录从数据库恢复。远端撤销仍在 ChatGPT 设置操作。

## 管理接口

账户管理支持按邮箱目录导出 ZIP：选中父账号会包含它的 `codex.json`（有原生凭据时）及所有 `siwc-01.json`、`siwc-02.json` 等授权，包括停用的智能体。展开子列表后可多选，仅导出选中的 SIWC 智能体。普通 JSON 导出同样包含全部注册，不再只导出父账号的首个注册；TXT 无法保留 SIWC 授权上下文，继续拒绝 SIWC 导出。

JSON / ZIP 导入入口支持多个 ZIP 与 JSON 混合上传，也支持拖入或选择文件夹。ZIP 无需手动解压；内部只接受 JSON 授权文件，不接受嵌套压缩包、加密文件、重名文件、符号链接或越界路径。直接从压缩流读取，不向上传者指定的路径解压；同一批文件解压后合计最多 200 MiB、20,000 个授权文件，超限请拆分。

导入按邮箱合并父账号，按已注册的 client_id 去重智能体，继续拒绝同 client_id 的身份冲突及旧凭据覆盖新凭据。新注册恢复导出的子项名称、启停和模型范围；子项并发统一跟随主账号，旧导出中的独立并发字段忽略，已有记录在升级启动时自动移除该字段。其他已有父账号和子项的本地设置保持不变。代理沿用已有“携带代理 / 采用文件代理”选项。导出只读取保存的凭据，不刷新授权；导入沿用原有维护流程，不新增 Codex/BPS 最小模型探针。

前缀 `/api/admin/oauth/siwc`，使用管理鉴权，普通调用 API Key 无权访问。响应 no-store，只有显式导出返回完整凭据。

| 方法 / 路径 | 用途 |
| --- | --- |
| POST /generate-auth-url | 生成授权；新注册只能使用固定 localhost 回调 |
| POST /exchange-code | 提交 session_id、完整 callback_url；页面附带 enable_inference:true，在保存成功且具备 plan usage scope 后切换到 SIWC |
| DELETE /sessions/:id | 取消 pending |
| GET /registrations | 授权、关联账号、模型和开关摘要 |
| POST /registrations/:id/export | 完整凭据导出 |
| POST /registrations/:id/refresh | 提交当前 revision，手动刷新 |
| POST /registrations/:id/models | 同步模型 |
| PATCH /registrations/:id/inference | enabled、allowed_models、transport（auto/http/ws） |

首次授权可提交 `{"redirect_uri":"http://localhost:8080/auth/callback","proxy_url":"http://your-proxy:port"}`。授权成功即保存并默认启用 SIWC。页面配置使用原 `/api/admin/accounts/:id/scheduler` 接口的 `siwc_enabled`、`siwc_models`、`siwc_transport` 字段；原授权管理接口保留给脚本兼容，不再构成独立账号界面。

`generate-auth-url` 支持 `account_id`，补充授权会按该账号当前代理配置解析并固定本次后端兑换出口；显式选择代理只影响本次授权。旧脚本兑换时未传 `enable_inference`，以及仅刷新 AT 的操作，仍保留已有账号的路径开关。Codex OAuth 使用同样的 `account_id` 绑定方式和 `/api/admin/oauth/sessions/:id` 取消接口；绑定账号的 OAuth 回调须在管理页确认后由账号更新接口保存。

## 验证与参考

参数、JWT、刷新租约、账号迁移、HTTP/SSE/WS、多轮和字段保留使用本地模拟上游及测试签名 JWT 验证。2026-10-09 另用一个明确授权的 SIWC 账号和指定代理实测 `gpt-6-astra`：WS 首轮 PDF + 图片及后续三个纯增量请求均完成；WS → HTTP 全历史 → 原 WS 增量也完成，正确读出旧文件和 HTTP 轮新增的随机标记。实际 Go 执行器重复通过此流程。该结果证明被测账号当时可用，不代表所有订阅均有资格。

- [OpenClaw 固定版本](https://github.com/openclaw/openclaw/tree/b3196dfda33555857eae9cd52ea29367a91bd9ea)
- [SIWC 授权](https://developers.openai.com/siwc/token-sharing-open-source/sign-in)
- [模型与推理](https://developers.openai.com/siwc/token-sharing-open-source/models-and-inference)
- [预览限制](https://developers.openai.com/siwc/token-sharing-open-source/preview-limitations)
- [错误与恢复](https://developers.openai.com/siwc/token-sharing-open-source/errors-and-recovery)

### SIWC 测试与额度状态

`subscription_sharing_usage_limit_exceeded` 是套餐用量拒绝，不按普通短时 429 重试。暂停父账号及其子智能体的新请求，优先沿用账号已记录、确已耗尽的 Codex 5h/7d 窗口重置时间；两个窗口都满时等到较晚的重置时刻。不会从报错时间重新计算 7 天。首次拒绝触发一次 WHAM 查询，重复错误不会反复触发查询。没有真实重置时间时持续显示额度暂停，不伪造 100% 用量或重置日期；后续有效额度查询可补全重置时间。暂停写入数据库，进程重启、凭据刷新、空/失败的额度查询和积分开关不会解除。达到已知重置时间后恢复调度；管理员成功测试或明确清除暂停也可恢复。

该错误码也可能表示应用额度限制，不能仅凭错误码判定整个套餐耗尽；原生 Codex 低用量本身不能证明 SIWC 已恢复。参见 [OpenAI 错误恢复文档](https://developers.openai.com/siwc/token-sharing-open-source/errors-and-recovery)。

单次/批量模型测试分别保存最近结果、模型、时间、实际传输、上游状态和错误；WS 关闭码独立显示。合成 SSE 的 200 不再冒充 WS 上游状态。只有成功终态及有效测试输出才记为测试成功。

账号的“可调度”表示本地授权、开关和健康状态允许参与选号；不保证上游准许所有模型。最近测试结果独立显示，不通过额度是否可查询来推断模型权限。只有 SIWC、没有 Codex OAuth 的账号显示额度不可查询，不计入额度采样总数。已有 Codex OAuth 的账号仍用原 WHAM 查询，不用模型测试伪造额度。账号行不提供 ChatGPT 用量外链。

OpenClaw b3196df 的 SIWC 路径明确强制 SSE；本项目自动模式在实测成功后改为 WS / HTTP 选择，授权流程与默认 UA 仍沿用该参考实现。101 握手成功不单独视为推理成功，仍需 `response.completed`；1011 等未明确拒绝推理的断开不自动重放。


### SIWC Chat 历史与缓存键

Chat Completions 使用未翻译的原始请求解析会话元数据。SIWC 保留原始 `prompt_cache_key`，缺少时可使用显式会话标识或开头内容推导的种子；缓存键发往上游前仍按调用方、账号和智能体做隔离哈希，会话头采用前述保留或生成规则，设备元数据不透传。逐请求的 `Idempotency-Key` 不参与会话选号。内容推导仅作软粘性，模型和工具目录变化不改变该键，不能用它证明父会话归属；相同开头仍需要客户端会话 ID 才能区分。

SIWC 上游输出中的 reasoning、phase 等内容不能由标准 Chat 历史原样带回。连接仅保存本地 Chat 转换结果的摘要，下一轮完整可见历史严格匹配时使用同一 WS 的 previous_response_id，诊断为 `matched_chat_projection`。不通过任意跳过历史、工具参数或消息来制造匹配。Chat 与 Responses 的连接内历史分区隔离；未知输出、编辑/裁剪历史、换连接时恢复全量，不自动发送模型预热或重试。`cached_tokens=0` 仍可能出现在成功的 WS 增量请求中，不能单凭此计数断定本地连接或历史丢失。

空闲连接后台持续读取控制帧并回复上游 Ping。开启系统“WS 连接保活”后，SIWC 同样使用“WS 保活间隔”，默认 60 秒；弱网模式下暂停主动 Ping。已有空闲连接约 5 秒内读取开关和间隔更新。只写控制帧，不发送模型探针，也不因等待 Pong 重试模型。Ping/Pong 不计入真实请求复用次数，不刷新请求空闲回收时间；到达配置的空闲保留期限即关闭，提前断开则停止，不自动重连。日志记录实际启用状态、间隔、主动 Ping 次数、收到的 Ping/Pong、写失败及最后发送时间。

### WS 回退 HTTP 与缓存

`auto` 在首次回退前按实际 WS 候选帧判断传输；回退后，在上述 HTTP 选择状态的有效期内，同一会话继续 HTTP，报文缩小或提高阈值不会自动切回 WS。回退释放不再使用的 WS 槽位，HTTP 成功不会把它的 response ID 当成 WS 可续接的 ID。管理员手动固定 WS 时，仍需按该连接已知的历史判断增量或完整重放，不额外发送模型预热请求。

普通函数/自定义工具转换出的 `additional_tools` 已经存在于同一 WS 的前序上下文时，不再在每轮自动/不调用工具模式下重复注入相同声明；新连接、完整重放、工具定义变化仍发送声明。调用方显式提供的 `additional_tools` 始终保留。强制指定工具、required、allowed_tools 等选择仍保留当次声明，因为上游会在加载旧上下文前校验选择。诊断 `adaptation.reused_additional_tools` 记录本次复用的声明数，仅在成功终态后更新连接状态。

WS 与 HTTP 的账号/智能体作用域及 `prompt_cache_key` 保持一致，但 HTTP 按官方限制不能使用 WS 的 `previous_response_id`，必须回放完整历史。相同摘要不是缓存命中的证明；旧 `cache_context` 只覆盖几个请求级字段，也不包含转入 input 的工具声明。以实际 `usage.input_tokens_details.cached_tokens` 衡量缓存，不能把本地历史复用计数当成上游命中量。修复重复工具声明和提高过低阈值可以减少本地造成的上下文差异与不必要回退，不能保证跨传输的上游缓存必定复用。

HTTP 在已收到终态后最多消耗 64 KiB、等待 100ms 的连接尾部，以便复用 TCP；超时就关闭，不延后终态直到上游无限期 EOF，也不把收尾超时改写成模型错误。此操作不发送模型请求，不能保证提示缓存命中。

### SIWC 首字与续接诊断

管理日志的 SIWC 诊断保留实际 `transport`、`connection_reused`、`result`、`input_items` / `sent_items` 和 `full_bytes` / `sent_bytes`，并增加：

- `configured_transport`：账号配置的 auto / ws / http；`ws_max_payload_bytes`：自动选择时实际 WS 帧的大小阈值。
- `continuation.reason`：`new_connection`、`missing_previous_id`、`prefix_empty`、`prefix_short`、`prefix_mismatch`、`matched`、`live_previous_id`、`http_selected` 或恢复原因。HTTP 回退仍单独使用 `fallback` 字段。
- `continuation.expected_items` / `matched_items` / `mismatch_index`：预期历史长度、已匹配长度和第一次不同的位置（从 0 开始）。`expected_type` / `actual_type` / `fields` 仅含白名单类型和字段名，不包含内容。超出证据尾部或条目过大时 `details_limited=true`。
- `continuation.field_differences`：最多 8 项，记录字段名、变化类别和前后值的结构状态/JSON 字节数。`field_added` / `field_omitted` 表示出现/缺失，`value_state_changed` 区分 null、空字符串、空数组、空对象和其他类型；`json_representation` 表示有界 JSON 规范化后的指纹相同（例如对象字段顺序或字符串转义不同）；`value_changed` 表示规范化后仍不同，包括嵌套字段增删；超出规范化预算时为 `unclassified_change`。不输出实际值或指纹，也不把不同的工具参数字符串当成等价 JSON。
- `continuation.expected_item_bytes` / `actual_item_bytes`：失配条目的 JSON 大小；`detail_limit_reason` 区分证据不在末尾 8 项内、条目大小/解析限制、字段数量限制和未追踪字段差异。较大条目仅保留大小，不为了诊断复制正文。
- `attachments.full` / `sent` / `reused`：分别统计本次可恢复完整历史、最终选定发送内容和通过同一 WS 省略的历史中的文件/图片数量及 `file_json_bytes` / `image_json_bytes`。支持消息和多模态工具输出中的 `input_file` / `input_image`，不扫描工具输出字符串内部的业务 JSON。字节数是附件内容块的 JSON 大小，含 Base64/URL 等表示，不是解码后文件大小，也不是远程 URL 指向文件的大小。未发送前失败时，`sent` 只是已准备的请求，应结合 `websocket.payload_written` 和失败阶段判断；恢复后改发全量或回退 HTTP 时，统计随最终发送方式更新，不把之前尝试的增量当作成功节省。
- `attachments.full_history_known=false`：仅持有原 WS 上下文、无法恢复完整历史，此时只统计本次已知增量的 `sent`，省略 `full/reused`，不把未知旧附件记成 0。顶层使用日志的 `image_count/image_bytes` 继续表示图片生成结果，不能作为输入附件统计。
- `websocket`：本地随机 `connection_id` 用于关联同一连接，重新握手会更换；`handshake_status` 记录实际握手状态。`events_received` 累计包含恢复前收到的事件，`last_event` / `terminal_event` 是最近读到的事件/终态，后者不等于成功，须看是否为 `response.completed`。`payload_written` 仅表示最后一次 WS 请求帧写入完成，不证明上游已经执行。`failure_stage` 区分 handshake、write、read_initial、upstream_read、downstream_write、恢复阶段等；`close_code` 保留关闭码，`context_canceled` 标明执行上下文已取消；不记录关闭原因原文或事件正文。`recovery_attempts` 统计旧响应 ID 拒绝后的恢复尝试。HTTP 回退可保留此前 WS 失败的诊断，以外层 `transport/result` 判定最终传输，不能把旧 WS 终态当作 HTTP 终态。
- `timing`：`credentials_ms`、`history_ms`、`prefix_ms`、`encode_ms`、`acquire_ms`、`handshake_ms`、`write_ms`、`http_headers_ms`。其中 HTTP 响应头耗时包含请求传输；这些阶段不是可直接相加的 CPU 时间。没有执行的阶段省略，实际测量小于 1 ms 的阶段为 0。
- `timing.payload_sent_ms` / `first_event_ms` / `first_content_ms`：从本次执行开始到发送完成、首个事件、首个内容的时间。`first_event_wait_ms` 从发送完成开始计算；首事件可能只是 metadata / created 或恢复前的拒绝事件，不等于用户看到正文。WS 握手和取得租约耗时也纳入已有 `ws_acquire_ms`。

前缀比较保持原有严格字节比较行为。每条连接最多保存末尾 8 项的字段指纹，只详细解析不超过 16 KiB 的条目，每个失配最多列 8 个字段；字段 JSON 规范化最多 32 层、512 个节点，保留大整数精度。指纹本身不导出，不保存消息、图片、文件正文或凭据。输出较长时也只为最后 8 项构建证据，防止诊断随上下文无界增长。附件扫描只读取已有 JSON 并累计固定数量的计数器，不解码 Base64、不复制大附件、不保存逐文件列表；新增诊断使用现有日志存储和导出路径，无额外数据库查询。

定位时先看实际增量结果，再看 `continuation` 原因和 `timing`：连接复用不代表历史匹配，`ws_delta` 才表示成功省略旧历史。首事件慢且发送阶段快，说明主要等待发生在发送后；字段只能定位等待区间，不能仅凭它断言是模型计算或网络的哪一方。

后台派生线程的 `forked_from_thread_id` 会先查找同调用方作用域内的已知父账号；已确认时跟随父账号和 SIWC 智能体，但保留子线程自己的 WS 历史。父账号无法确认时，可正常选号，并按准确子线程保留临时粘性，避免每次重新选号。该临时粘性不建立持久主会话归属；缺少可靠子线程标识时仍使用请求级回退。诊断 `affinity_source` 区分 `fork_parent`、`passive_thread_fallback` 与 `passive_request_fallback`。


### SIWC 网络中断后的执行名额回收

缺少明确会话/线程标识、仅通过内容前缀推导账号亲和的请求标记为 `heuristic`：连接空闲时仍可复用并严格检查历史，连接被占用且请求没有 `previous_response_id` 时分配 `heuristic_overflow` 独立连接。共同开头不再让独立 SDK 请求排队竞争同一条 WS。账号亲和和 `prompt_cache_key` 保留；明确的 `previous_response_id` 仍优先查找原连接，显式线程和会话的串行语义不变。分流会增加建连和完整历史发送，不能据此承诺上游缓存命中率保持不变；分流仍受原有账号、智能体及连接池容量限制。

服务错误和用量日志的 `upstream.siwc.connection_queue` 记录连接租约等待结果（`acquired`、`timeout`、`request_canceled`、`connection_closed`）、等待时间、当次等待上限、账号及连接键摘要。`initial_holder` 是入队时占锁请求的快照，`holder` 是等待结束时的快照；二者可能不是同一条请求。占锁快照包含网关请求 ID、持锁毫秒数、执行阶段、是否已发送请求、物理连接 ID，以及最后收到数据/Ping/Pong 的时间间隔。`active_requests` 包括当前等待请求，`waiting_requests` 是该连接的等待数，不是账号池总并发。快照为采样时状态。

排查 409 时用 `holder.request_id` 关联原请求日志：`read_initial`/`upstream_read` 表示等待上游，`downstream_write` 表示向下游管道写入（可能等待消费者），`history_cache` 表示保存续接历史，`closing` 表示错误清理。不能仅凭一个阶段断言死锁或网络故障。诊断不保存原始请求、会话标识或凭据，不发送探测请求，不向 API 客户端暴露占锁请求信息。

执行中的 WS 读取和 HTTP 响应体读取增加 5 分钟连续无上游数据保护，WS 上传也有 5 分钟写入上限。该保护独立于连接池的空闲保留时间和排队超时，不限制整个推理的总时长。WS 收到数据、Ping 或 Pong 会延后无数据超时；HTTP 收到 SSE 注释心跳也会维持读取。保护不在向下游写入期间计时，不因单独缺少 Pong 关闭连接。

触发后当前请求返回超时，关闭故障连接并沿原释放路径归还会话锁和智能体执行名额；不刷新凭据，也不在此处重放已发送的模型请求。出口恢复后，新请求可以重新建立连接，无需依靠重启清空旧请求。完全不发送数据或控制帧、持续超过 5 分钟的正常推理同样会超时，这是无数据保护的边界。

### SIWC 空 403 与上下文超限

- 「设置 → 最大重试次数」旁新增「403 自动重试」独立开关（`forbidden_retry_enabled`），默认开启并持久保存。关闭后，HTTP 403、WS 握手 403 和流式 403 均不重试，持续重试设置也不能绕过；其他状态码不受影响。开启后普通 403 沿用最大重试次数。

- WS 握手返回空 403 时，记录 `ws_handshake`、`handshake_status`、`cf_ray` 和实际出口；响应没有正文时不能推断 token 失效、套餐欠费或具体风控原因。保持 403，不自动切换传输或刷新 RT。
- 「设置 → 通用 → 流量保护 → 未知错误不影响账号可用性」默认开启（`keep_accounts_available_on_unknown_errors=true`）。没有确定账号失效证据的普通 403 仍受「最大重试次数」控制：例如设为 3，最多尝试 4 次（首次 + 3 次重试），设为 0 不重试；重试保留账号亲和，不自动冷却、扣减账号健康或换号。该类 403 不会因持续重试设置升级成无限循环，明确的请求级安全拒绝仍按安全策略处理；通用账号冷却入口也忽略未分类原因，已有未知冷却不阻止调度。明确的授权失效、工作区停用、用量耗尽及主动停用仍有效。关闭开关后，普通 SIWC 403 使用 `forbidden` 冷却 1 分钟并保存详情，不再误用 402 的 `payment_required` 30 分钟冷却。前端为 `forbidden` 和历史 `payment_required` 补齐状态名称。
- SIWC 最终 403 保持 HTTP 403，空正文时使用明确的 `upstream_forbidden` 提示，不再被包装为 `503 account_pool_forbidden`。
- `context_length_exceeded` 保留错误码、类型、参数及标准官方说明 `Your input exceeds the context window of this model. Please adjust your input and try again.`。SIWC 不因该错误自动摘要、截断上下文后重试，即使全局超窗自动压缩已开启。HTTP 已开始输出时，通过 SSE 错误事件传递，不能再更改已发送的 HTTP 状态码。
