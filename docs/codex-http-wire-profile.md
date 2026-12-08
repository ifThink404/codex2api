# Codex HTTP/TLS 传输配置

未设置 `CODEX_TRANSPORT_MODE` 时使用 `codex_rustls`。可以删除旧的
`CODEX_TRANSPORT_MODE=utls_chrome` 后重启；新默认值不再落回 Go TLS。
显式设置 `standard` / `go` 或 `utls_chrome` 仍选择旧实现，便于兼容既有部署。
这两种显式旧模式不提供本页描述的指纹一致性。

仓库的 PostgreSQL/Redis Compose 模板使用 `${CODEX_TRANSPORT_MODE:-codex_rustls}`，
删除或置空变量时也会采用新默认值。自行维护的部署文件若显式填写 `standard`，
需同步删除这一覆盖项或改为 `codex_rustls`。

## 可核验的参考

参考官方 [Codex 源码提交 5b98eaaf](https://github.com/openai/codex/tree/5b98eaafeb341225d3724a6112a93c993cc09613/codex-rs/http-client)
以及它使用的 reqwest / hyper / h2 / rustls 实现。官方本身支持多个 TLS 后端；
不能把所有版本、操作系统和配置视为一个固定的网络指纹。

回归基准是官方 Codex CLI **0.153.4** 对本地 HTTPS 服务的实际请求：通过临时
`CODEX_HOME`、本地 CA 和假凭据选择 rustls，不使用线上模型和用户凭据。
保留不含请求正文、凭据、TLS 密钥或随机数的结构化样本于
`internal/codextransport/testdata/official-codex-0.153.4.json`。
WS 另有 `official-codex-0.153.4-ws.json`，分别抓取 TLS 与 HTTP/1.1 Upgrade 头部。

这是 Go 中的兼容实现，使用固定版本 fhttp / uTLS；不是在进程中加载 Rust 库。
升级依赖或官方基准时必须重新抓取并核对实际序列化结果。

## 实际发送的配置

| 项目 | 值 |
|---|---|
| HTTP/2 SETTINGS 顺序和值 | `2=0, 4=2097152, 5=16384, 6=16384` |
| 连接 WINDOW_UPDATE 增量 | `5177345`，将接收窗口提高到 5 MiB |
| 伪头顺序 | `:method, :scheme, :authority, :path` |
| 请求 HEADERS 优先级字段 | 不发送 |
| HPACK | h2 0.4.19 的 Huffman、静态名称索引、动态表准入/淘汰、重复值和表大小更新策略 |
| 普通常用头 | 按参考 Codex 请求构建顺序；额外扩展头排序后附加 |
| TLS | rustls/aws-lc 样本的密码套件、曲线、签名算法、扩展集合 |
| KeyShare | X25519MLKEM768 与 X25519 共用同一经典密钥份额 |
| TLS 扩展顺序 | rustls 的按连接随机顺序；恢复用 PSK 保持最后 |
| TLS 证书验证 | 保留证书链和主机名校验；失败不退回不安全连接 |
| TLS 会话票据 | HTTP 客户端池内复用，独立传输实例之间隔离 |

普通 HTTP 与 HTTPS 到 HTTP/1.1 的回退、HTTP/HTTPS 代理及 SOCKS5 均保留。
HTTPS 代理的外层 TLS、CONNECT 隧道内的目标 TLS 都经过同一实现。
不会因为代理失败而静默直连；不会向代理 CONNECT 注入 Go 默认 User-Agent。

## 作用范围与边界

- 默认 Codex/BPS 推理、压缩与使用同一客户端的维护请求。
- SW HTTP 推理、授权和刷新；SW WebSocket 升级使用相同 TLS 配置和 HTTP/1.1。
- 默认原生 Codex WS/WSS 和 SW WS 的压缩协商、字典续接与数据帧策略。
- 原生 OAuth 刷新；网页订阅等明确使用浏览器传输的维护用途保持原实现。
- 原始 API 转发、Resin 管理的上游连接及其他供应商适配器不属于此配置。

WS 升级头单独采用 tungstenite 样本顺序：`Host, Connection, Upgrade,
Sec-WebSocket-Version, Sec-WebSocket-Key`，随后是授权与 Codex 业务头。
SW 的 HTTP 客户端直接按此顺序编码；原生 WS 仅在建立连接时调整首个 Upgrade
头部块。消息压缩在原有发送边界处理，不解析或改写模型正文。

官方 WS 的 rustls 配置没有设置 `alpn_protocols`，默认空列表，所以不发送 ALPN
扩展；TLS 建立后仍然直接发出 HTTP/1.1 Upgrade，并不需要先用 ALPN 声明 HTTP/1.1。
可核对官方 [WS dialer](https://github.com/openai/codex/blob/5b98eaafeb341225d3724a6112a93c993cc09613/codex-rs/websocket-client/src/dialer.rs)
和 [tokio-tungstenite TLS 构造](https://github.com/openai-oss-forks/tokio-tungstenite/blob/02cb49fa827411e9279e3688d19ab9e82661b0e8/src/tls.rs)。

项目旧提交 `f942408a` 为兼容性主动添加了 `NextProtos: ["http/1.1"]`；相关测试
模拟了必须发送 ALPN 的服务，但不能证明具体生产出口需要它。新的默认
`codex_rustls` WS 路径已与官方一致：目标连接和 HTTPS 代理的外层连接都不发送
ALPN，覆盖原生两种压缩路径与 SW WS。显式旧模式保留其原行为。
HTTP 推理仍协商 `h2` / `http/1.1`，不会随 WS 改成无 ALPN。
默认模式的原生与 SW WS 均发送 `permessage-deflate; client_max_window_bits`，
并使用单消息单数据帧。服务端拒绝压缩时发送未压缩数据；要求独立压缩或缩小
客户端窗口时按最终协商结果执行，支持 9–15 位窗口。Ping/Pong 不压缩，
证书验证、取消、读限制和连接复用保留。

默认模式自动协商字典复用，后台旧的字典复用与分片开关仅控制显式旧传输模式。
压缩等级仍可配置，默认 1，避免为接近 Rust 默认压缩等级而增加 CPU 开销。
新模式每条连接仅保留最多 32 KiB 的发送字典；编码器逐消息借用并归还，归还时
清除目的连接和字典引用，连接之间不共用历史。仅新建连接采用新的设置。
小型增量消息仅用近期字典后缀初始化编码器，避免每次重建完整 32 KiB 索引；
连接仍保留完整的协商窗口，接收方按标准 DEFLATE 解码，不改变消息内容。

HPACK 使用本地固定版本 `third_party/fhttp` 的可选客户端策略；其他客户端及
服务端编码器不改变。授权头、路径、Cookie 等不写入动态表；非空字符串使用
Huffman，重复字段后续值不新增表项。Cookie 不再被自动按分号拆成多个字段。
这些变化只涉及头部编码，不扫描请求正文，也不增加额外模型请求。

匹配上述核对项不等于网络流量无法被识别。WS 压缩正文使用 Go 的 DEFLATE 编码器，
并非官方的 flate2 / zlib-rs，压缩字节与大小可能不同；同一压缩等级也不保证一致。
额外业务头、TCP 行为和不同官方版本仍可能不同。没有修改请求正文、用户
身份语义、错误隐私边界或账号调度来掩盖这些差异。

网关推理链路保留原有 HTTP/2 死连接探测，由
`CODEX_HTTP2_READ_IDLE_TIMEOUT` / `CODEX_HTTP2_PING_TIMEOUT` 控制，默认各 15 秒。
官方 reqwest 默认不主动发送 PING，因此保活时序属于有意保留的运行差异；它不改变
上述 SETTINGS 参数。需要关闭主动探活时可显式将前者设为 `0`，但可能更晚发现
被代理或 NAT 静默断开的连接。HTTP 空闲连接回收、请求取消、响应头超时以及原生
客户端最大寿命轮转继续生效；WebSocket 保活不变。

## 部署后核对

管理员诊断 `diagnostics.upstream` 增加：

- `http_protocol`：读取实际响应协议，如 `HTTP/2.0`，不是从配置推测。
- `http_wire_profile`：适配器实际配置名 `codex_rustls`。

上游只支持 HTTP/1.1 时，协议字段会是 `HTTP/1.1`，传输配置名仍是
`codex_rustls`；这不表示退回 Go TLS。新字段仅记录于管理员诊断。

管理员使用日志、日志导出和单独连接测试的响应头预览保留 `Set-Cookie` 原值和
属性；HTTP 响应、WS 握手及 metadata 中的重复值分行保留。其他授权头与请求
`Cookie` 继续脱敏，调用方出口的过滤规则不变。预览仍限制大小：Set-Cookie
最多 2 KiB，整个头部组日志最多 4 KiB、单独测试最多 16 KiB，超限会明确标记。
已经脱敏入库的旧日志无法还原原值。

## 验证与性能

回归测试读取实际 TLS ClientHello、HTTP/2 SETTINGS、WINDOW_UPDATE 和 HPACK
解码后的头部顺序；HPACK 另与官方 CLI 实际抓包及独立 Rust h2 编码器的 307 个
连续头块逐字节对比，覆盖重复值、淘汰、敏感字段、超大字段和表大小调整。
还覆盖代理、TLS 1.2/1.3、证书拒绝、票据恢复与隔离、取消、
大于流控窗口的响应、并发复用，以及删除环境变量后的客户端池选择。
WS 测试覆盖普通／上下文压缩客户端的直连、HTTP CONNECT、HTTPS CONNECT、
SOCKS5 和断开重连；SW 升级客户端另验证真实头部顺序及双向消息不变。
批量和单独测试调用相同执行器；另通过本地 CONNECT 代理采集实际 ClientHello，
验证 Codex HTTP、两种原生 WS、BPS、SW HTTP/WS 测试入口使用新默认 TLS 配置；
原生账号批量测试的 WHAM 额度查询仍是 HTTP，单独核对其 HTTP TLS 配置。
WS 新模式另外覆盖每种协商结果连续 100 轮、空消息、大消息、独立解码、
16 个并发连接的字典隔离，以及写完后归还编码器、释放请求上下文。

请求正文直接流式传递，没有新增全文扫描、历史复制或额外模型请求。头部处理仅
涉及小型头部集合，密码学配置在连接建立时执行。HTTP/2 复用收益取决于线上请求
分布，不能把本地回环基准直接换算成生产 CPU 节省比例。
