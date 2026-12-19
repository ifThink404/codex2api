# SW 高性能直通

设置位置：**设置 → SIWC 连接与传输 → SW 高性能直通**。
控件复用“429 重试策略”的 `SegmentedPillGroup`，支持中文、繁体中文和英文。

| 档位 | API 值 | 适用请求 |
| --- | --- | --- |
| 关闭（默认） | `off` | 使用兼容处理流程 |
| 仅无会话 ID | `stateless` | 没有显式、原生或经签名验证的稳定会话标识的 SW 请求 |
| 全局 | `all` | 所有 SW 请求，包括有稳定会话标识的请求 |

`prompt_cache_key`、原生会话图、明确的下游 affinity 和已经验证的 NewAPI 根会话也算稳定标识。NewAPI 签名仍使用原始请求字节验证，只有验证后的根会话才影响第二档判定。配置按请求/WS 轮次读取，保存成功后热生效；保存失败保持原来的运行配置。旧数据库和缺省配置使用 `off`。

## 执行路径

直通请求省去正文会话种子推导、自动补充的缓存标识、BPS 会话推导，以及 Responses 的通用 Codex/OpenAI 两轮转换。详细输入清单、附件重放统计和可选出站身份诊断不再重复扫描正文。控制字段使用单独的小型视图；用户正文、工具结果和文件数据仍使用原始请求，控制视图不会被转发或缓存为历史。

已验证的不可变请求缓冲区可复用 JSON 校验结果。修改过的请求和独立加载的历史继续校验。设置关闭时，会话种子和旧 JSON 解析行为通过差分测试保持兼容。

鉴权、模型与账号范围、额度和并发限制、配置的提示策略、用量记录、必要的工具协议转换，以及 HTTP/WS 续接仍然执行。Chat 和 Messages 保留转换成 Responses 所需的协议处理。SIWC 执行器继续处理工具声明、历史归属、账号切换和响应完成事件。最终错误的 HTTP JSON、SSE、WS 隐私出口继续处理嵌套字段；管理员诊断保留根因。

入口省略通用预处理要求当前 API Key 有权限访问的账号范围明确只使用 SIWC。混合上游账号池、同时启用其他推理路线的账号保留通用选号预处理，选中 SIWC 后仍应用直通和精简诊断；不会为了开启直通而抢占其他上游的路由。已进入直通的请求保持 SIWC 提供方边界，防止处理中修改账号池后把未转换的请求发送给其他提供方。账号的 `auto/http/ws` 配置继续决定传输协议。

## 验证与测量

`BenchmarkHTTPResponsesIngress` 覆盖读取、验证、会话识别、选号、请求处理、真实 SIWC 执行器、SSE 输出和历史缓存。API Key 已解析，上游为内存模拟；不计外部鉴权、Redis/网络往返和模型生成时间。基准使用独立请求和不同响应 ID，并检查每个输入只调用一次上游。

测试包含三档切换、签名根会话排除、配置快照、账号池变化、持久化失败回滚、工具/压缩/跨协议续接、额度状态，以及普通错误与私有错误的最终输出。另有默认会话推导的随机差分测试，覆盖重复字段、Unicode 转义和畸形 JSON。

性能数据记录在本次测量报告中。应在同一服务器、相近请求体和 HTTP/WS 混合负载下复测线上效果；局部或本地每请求 CPU 降幅不能直接作为整机 CPU 降幅。

## 本地完整入口对照结果

环境：Windows / Ryzen 7 5800H / Go 1.26.6，`GOMAXPROCS=4`；每项 3 次、每次 800 ms，取中位数。以下 CPU 为进程 CPU 时间/请求，并非墙钟延迟或整机利用率。

无会话 ID：

| 请求 | 关闭 CPU ms/请求 | 仅无会话 ID CPU ms/请求 | CPU 减少 | 分配 MiB/请求（关闭 → 开启） |
| --- | ---: | ---: | ---: | ---: |
| 长首条消息（约 4 MiB） | 322.9 | 64.8 | 79.9% | 77.6 → 34.0 |
| 工具历史（约 4 MiB） | 252.6 | 64.7 | 74.4% | 67.0 → 34.0 |
| 大量转义的工具历史（约 5 MiB） | 575.0 | 158.7 | 72.4% | 133.5 → 46.2 |

有独立会话 ID：

| 请求 | 关闭 CPU ms/请求 | 全局 CPU ms/请求 | CPU 减少 |
| --- | ---: | ---: | ---: |
| 长首条消息（约 4 MiB） | 246.1 | 71.7 | 70.9% |
| 工具历史（约 4 MiB） | 238.8 | 68.3 | 71.4% |
| 大量转义的工具历史（约 5 MiB） | 550.0 | 155.2 | 71.8% |

“仅无会话 ID”遇到已有显式会话头时，在扫描正文前退出直通判定，功能断言确认继续走原流程。其已有会话请求 CPU 中位数为 248.8 / 234.4 / 506.3 ms，关闭时为 246.1 / 238.8 / 550.0 ms；这组差异不作为优化收益。

复现示例（在仓库根目录，POSIX shell）：

```sh
GOMAXPROCS=4 CODEX_BENCH_SIWC_FORWARD_MODE=off go test ./proxy -run '^$' -bench '^BenchmarkHTTPResponsesIngress$' -benchtime=800ms -count=3
GOMAXPROCS=4 CODEX_BENCH_SIWC_FORWARD_MODE=stateless go test ./proxy -run '^$' -bench '^BenchmarkHTTPResponsesIngress$' -benchtime=800ms -count=3
GOMAXPROCS=4 CODEX_BENCH_SIWC_FORWARD_MODE=all CODEX_BENCH_SIWC_SESSION_ID=1 go test ./proxy -run '^$' -bench '^BenchmarkHTTPResponsesIngress$' -benchtime=800ms -count=3
```

回归：`proxy`、`api`、`internal/upstreamprivacy`、`cache`、`database`、`admin` 全部通过。默认会话推导差分 fuzz 80,232 次、输入类型投影 fuzz 42,307 次通过；额外复测三档模式、工具、压缩、签名会话、提供方边界与错误隐私。前端构建、TypeScript 检查和控件渲染检查通过。Linux amd64 构建通过。
