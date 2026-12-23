# 性能监控与诊断

入口：管理后台 → 系统运维 → 运行概览 → **性能监控**。

服务启动后每 5 秒采样，内存环形缓冲最多保留 720 个点（约 1 小时）。关闭页面或关闭使用日志不影响采样；服务重启会清空历史。没有新增数据库表。正常轮询不打印详情；诊断任务及慢／异常轮询打印有限的阶段日志。页面隐藏时暂停轮询，重新显示时补取数据。

## 整机几秒钟的 CPU 波动

同一页面新增 **秒级 CPU 波动**，独立后台每秒采样，浏览器每 5 秒取增量。关闭页面、审计、命中记录或使用日志，不影响采样。最近 600 点（约 10 分钟）以及最多 8 个波动窗口只存内存，重启清空。面板按北京时间显示到秒；导出时间为 UTC。

| 指标 | 含义与比较方式 |
| --- | --- |
| 整机非空闲 | Linux `/proc/stat` 非 idle 时间占所有可见 CPU 时间的百分比，包含 I/O wait、steal |
| 整机执行 | user + nice + system + irq + softirq 占比，排除 idle、I/O wait、steal |
| codex2api 整机占比 | 进程 CPU 秒 / 采样秒数 / 系统可见逻辑核数 × 100，与整机曲线使用相同分母；不是旧面板的“一核 = 100%” |
| codex2api 使用核数 | 进程 CPU 秒 / 采样秒数；保留用户态、内核态分项供导出分析 |
| GC、分配、锁等待 | GC 是 Go CPU-class 估算，在很短窗口可能滞后；锁等待不等于执行 CPU；分配不是 RSS 增量 |
| HTTP 请求与处理阶段 | 复用已有固定原子计数器，无新增成功请求计数操作。HTTP 正文生命周期不包含 WS 消息、上游重试次数和后台任务；阶段墙钟耗时不是 CPU 份额 |

与外部探针对照时先确认其 CPU 是否包含 I/O wait、steal，及容器 `/proc` 是否经过虚拟化。本面板不枚举其他进程、不读取请求正文或凭据。整机上升而 codex2api 基本不变，仅能提示进程外负载方向，具体哪个程序仍需探针的进程数据。系统字段定义依据 [Linux 内核 `/proc/stat` 文档](https://docs.kernel.org/filesystems/proc.html#miscellaneous-kernel-statistics-in-proc-stat)。guest 时间已包含于 user/nice，不重复相加；iowait 回退、CPU 数变化、读取失败会使该区间整机速率不可用。

自动记录阈值：先取得 10 个连续有效样本；整机非空闲 ≥ 30% 且比前 10 个样本均值增加 ≥ 10 个百分点，或者 ≥ 85%。保留触发前 10 个点，直到恢复后 10 秒；触发后最长 60 秒（固定窗口上限 72 点）。短时间反复尖峰合并，结束后冷却 30 秒；冷却期间秒级历史仍保留。采样延迟超过 2.5 秒或间隔小于 0.25 秒标记断档，不伪装成一秒峰值，重新积累基线后再判断。

点击“查看”对比基线与**整机最高点同一秒**的进程 CPU、GC、分配、请求量和各阶段计数，并显示前后曲线。它们是关联线索，不是已确认根因，也不是各函数 CPU 占比。默认不自动启动 profiler；若重复波动需要具体函数栈，可使用现有手动限时 CPU 采集。采集只能记录开启之后的热点，无法恢复过去已经结束的几秒；诊断任务同时运行会在波动记录标注，避免将诊断本身误认为正常负载。

低开销边界：每秒仅一个有界 `/proc/stat` 读取、一次进程 CPU 查询、5 个标量 runtime 指标，以及固定数量的既有原子计数。读取器复用 4 KiB 缓冲，仅处理 CPU 前缀，最多读 1 MiB / 4096 核，不解析巨大中断行；账号、缓存、连接池遍历及 cgroup/队列采集仍在原来的 5 秒循环。无每秒 SQL、网络请求、日志写入、全进程扫描、堆快照或强制 GC；历史和事件的固定存储约 597 KiB（amd64，包含样本、事件和采样状态，不含按需响应编码与 4 KiB 读取缓冲）。

管理接口 `GET /api/admin/ops/performance/spikes` 返回最近 120 点与事件摘要；同实例带 `since` 增量补取最多 600 点。`?event=<id>` 只复制所选事件窗口。已有“下载指标”导出顶层 `short_cpu`，ZIP 的 `metrics.json` 位于 `history.short_cpu`，均包含完整秒级历史和保留事件窗口；普通 5 秒指标 API 不附加这批数据。导出按点流式编码，每个事件最多编码 72 点。多实例应固定访问同一实例。

## 排查内存上涨是否带高 CPU

1. 压力正常时下载一次“内存诊断包”作为对照。
2. **内存升高时优先点击“15 秒内存对照”**，下载前后堆 / 协程快照和最近 1 小时指标，不开启 CPU profiler。CPU 升高时再点击“采集 15 秒 CPU”，同样包含前后内存快照，并额外采集 CPU。
3. 保存这两个包用于对比。无需重启或强制 GC；这两种操作会改变待排查的现场。

| 观察到的变化 | 可以进一步验证的方向 |
| --- | --- |
| 分配速率与 GC CPU 占比同步升高，GC 后存活堆相对稳定 | 短期对象反复创建，比如 JSON 解析、历史复制、压缩缓冲；看 CPU 和 alloc_space 热点 |
| GC 后存活堆持续上涨，低负载后仍不下降 | 长期引用或缓存占用；对比两次 inuse_space、缓存唯一载荷、WS 缓冲与队列 |
| CPU 升高但 GC 占比低 | JSON 处理、压缩、哈希、其他计算；以 CPU profile 为准 |
| 在途、队列或共享缓存写入载荷持续增加 | 上游 / 数据库 / Redis 等等待，使大对象存活时间变长 |
| CPU 被限速周期升高 | 容器 CPU 配额可能成为瓶颈 |

截图和指标相关性本身不能证明某个函数泄漏。内存 profile 是抽样统计，不是进程完整内存转储，且可能滞后最近的分配 / GC。

## CPU 高占用优先排查

CPU 高峰时使用 **“15 秒 CPU 热点诊断”**，正常负载时再下载一份作对照。包内 `cpu.pprof` 保留函数调用栈和源码位置；`cpu_comparison` 将进程 CPU、响应处理量、请求正文和处理阶段的计数与本次观察窗口对齐。内存快照和原有诊断仍保留。

```sh
go tool pprof -top cpu.pprof
go tool pprof -top -cum cpu.pprof
go tool pprof -list='package.Function' cpu.pprof
```

先看 flat 找直接占用 CPU 的函数，再看 cum 找调用它的业务路径；源码行需要匹配构建的源码／二进制。没有 CPU profile 时，仅凭队列、协程栈或等待时间不能给某个函数判定 CPU 占用。`build` 仅导出编译器、CGO、CPU 架构等级、Go 实验和版本修改标记等固定白名单，有助于核对对照环境，不导出任意环境变量。

- `cpu_detail.process`：操作系统测得的用户态／内核态累计 CPU 秒；区间核心数见 `user_cores`、`system_cores`。Linux 额外提供主动／被动上下文切换和缺页计数；Windows 只提供 CPU 时间。首点、计数重置和缺失项标记不可用。
- `cpu_detail.go_classes`：Go 业务、GC mark assist／专用／空闲／暂停、内存归还 assist／后台和空闲时间。它们是 Go runtime 的估算，只在同一组指标内比较，不能与 OS CPU 相减当作精确分解。面板单独展示业务与 GC assist 估算核心数。短窗口内它们可能明显滞后，不能因业务估算值低就认定业务没有 CPU 压力；实际占用以进程 CPU 和函数 profile 为准。
- `cpu_detail.system`：固定读取 cgroup CPU 配额、有效 cpuset、cpu.stat、CPU PSI；优先当前可见的 cgroup v2 路径，支持常见 v1 CPU 挂载回退。`pressure_scope` 区分容器和宿主机 PSI。`throttled_seconds_per_second` 是累计限速时间的区间速率，可能超过 1，不是 CPU 百分比。cgroup 数据可能包含容器中的其他进程，未遍历所有祖先配额／非标准挂载。
- `memory.scheduler_p99_ms` 和 `mutex_wait_seconds_per_second`：调度／锁等待线索，不是执行 CPU 时间。与配额限速、CPU PSI、函数采样一起看，避免把局部排队误认为 CPU 计算。
- `response_work`：仅 CPU 诊断采集期间启用，`enabled` 标识是否记录，`capture_id` 是进程内采集序号；不同窗口不拼成一个速率。未采集时累计值保持不变，不代表实时吞吐。身份投影与公开响应处理的次数、输入字节及 `≤1 KiB / ≤64 KiB / >64 KiB` 三档非累计分布。它们是**处理次数**；同一事件可以经过两处，不能相加当请求量、Token 数或用户数。记录调用前的长度，失败尝试也计入，原生 WS 的独立映射路径可能不经过这些函数。
- `cpu_comparison`：本窗口的实测 CPU 秒、平均使用核心数、用户／内核态及 runtime 分项、投影处理量增量、正文开始／完成数和各阶段处理量。正文完成只表示 handler 返回，不代表模型成功；跨窗口长请求和后台工作也占 CPU，不能简单除以请求数得到某个用户的 CPU 成本。阶段耗时仍含等待。
- `cpu_evidence`：仅提示需要验证的方向，如内核态占比、GC 估算占比、配额限速、调度等待和锁等待；不是自动根因结论。

后台仍每 5 秒采样，保留 720 点。普通流事件仅检查一个开关；CPU 采集窗口内才执行两个原子计数操作，不计时、不遍历正文、不按账号／会话建标签；CPU profiler 仅在手动 5～30 秒采集中开启。函数排名使用下载的 profile 离线分析，服务端不在高峰时再解析整份 profile。诊断包的文件大小、低内存保护、取消和并发采集限制继续生效。

## 指标口径

- **进程 CPU**：Linux `getrusage` / Windows `GetProcessTimes` 的区间差值，100% 代表使用 1 个核心；354% 约为 3.54 核。与旧面板的主机 CPU 百分比不同。可用核心数参考容器 CPU 配额，`gomaxprocs` 单独记录。首个样本没有速率基线。
- **分配速率**：累计 Go 分配字节的区间增量 / 秒，不是 RSS 增长速度。
- **GC 占比**：Go runtime 估算的 GC CPU 时间 / Go 非空闲 CPU 时间，不能当作操作系统 CPU 的精确分解。GC P99 是本次采样区间的暂停直方图桶上界，无新暂停时为 0。
- **RSS / 当前堆 / GC 后存活堆**：分别表示进程驻留物理内存、当前 Go 堆对象和最近一次 GC 的存活对象。RSS 仅在 Linux 提供；不可用时显示破折号。容器使用量还包括同容器其他进程等内容。
- **缓存唯一载荷**：缓存里去重后的 JSON 字节，不含全部 Go 对象 / 索引开销；逻辑大小是缓存预算计数。不能直接与其他载荷相加得到 RSS。
- **WS**：仅统计当前管理器池中的连接；最多扫描 4096 个，忙碌的读状态锁直接跳过并标记“部分采样”。历史仅记录条目数量，不读取正文。
- **队列**：使用日志与计量共享队列的长度；关闭使用日志行写入不会停止计量。服务错误、会话错误、提示词审计队列另计。数据库等待为进程启动以来累计值。
- **处理环节**：WS 历史比较、全量历史复制、共享缓存写入、HTTP 压缩、诊断生成、使用日志 / 计量落库。耗时包含等待，**不是该环节占用的 CPU 时间**；字节数为处理量，执行中载荷可能与其他指标重复。
- **采样耗时**：包含本次计数采集所花时间，可用于观察监控自身成本。

指标都是当前实例的近似快照，独立计数器之间不提供事务一致性。多副本部署应固定到同一实例下载，`instance_id` 在每次进程启动后变化；前端不会把两个实例的数据混为同一条曲线。非标准 cgroup 挂载路径下配额 / 限速数据可能不可用。

## 诊断包

“内存诊断包”提供即时 `heap.pprof`、`goroutine.pprof`、`metrics.json`、`README.txt`。**15 秒内存对照**额外包含 `heap-before.pprof`、`goroutine-before.pprof`；CPU 按钮在此基础上包含 `cpu.pprof`。若进程已经开启锁采样，还会导出 `mutex.pprof`，本功能不会开启或更改锁 / 阻塞采样率。

```sh
go tool pprof -top -inuse_space heap.pprof
go tool pprof -top -alloc_space heap.pprof
go tool pprof -top -alloc_space -base heap-before.pprof heap.pprof
go tool pprof -top -inuse_objects heap.pprof
go tool pprof -top -inuse_space -base normal/heap.pprof busy/heap.pprof
go tool pprof -top -alloc_space -base normal/heap.pprof busy/heap.pprof
go tool pprof -top cpu.pprof
go tool pprof -top goroutine.pprof
```

按源码行分析时使用对应构建的服务端二进制与源码。`alloc_space` 默认是进程累计分配，应优先对比两个包，避免把启动期的分配误认为当前热点。

采集不强制 GC，不修改内存采样率，不持续启用 CPU profiler。手动采集会有额外开销，同一进程仅允许一个采集任务；CPU 支持 5～30 秒，UI 默认 15 秒。页面通过后台任务采集，离开页面不会取消任务。显式取消或 5 分钟任务截止后停止后续步骤；runtime profiler 尚未返回时显示「正在停止」，继续占用唯一采集名额，不提前启动下一份。不会停止其他代码已经启动的 profiler。

单个 profile 保存上限 8 MiB，超限则整个该文件省略，并在 `metrics.json.omissions` 记录，避免下载损坏文件。ZIP 保存上限 32 MiB。profile 经一个可复用的临时文件写入 ZIP 临时文件，不在 Go 堆中拼装整个 ZIP；复制缓冲固定 32 KiB，指标按点编码，避免同时生成整小时 JSON 字节副本。生成阶段临时文件最多 40 MiB。后台任务完成后关闭文件句柄，删除 profile 暂存文件，只保留最多 32 MiB 的成品 15 分钟；新任务替换旧成品。失败或取消时删除临时文件。过期下载返回 410；正在下载的文件待发送结束后清理，避免删除活跃读者。正常服务关闭会取消采集并清理成品；进程被强杀无法执行清理，临时目录中的残留需由主机临时文件清理机制回收。临时目录不可写时返回 503；不会退回内存拼包。临时目录如果是 tmpfs，其文件仍计入容器内存；普通文件也可能占用页缓存。这些限制约束保存的数据，不保证 runtime 组织 profile 的临时内存同样受限。

只导出固定计数、函数 / 编译路径和二进制 profile；不采集请求正文、提示词、图片、账号邮箱、代理密码、AT / RT，不添加用户或会话标签。诊断包不等同于业务日志导出。

## 管理接口

均沿用现有管理员鉴权（`X-Admin-Key` 或管理员 Bearer），返回 `Cache-Control: no-store`，没有公开 `/debug/pprof`。

| 方法 | 路径 | 作用 |
| --- | --- | --- |
| GET | `/api/admin/ops/performance?limit=720` | JSON 指标，limit 1～720，默认 120 |
| GET | `/api/admin/ops/performance?limit=720&since=<RFC3339>&instance=<id>` | 同实例仅返回时间之后的样本；实例不同则返回完整所选历史 |
| GET | `/api/admin/ops/performance/export` | 完整环形缓冲的 `.json.gz` |
| POST | `/api/admin/ops/performance/capture?seconds=15` | 前后内存快照 + CPU；seconds=0 仅即时内存 / 协程 |
| POST | `/api/admin/ops/performance/capture?seconds=15&cpu=false` | 前后内存对照，不开启 CPU profiler；支持 5～30 秒 |

常规采样不查询 SQL、Ping 数据库或读取请求正文。热路径计数使用固定数量的原子变量，不创建随账号 / 会话数增长的标签。面板与原概览统计独立，概览查询报错时仍可操作性能诊断。


## 加载与忙碌时的行为

首屏只取最近 120 点（10 分钟），以后每 5 秒按时间戳和实例 ID 补取新点；页面隐藏后恢复时最多补齐 720 点。下载指标和诊断包仍包含服务器保留的最近 1 小时。图表不随概览的一秒倒计时重复渲染；概览刷新保留上一次成功的数据。

性能轮询及概览请求都限制为各自一个在途请求，10 秒期限覆盖响应头与响应体读取。超时后显示提示并释放轮询状态，后续周期继续请求，不会因一次悬挂永久卡住。下载另有期限：指标 / 内存包 30 秒，CPU 采集时长加 45 秒。页面退出和手动取消会中止相应请求。

后台采样遇到缓存锁占用时跳过该项，`cache.available=false`，页面显示“缓存繁忙”，不把缺失值当作 0。采样超过 15 秒未更新时，响应标记 `stale=true`，同时提供 `sample_age_seconds`、正在执行的 `collecting_stage` / `collecting_ms`；即使采样卡住，读取历史快照也不会同步触发采集。停止采样与采样变旧分别显示。

这些修改消除本地已确认的无限等待路径；部署环境的数据库、网络或代理若另有故障，需要结合超时提示和采样阶段继续定位。

## sever 的 SIWC 统计

SIWC 使用独立的连接池，`siwc` 与原生 `websocket` 分别采集。SIWC 展示执行中的租约数、池大小、排队数以及历史临时文件的条数 / 当前字节 / 上限。`connections` 是池条目数，不保证每条已完成握手；单次最多检查 4096 个池条目；忙碌的池锁、租约或临时文件锁会跳过并标记 `partial`，历史条目数可能只是下界。不会为监控初始化连接池、获取凭据、读取历史正文或读取磁盘文件。

`siwc.http` 与 `siwc.ws_handshake` 分别记录 HTTP 推理和 WS 握手：`active_requests` 是已获得连接且尚未结束的请求，`waiting_requests` 是正在获取连接的请求，`dialing` 是拨号数。WS Upgrade 成功后从握手计数退出，转由 WS 池计数。面板显示执行／等待、每代理与目标主机的上限、等待截止、累计超时和成功获取连接的最长耗时。多代理的活动数是汇总值，上限是每个代理／目标池的值，不能将其当作全站限额。

`siwc.routing` 是执行器生命周期内的固定原子计数：`supplemented_session_http` 为根据 API key 设置将“补”会话送到 HTTP 的次数，`ws_opened` 为实际握手成功次数，`ws_reused` 为使用已有物理 WS 发起请求的次数（不等于成功完成数）。它们不依赖连接池抽样锁。面板按最近两次采样的实际间隔折算每分钟速率，同时显示 HTTP TCP 复用和容量回收速率；首次采样、计数重置或不支持的旧版本显示不可用。容量回收总数明确标为启动后累计，不会因连接关闭而下降。

API key 创建和编辑页的“补会话使用 HTTP”默认关闭，已有 key 缺少该字段时也关闭，auto 模式优先使用 WS。开启后，日志中会话 ID 前缀带“补”标记的请求使用既有 HTTP 池，包括可恢复历史的续接；原生前缀仍优先 WS。判断依据是入站会话标识及其补全来源，不按八位前缀字符串猜测。已有的账号鉴权、会话隔离、计费和历史完整性校验照常执行，不因开关跳过这些检查。

配置保存于 `limits.supplemented_session_http`；旧的实例级 `CODEX_SIWC_AUTO_STATELESS_HTTP` 策略已移除。账号明确指定 HTTP/WS 时以账号设置为准。该偏好不写入长期 HTTP 回退 pin，关闭后恢复 WS 优先；WS 不可用、帧过大或连接池容量不足时仍保留原有安全回退。使用日志的 `upstream.siwc.transport_decision` 为 `supplemented_session_http`，只供管理员诊断。选择复用已有身份信息，不新增正文扫描、SQL 或模型请求。

导出还包含 `requests`、`reused`、`wait_mean_ms`、`wait_max_ms`、`queue_timeouts`；成功获取的平均／最大耗时与超时次数分别统计，计数自运行态创建起累计。请求诊断 `upstream.siwc.timing.transport_queue_ms` 区分获取连接等待与 `handshake_ms`、`http_headers_ms`；HTTP 获取超时标记为网关 `connection_queue` 阶段。传输统计使用原子计数，不等待 WS 池锁，也不包含代理地址或凭据。

SIWC 的历史前缀比较计入 `history_compare`；主分支原生 WS 才有的增量历史缓冲统计不直接套用到 sever 的原生 WS 结构。CPU / GC / 缓存 / 队列和诊断包功能与 main 一致。

## 内存瓶颈：v2 导出的新增证据

- `memory`：分配 / 释放对象与字节累计量、释放速率、堆增长速率、待清扫对象数、堆内空隙、GC 扫描字节、Go 软内存上限 / GOGC、GC assist / scavenger 时间、最近一次 GC CPU 限制周期和区间调度等待 P99。`go_managed_bytes = runtime total - released` 是 Go 管理的内存口径，不等于 RSS。`heap_free_bytes` 是整块空闲堆页，`heap_unused_bytes` 是堆页内部未使用空间，后者未必能立即归还系统。
- `system_memory`：Linux 进程 RSS 匿名页 / 文件页 / 共享页 / Swap / 高水位 / 线程数，宿主机可用内存与 Swap，进程读写字节；cgroup v2 的 anon、file、sock、slab 等组成、current / max / high、Swap、OOM 与 high / max 事件，以及内存 PSI。只读固定白名单；单个文件最多 32 KiB，不扫描 smaps、文件描述符、请求或账号。`unavailable` 标记无法采集的项目；未配置上限不会伪装成 0。
- `request_bodies`：HTTP 正文在 handler 内的在途数量、有效字节和底层缓冲容量，按 Responses / Chat / Messages / 其他 API / 管理及其他入口五类固定聚合。按正文大小、完成耗时保留固定直方图；请求取消或 panic 也会释放计数。不增加正文副本或请求级记录。此处“完成”只表示 handler 返回，不保证模型成功；不含尚未读完的正文、解析后的副本、下游 WS 帧和已脱离 handler 的后台工作。
- `logs.usage_memory`：最多抽查 64 条等距队列条目的字符串长度，记录队列结构数组容量、样本字节及全队列估算；不同条目大小差异大时估算可能偏离。只读长度，不读取内容、不查询 SQL、不等待写锁，且不含已经取出执行 SQL 的批次。
- `cache`：额外记录配置的条目 / 单条上限、逻辑字节高水位、历史最大条目、到期数、命中 / 未命中；不扫描内容。
- `siwc`：已检查连接数、等待读取的完整 WS 帧缓冲容量、空闲连接历史 hash / evidence 数组容量和单连接最多等待人数。忙碌连接的历史数组不读取；帧指标不含正在网络读取或已交给消费者的数据。`partial=true` 时属于下界，不能当全池精确值。
- ZIP 的 `profiles` 记录每份 profile 的开始时间、采集耗时、文件大小及省略原因。`window_start/end` 记录观察窗口两端的内存与正文计数，`memory_comparison` 给出窗口分配 / 释放 / 堆变化，`live_comparable=false` 表示无新的 GC 等情况，不能据此判断保留量变化。`mem_profile_rate` 保留实际抽样率。
- 指标下载及 ZIP 的历史附带 `memory_evidence`，仅提示容器接近上限、分配抖动、空闲堆比例、在途正文和缓存等排查方向，不能自动认定泄漏。

**使用顺序**：内存高峰时下载一次 15 秒对照；负载降低后再下载一次。先看进程 RSS、Go managed 和 cgroup anon / file / sock 的变化；再看在途正文、缓存和队列是否一起下降。用 `-alloc_space -base` 找观察期大量分配的调用栈，用 `-inuse_space` / `-inuse_objects` 比较仍被保留的对象。多个 GC 后低负载仍不下降才进一步调查长期引用；一次高堆或一次零缓存不能证明泄漏。

内存 profile 可能滞后最近分配最多两个 GC 周期，前后 profile 自身也有开销；包内记录具体时间，不能把观察窗口等同于精确的 GC 边界。后台仍是每 5 秒采样、720 点固定环，无强制 GC、完整堆转储、执行 trace 或每个流事件的计时扫描。手动 profile 内部仍有与栈 / 抽样记录数量相关的成本，不能承诺零开销。

指标语义参考 [Go runtime/metrics](https://pkg.go.dev/runtime/metrics)、[Go runtime/pprof](https://pkg.go.dev/runtime/pprof)、[Linux cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html) 和 [Linux PSI](https://docs.kernel.org/accounting/psi.html)。非 Linux 会保留 Go 内存指标并明确标记内核数据不可用；cgroup v1 继续使用原有用量 / 上限字段，新增 v2 明细不可用时不会伪造数据。非标准挂载点仍需结合宿主机监控。

内存保护：已知容器硬上限余量或宿主机 `MemAvailable` 小于 64 MiB 时，跳过新的 profile、保留指标并记录省略原因；超过 5 万协程时跳过协程 profile。采集前后分别检查，不把未知余量当作 0。这是降低现场压力的保护，不代表能保证在操作系统已经 OOM 时仍成功采集。


## 后台诊断任务与下载失败定位

页面的四个导出／诊断按钮都使用后台任务。创建请求立即返回，不等待 profiler 完成；当前标签页记住任务 ID，刷新页面只查原任务，不重复采集。

- `POST /api/admin/ops/performance/jobs?id=<UUID>&kind=capture&seconds=15&cpu=false` 创建内存对照；`cpu=true` 采 CPU；`seconds=0` 为即时内存采集。`kind=metrics` 仅导出指标。
- `GET /api/admin/ops/performance/jobs/:id` 返回状态、阶段、总耗时／阶段耗时、文件大小、过期时间、错误分类及原因。
- `DELETE /api/admin/ops/performance/jobs/:id` 请求取消。底层 profiler 不可强行中断，返回 `stopping` 时仍占用采集名额。
- `GET /api/admin/ops/performance/jobs/:id/download` 下载已生成的同一文件。发送失败保留成品，可手动重试；并发重复下载返回 409。新任务也不能替换正在下载的文件。

同一任务 ID 重复创建不重复执行。仅保留一个当前任务；不同任务并发创建返回 409。任务失败后不自动重启采集，查询失败停下诊断查询并提供手动重试。所有入口继续逐次验证管理密钥，未增加鉴权缓存；密钥变更即时生效。多副本部署必须固定到同一个实例，任务不能跨实例访问。旧 `/capture`、`/export` 路由保留兼容，但新页面不依赖这两条长请求。

监控轮询和诊断各有独立错误状态。只有监控轮询自动重试；成功轮询不清除诊断错误。下载按连续 30 秒无读取进展判断超时，持续有进展的慢网可以超过 30 秒总时长。服务端也设置每次写入的空闲截止，发送中断后释放下载占用。

请求携带 `X-Performance-Request-ID`，服务端回传 `X-Request-ID`；页面失败信息含请求 ID、操作和实际等待时间。诊断日志包含关联的请求／任务 ID、阶段开始／结束、耗时、状态、文件大小与错误原因，不记录密钥、正文、诊断内容或临时文件路径。鉴权记录实际耗时及数据库失败原因；正常快速轮询／状态查询不打印详情，仅异常、取消或超过 1 秒时记录。

阶段包括 `auth`、`temporary_file`、`heap-before.pprof`、`goroutine-before.pprof`、`observation_window`／`cpu.pprof`、`heap.pprof`、`goroutine.pprof`、`pack_profile`、`pack`、`send`。`temporary_file_failed` 保留 OS 错误原因，例如权限不足、空间不足；`capture_failed`、`profiler_busy`、`capture_timeout`、`canceled` 区分其他结果。文件写入错误不再作为可忽略的 profile 省略而返回成功。

如再次失败，按页面请求 ID 查 `[performance]` 日志：已结束采集但没有发送记录，需要对照代理访问日志；停在 profiler 阶段则检查 Go runtime、同期 CPU／OOM／内存，而不是增加 HTTP 超时。已有快照的 `memory.events`、CPU throttling、实例启动时间可辅助判断；快照没有临时目录剩余空间，需要在实际服务器检查磁盘和挂载。后台任务不能解决 profiler 本身阻塞或进程 OOM。

## 报错增多时的内存证据

新增 `retry_replay.active / memory_bytes / file_backed`，记录持续重试的响应缓冲数量、实际堆缓冲容量和已落盘数量；环形快照、采集窗口边界及面板均可查看。只有内存容量变化时更新字节计数，不遍历正文、不增加动态标签或每请求 goroutine。

持续重试缓冲过去在落盘和关闭时使用 `bytes.Buffer.Reset()`，长度归零仍保留底层数组。现在释放底层数组，落盘后不再继续持有这份内存。该修复不代表所有高 RSS 都来自重试缓冲：需同时对比在途正文、活跃请求数、GC 后存活堆、空闲堆页，以及前后 `heap.pprof`。
