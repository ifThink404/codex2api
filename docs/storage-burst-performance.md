# Redis 与 PostgreSQL 的突发负载控制

响应历史读写使用独立的本地通道：最多 32 个读取任务、8 个写入任务，读写各有 128 MiB 的预估载荷预算。共享格式按唯一下载块估算，兼容格式额外考虑 JSON 复制/转义。单条合法大历史可以独占预算，不截断内容；等待遵守原请求取消和超时。凭据、刷新锁等 Redis 操作不进入这些通道。

该预算约束并发重处理和预估临时载荷，不是 RSS 上限，也不包含调用方已经持有的请求正文。多实例各自有通道，不构成 Redis 服务器全局限流。原有 L1、共享存储额度、TTL、错误状态及完整历史校验继续生效。

共享读取把 manifest 和兼容记录长度查询放在一次 pipeline 中；共享记录仍有优先权，损坏时不能用旧记录掩盖错误。兼容记录超过字节上限时，在下载前拒绝；长度可能在查询后变化，因此保留 GETRANGE 与读取后的上限检查。共享写入批量更新索引，每批最多 128 个块，仍在同一 Lua 提交内完成预算检查、正文和过期时间更新，最后发布 manifest。

用量日志批次出队只复制当前批次，清空已消费的字符串引用后移动队首，避免每次重建整个剩余积压。清空队列时释放突发的大数组；诊断仍统计切片保留的完整底层容量。被截短的日志字段独立复制，避免短字段继续持有很大的原字符串。原有 20000 条硬上限、超载丢最旧项规则、重试与计费事务语义保持不变。

PostgreSQL 日志和计量 INSERT 的占位符按最大分批大小生成一次，各种行数共用同一字符串的前缀。缓存只有 SQL 模板，不保存参数或业务数据。会话汇总先分别聚合观察记录和时长记录，再按账号连接，避免每个账号重复扫描两次时长表，也避免直接连接两张明细表造成计数倍增；筛选、分页忽略规则、按记录数加权的平均时长保持一致。

运维页新增 Redis 读写在途、排队、预估载荷预留和通道上限。`shared_cache_write` 阶段现在同时覆盖后台写入和 SW 同步完成写入；旧版本该阶段为零不能证明没有 SW Redis 写入。阶段的 wall time 包含排队和 I/O，不等于函数 CPU 时间。

验证使用本机可丢弃 Redis 与 PostgreSQL。Redis 测试要求 `CODEX_TEST_REDIS_ADDR` 指向 loopback 且 `CODEX_TEST_REDIS_DISPOSABLE=yes`；数据库会使用测试 DB 11/12/13/14/15。PostgreSQL 突发专用测试还要求 `CODEX_TEST_STORAGE_BURST_DISPOSABLE=yes` 和 loopback 的 `CODEX2API_TEST_POSTGRES_DSN`，专用读基准使用连接内临时表。其他数据库集成回归会修改测试数据库，必须使用专门的空库。

基准：`go test ./database -run '^$' -bench 'BenchmarkUsageBurst|BenchmarkStoragePostgresSessionSummary' -benchtime=1s -count=3`；`go test ./cache -run '^$' -bench BenchmarkStorageRedisBurst -benchtime=1s -count=3`。Redis 基准在 GOMAXPROCS=4 时使用 32 个并发调用方，128 个约 32 KiB 的不同历史块与有限记录 ID；报告的额外峰值堆来自采样 HeapAlloc，不是 RSS。并发 ns/op 是总墙钟时间除以操作数，不能当作单个请求的首字时延。
