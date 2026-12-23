# Redis 持久化与后台写速

系统设置里的「Redis 持久化」以写入响应上下文的 Redis 实例为目标。配置了 `RESPONSE_CACHE_REDIS_URL` 时，面板管理该地址对应的实例。Redis 的 DB 编号共用实例持久化配置。

| 网关部署参数 | 默认 | 作用 |
| --- | --- | --- |
| `CODEX_REDIS_INSTANCE_ID` | 连接地址 | 多个网关通过不同域名连接同一实例时，使用相同的实例名和管理数据库，共用编辑版本与应用记录。 |
| `CODEX_REDIS_MANAGED` | 关闭 | 设为 `1` 后，管理员可以把已保存的草稿应用到运行中的 Redis。 |
| `CODEX_REDIS_MANAGEMENT_USERNAME`、`CODEX_REDIS_MANAGEMENT_PASSWORD` | 继承连接参数 | 单独的管理连接使用这组 ACL 凭据。采样只需要 INFO，读取现场配置需要 CONFIG GET。 |
| `CODEX_REDIS_ALLOW_CONFIG_REWRITE` | 关闭 | 设为 `1` 可使用「写入 redis.conf」。适用于以可写配置文件启动的专用实例。Redis 会持久化该实例当前整份运行配置。命令行或托管实例可导出草稿交给部署配置管理。 |
| `CODEX_REDIS_IO_STAT`、`CODEX_REDIS_IO_DEVICE` | 空 | 指定只读的 Redis 父组 `io.stat` 路径和数据卷的一个 `major:minor`。性能页显示该设备在该组的写速。 |
| `CODEX_REDIS_CHILD_IO_ROOT`、`CODEX_REDIS_CHILD_IO_VERIFIED` | 空、关闭 | 指向下面的专用 cgroup 父目录。现场验证通过后，设为 `1` 并授权网关写两份子组的 `io.max`，管理员即可单独修改两种后台写速。宿主按自己的部署配置在重启时恢复限值。 |

点击「保存草稿」后可核对运行值、导出部署片段。点击「应用到运行实例」会对照编辑时的值、写入选中的参数并逐项读回。Redis 无响应时保留操作记录，连接恢复后使用「核对操作结果」。回滚会核对这次实际改过的字段。将已经接管的参数选回「沿用部署」时，面板会显示接管前的值，点击应用后才恢复。RDB 的空规则会关闭自动快照。具体快照间隔和 AOF 同步方式应满足该实例的备份恢复要求。

## 独立约束后台子进程

部署补丁针对 Redis **7.4.11**，只在磁盘 RDB 和 AOF 重写的 fork 子分支里增加一次 cgroup 登记。对于其他 Redis 版本，先核对两个 fork 分支的位置并重新验收。未设置子组路径时使用 Redis 原有行为。登记失败时保留备份并写 Redis 告警。

1. 在 Redis 7.4.11 源码根目录使用 `git apply --check /path/to/redis-7.4.11.patch`，随后应用同一补丁，将 `persistence_child_io.h` 放入 `src/`，按原镜像的选项构建 Redis。
2. 在可委派的 cgroup v2 父组下启用 `io`，建立 `foreground`、`rdb`、`aof` 三个同级叶子。Redis 主进程进入 `foreground`。将两个子组的 `cgroup.procs` 路径分别作为 `REDIS_RDB_CHILD_CGROUP_PROCS` 和 `REDIS_AOF_CHILD_CGROUP_PROCS` 提供给 Redis。容器部署需核对挂载路径和进程移动权限。
3. 在同一块设备上单独核对 BGSAVE 和 BGREWRITEAOF。分别查看子 PID 所在组、子组 `io.stat` 增量、前台 AOF 继续写入的情况、`aof_delayed_fsync` 和任务结束状态。以 128 MiB/s 为例，内核的 `wbps` 值为 `134217728`。检查连续五秒实际设备写速、首字延迟与 COW 内存，以及 RDB/AOF 恢复，再开启面板写权限。`max` 可撤销单个子组的写速限制。

## 上下文存储的独立开关

| 网关部署参数 | 默认 | 作用 |
| --- | --- | --- |
| `CODEX_LARGE_REQUEST_SCAN` | 优化读取 | 设为 `legacy` 可按网关实例切回原来的历史配对、输入扫描与正文解析。两种路径执行相同的隔离策略。 |
| `CODEX_RESPONSE_CACHE_BLOCK_COMPRESSION` | 关闭 | 设为 `1` 后，仅对共享去重格式中需要上传的新大块尝试无损编码。 |
| `CODEX_RESPONSE_CACHE_BLOCK_MIN_KIB` | 128 | 候选块下限，范围 8–16384 KiB。超过 16 MiB 的单块沿用原格式。 |
| `CODEX_RESPONSE_CACHE_BLOCK_MIN_SAVING_PERCENT` | 15 | 最小节省比例，范围 1–95%。编码位忙时直接保存原块。 |
| `CODEX_SW_HISTORY_SPILL_DEDUP` | `auto` | 默认只在同一调用方、账号和子授权的长历史重复后按块复用。首次、无关或无法核实来源的历史保持单文件。`0` 强制单文件，`1` 启用原分块策略。文件块数达到上限时退回单文件。 |
| `CODEX_SW_HISTORY_SPILL_ENTRIES` | 64 | 单实例本地历史条目上限，范围 1–512。字节预算继续使用现有系统设置。 |

共享 Redis 的所有读写实例先升级兼容版本，再启用新块编码。关闭编码会停止产生新编码块。退回不支持该格式的旧二进制前，应停止所有旧格式不兼容的读写，或切到独立缓存，并安排续接迁移。活跃会话引用的块在被新记录复用时可以续期，不能只从关闭开关的时刻推算旧读端的安全回退时间。共享预算按原逻辑字节计，`new_block_logical_bytes` 和 `new_block_stored_bytes` 分别记录新块原始及实际存入的字节。
