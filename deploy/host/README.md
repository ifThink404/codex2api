# 宿主机保留端口修复

适用于对容器回包的目的端口 49100–49103 有 INPUT 保护规则的 Linux 宿主机。Docker 代理自动选择这些端口作为源端口时，到容器的握手会持续重传。该工具单独检查或应用 `net.ipv4.ip_local_reserved_ports`。服务启动、镜像构建和 Compose 部署均不会调用它。

在宿主机网络命名空间执行。默认读取 `/etc/sysctl.d/99-z-gost-reserved-ports.conf` 的最后一条保留端口赋值。使用 `--config` 指定其他文件时，先确认该文件是本机持久化配置的最终来源。

```sh
python3 deploy/host/reserved_ports.py --check
```

检查退出码 0 表示两组端口相同。发现差异会列出缺少和多出的数量。应用前确认该配置应当生效，并选一个新的备份路径。应用会保留所有现有端口，仅在目标集合完整包含它们时执行。工具按内核实际写入的字节数在同一文件描述符上续写，最后读回核对全量集合。

```sh
sudo python3 deploy/host/reserved_ports.py --apply --backup /var/backups/codex2api-ports-before.json
python3 deploy/host/reserved_ports.py --check
```

需要回滚时，在同一次系统启动内恢复。工具会核对当前值与备份中记录的应用结果，避免覆盖后续变更。其他管理程序应避开同一键的并发写入。如果宿主机恢复后再次出现偏差，应检查实际写入该键的启动任务或配置管理器。

```sh
sudo python3 deploy/host/reserved_ports.py --restore /var/backups/codex2api-ports-before.json
```

验收时用自动分配的源端口连接业务入口，核对受保护端口已被排除，并观察同量级真实流量中约 134 秒后重置的次数。
