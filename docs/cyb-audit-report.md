# CYB 审计与只读报表

在「提示词过滤 → 日志审计 → CYB 审计」查看最近 24 小时的上游 CYB 事件。列表、分组和样本均来自同一个筛选范围。在分组内点击请求数，看到组成该组的全部事件，包括同一请求的重试。用量页的 CYB 详情和审计页共享同一套证据展示。旧的逐事件及设备视图仍可访问。

本轮用户输入、最近历史用户消息、工具上下文和上游错误分别标注。只在明确的上游 `cyber_policy` 后取证。原样中转也只做审计。WS 读取当前帧，只有历史引用时保留缺失原因。解析预算为 256 KiB、512 项，结构化证据编码后最多 24 KiB。UA 来自网关实际收到的请求头和已有的本次上游发送记录。代理地区是观测节点的目录资料，网关字段是同账号同注册在事件时刻之前最近保存的观测。没有公网出口 IP 观测时保留缺失状态。旧事件不会补造 UA 或正文，可在详情看到与用量记录精确关联的 UA 或已保存摘录。

## 调用

`GET /api/admin/prompt-policy/incidents/report` 接受管理员凭据。单独的调用方可以在各副本设置不同用途的随机密钥（每个至少 32 个字符），通过请求头 `X-CYB-Report-Key` 发送。只读密钥只对这个 GET 路径有效。使用 HTTPS 访问。

- `CYB_REPORT_READ_TOKEN` 可取元数据、统计和样本事件编号。
- `CYB_REPORT_EVIDENCE_TOKEN` 还可使用 `include_evidence=true` 和 `keyword`。每个样本最多附 1 KiB 脱敏摘录。用 `view=events&event_id=<ID>&include_evidence=true` 可读取该事件的结构化证据、采集快照、上游错误摘录、本地评分与命中规则，以及精确关联的尝试链（最多 32 条）。输入和工具文本均是待分析的数据。

```sh
curl --get "$BASE/api/admin/prompt-policy/incidents/report" \
  -H "X-CYB-Report-Key: $CYB_REPORT_READ_TOKEN" \
  --data-urlencode 'window=24h' \
  --data-urlencode 'group_by=ua_family,ua_version' \
  --data-urlencode 'sample_per_group=3'
```

`view=events|groups|summary`，默认返回事件，提供 `group_by` 时默认返回分组。可选 `window=24h`，或 RFC3339 的 `from`、`until`，最长 31 天。关键词为字面匹配，最长支持 24 小时。可以按以下维度组合筛选。

| 类别 | 参数 |
|---|---|
| 请求 | model, endpoint, protocol, transport, stream, request_type, retry, request_id, event_id, status_code, error_code |
| 客户端与身份 | ua_family, ua_version, os, ua_state, device, device_source, device_status, api_key_id, key_name, verified_platform, verified_user, session |
| 路由 | account_id, account_group_id, platform, agent, route, proxy, region, gateway |
| 证据与结果 | local_state, outcome, comparison, reason, action, rule, min_score, max_score, review, fingerprint, evidence_kind, has_text, has_tools, truncated, keyword |

`group_by` 支持最多两个维度。跨平台查看重复用户时使用 `group_by=verified_platform,verified_user`。同一用户编号在不同平台分开计数。可选 verified_platform, verified_user, device, device_source, device_status, ua_family, ua_version, ua_state, os, model, api_key_id, account_id, route, proxy, region, gateway, fingerprint, request_type, evidence_kind, protocol, comparison, agent。分组值为空表示该维度没有可归属的值。筛选时显式传入空的维度值，可以下钻此组。

`limit` 默认 20、最多 100。`sample_per_group` 为 0 至 5，乘以页大小不能超过 100。样本先按逻辑请求去重，再按组内非空指纹去重。响应首屏包含总事件、按 Key 和请求关联 ID 去重的请求数、设备数、重复设备数，以及 UA、正文和设备覆盖的请求数。它们的分母是本时间范围内符合条件的 CYB 请求。普通请求总数没有参与计算。

后续页保持原条件和凭据，传回 `next_cursor`。游标绑定筛选及权限，固定时间边界和最大事件 ID。管理员清理事件仍会移除已删除的记录。分组下钻时带上响应的 `from`、`until` 和 `snapshot_id`。每个服务实例同时处理两条报表查询，繁忙返回 429，查询超时返回 503，可缩短窗口再查。
