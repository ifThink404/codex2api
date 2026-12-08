# Codex 位置权限标记

原生 Codex 的 HTTP `/responses`、`/responses/compact` 和 WebSocket 握手固定发送：

```http
Cookie: oai_pl_permission_state=not_set
```

客户端未传该 Cookie 时也会补上。客户端传入的 Cookie 不整体透传，`disabled`、
`enabled_precise` 等值不会改变上述标记。此项仅构造出站请求头，不修改 ChatGPT
账号偏好或操作系统定位权限，不获取或附加设备经纬度。

账号自定义请求头中已有的同名 Cookie 会替换成唯一的 `not_set`；其他管理员配置的
Cookie 保留原值。客户端 `OAI-Location` 和其他 Cookie 继续遵守原有转发规则。

该标记不自动加入 SW、BPS、通用 API 转发或账号查询 / 刷新请求。它与搜索工具的
`tools[].user_location` 参数独立，不修改输入正文或搜索位置设置。

正常路径只设置固定请求头。仅当出站已经有管理员配置的 Cookie 时才解析该请求头，
不会扫描整份历史，也不会增加定位查询、数据库查询或模型请求。
