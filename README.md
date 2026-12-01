<!-- @author kongweiguang -->
# kerminal-plugin-net-services

Kerminal 本地网络服务插件（`kongweiguang.net-services`），提供「总览」一屏启停与五项高频本地运维服务，全部由单一 Sidecar 进程统一管理，打开面板自动预填用户 `Downloads`（或主目录），关闭面板后台保活、退出 Kerminal 3 秒有界自动回收：

1. **总览（`overview`）**：一屏展示全部五项服务的运行状态、端口徽章、主入口直链与一键启停按钮，顶部提供「全部停止」快捷按钮。
2. **HTTP 直链（`http`）**：免鉴权只读 `GET`/`HEAD` 静态文件与目录浏览服务，默认开启现代浅/深色自适应只读索引页（面包屑、修改时间与逐行一键复制 `curl -fLO`），存在 `index.html` 时自动预览网页，`/favicon.ico` 缺失静默返回 `204` 不污染日志，支持 `Range` 与二维码。
3. **FTP 文件服务（`ftp`）**：纯 Rust 零新增依赖 RFC 959/2428 被动模式（`PASV`/`EPSV`）FTP 服务器，默认端口 `2121`，支持匿名只读与账号密码模式（留空自动生成 8 位内存一次性口令，永不落盘），开启写入后支持 `STOR` 不覆盖上传（上限 256 MiB、隐藏临时文件隔离落盘）、同源客户端 IP 校验与 30s 数据连接超时。
4. **TFTP 固件服务（`tftp`）**：纯 Rust RFC 1350/2347/2348/2349 UDP 服务器，支持 `RRQ` 读取与可选 `WRQ` 写入（默认关闭、严格不覆盖已有文件、单文件上限 64 MiB、隐藏临时文件隔离落盘）、`blksize`/`tsize`/`timeout` 选项协商与每传输独立临时端口（TID）模型。
5. **Webhook 抓包（`webhook`）**：本地临时 HTTP 回调接收器，支持 200/201/204 状态码、实时捕获最近 20 条请求的 Method、路径、来源 IP、时间、Headers 与 Body（读取上限 1 MiB 防 OOM、预览截断至 16 KiB），支持点击展开详情与一键复制 Body。
6. **内网测速（`speedtest`）**：纯 Rust 流式 HTTP 带宽测速服务，无需在远端安装 `iperf3`：`GET /down?mb=64`（1..=512 MiB 零磁盘 IO 流式下行）、`PUT/POST /up`（上限 512 MiB 流式上行并直接返回 MB/s 与 Mbps 报告），最多 4 路并发测速流并记录历史结果。

## 安全边界

- **共享路径沙箱**：HTTP、FTP 与 TFTP 共用严格相对路径校验，拒绝绝对路径、盘符、UNC、`..`、反斜杠、控制字符与 `.` 开头隐藏段；从规范化根目录逐段检查 `symlink_metadata`，拒绝符号链接及 Windows 重解析点（`FILE_ATTRIBUTE_REPARSE_POINT`）。
- **上传写入保护**：FTP `STOR` 与 TFTP `WRQ` 均先写入同目录隐藏临时文件 `.kerminal-net-services-tmp-*`，完成后原子无覆盖提交；任何错误、取消或超时都会自动清理临时文件。
- **有界资源与回收**：并发连接数、请求体上限、日志条数与关闭等待时间均有上限；Sidecar 收到 `shutdown` 后在 3 秒截止时间内并发停止全部服务并清理在途资源。

## MCP 工具

插件声明以下外部 MCP 工具（经宿主桥接为 `plugin.kongweiguang.net-services.<tool>`）：

- `list_services`：查看 HTTP / FTP / TFTP / Webhook / Speedtest 五项服务的运行状态、端点与统计。
- `start_service`：按参数启动指定服务。
- `stop_service`：停止单个服务或 `all`。
- `list_webhook_requests`：读取本地 Webhook 抓包服务最近捕获的请求摘要、Headers 与 Body 预览。

## 本地开发与验证

```powershell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
