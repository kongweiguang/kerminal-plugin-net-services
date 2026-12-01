<!-- @author kongweiguang -->
# kerminal-plugin-net-services

Kerminal 本地网络微服插件（`kongweiguang.net-services`），提供三类常用局域网/运维调试微服，且全部由单一 Sidecar 进程统一管理，关闭面板不中断服务、重开面板即时同步实时状态：

1. **HTTP 静态直链服务器**：只读 `GET`/`HEAD` 静态文件服务，支持 HTTP `Range` 断点续传、可选只读 HTML 目录索引、局域网直链列表、二维码与 `curl` 示例命令。
2. **RFC 1350 TFTP 服务器**：纯 Rust UDP 实现，支持 `RRQ` 读取与可选 `WRQ` 写入（默认关闭、严格不覆盖已有文件、单文件上限 64 MiB、临时文件隔离落盘），支持 RFC 2347/2348/2349 选项协商（`blksize` 512–1468、`tsize`、`timeout`）与每传输独立临时端口（TID）模型。
3. **TCP / UDP Echo & Sink 调试服务**：支持回显与静默丢弃（Sink）两种模式、有界并发连接与空闲超时，实时统计收发流量并记录脱敏预览日志。

## 安全边界

- **共享路径沙箱**：严格校验相对路径，拒绝绝对路径、盘符、UNC、`..`、反斜杠、控制字符与 `.` 开头隐藏段；从规范化根目录逐段检查 `symlink_metadata`，拒绝符号链接及 Windows 重解析点（`FILE_ATTRIBUTE_REPARSE_POINT`）。
- **TFTP 写入保护**：先写入同目录隐藏临时文件，完成后原子无覆盖提交；任何错误、取消或超时都会自动清理临时文件。
- **有界资源与回收**：并发会话数、日志条数与关闭等待时间均有上限；Sidecar 收到 `shutdown` 后在 3 秒截止时间内停止全部服务并清理在途临时文件。

## MCP 工具

插件声明了以下外部 MCP 工具（经宿主桥接为 `plugin.kongweiguang.net-services.<tool>`）：

- `list_services`：查看 HTTP / TFTP / Echo 三项服务的运行状态、端点与统计。
- `start_service`：按参数启动指定服务。
- `stop_service`：停止单个服务或 `all`。

## 本地开发与验证

```powershell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
kerminal-plugin build
kerminal-plugin check
kerminal-plugin package
kerminal-plugin conformance .\.kerminal\build\bin\kerminal-plugin-sidecar.exe --id kongweiguang.net-services --version 0.1.0
```
