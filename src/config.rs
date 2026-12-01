//! 插件级稳定常量与资源上限配置。
//! @author kongweiguang
//!
//! 将身份、视图版本、并发上限、协议边界与超时集中在单一源头，避免各服务和 RPC 层
//! 散落硬编码导致状态机或测试阈值漂移。

use std::time::Duration;

/// 插件唯一标识，必须与 `kerminal-plugin.json` 完全一致。
pub const PLUGIN_ID: &str = "kongweiguang.net-services";
/// 插件版本号，必须与 `kerminal-plugin.json` 与 `Cargo.toml` 同步。
pub const PLUGIN_VERSION: &str = "0.1.0";
/// 原生面板视图标识。
pub const VIEW_ID: &str = "net.services.panel";
/// 视图持久化状态版本。
pub const VIEW_STATE_VERSION: u32 = 1;

/// IPv4 全网卡通配监听地址文本。
pub const WILDCARD_IPV4: &str = "0.0.0.0";
/// IPv4 回环监听地址文本。
pub const LOOPBACK_IPV4: &str = "127.0.0.1";

/// 单个服务的最近活动日志保留上限（平铺列表单次最多渲染 64 项，取 30 兼顾可读与帧体积）。
pub const MAX_LOG_ENTRIES: usize = 30;
/// 后台向已打开面板广播状态/统计补丁的节流间隔，避免高并发流量打满 NDJSON 通道。
pub const BROADCAST_THROTTLE: Duration = Duration::from_millis(200);
/// 停止单个服务或进程退出回收全部服务的有界截止时间。
pub const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);

/// TFTP 默认端口（UI 草稿默认建议 6969 以免无特权绑定 69 失败；用户可自行改为 69 或 0）。
pub const DEFAULT_TFTP_PORT_TEXT: &str = "6969";
/// TFTP 默认/最小与最大块大小（RFC 1350 / RFC 2348；1468 适配以太网 1500 MTU 避免分片）。
pub const TFTP_DEFAULT_BLKSIZE: usize = 512;
pub const TFTP_MIN_BLKSIZE: usize = 512;
pub const TFTP_MAX_BLKSIZE: usize = 1468;
/// TFTP 默认超时与协商范围（秒，RFC 2349）。
pub const TFTP_DEFAULT_TIMEOUT_SECS: u64 = 2;
pub const TFTP_MIN_TIMEOUT_SECS: u64 = 1;
pub const TFTP_MAX_TIMEOUT_SECS: u64 = 10;
/// TFTP 单个数据块最大超时重传次数。
pub const TFTP_MAX_RETRIES: usize = 5;
/// TFTP 同时允许的并发传输会话上限。
pub const MAX_TFTP_SESSIONS: usize = 16;
/// TFTP WRQ 单文件写入大小上限（64 MiB），防止恶意或误传耗尽磁盘。
pub const MAX_TFTP_WRITE_BYTES: u64 = 64 * 1024 * 1024;
/// TFTP 写入阶段使用的内部隐藏临时文件前缀（以 `.` 开头，沙箱读路径天然不可见）。
pub const TFTP_TEMP_PREFIX: &str = ".kerminal-tftp-tmp-";

/// Echo TCP 同时允许的并发连接上限。
pub const MAX_ECHO_TCP_CONNS: usize = 64;
/// Echo TCP 单连接空闲超时时间。
pub const ECHO_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Echo 单次读/收包缓冲区大小（64 KiB 覆盖最大 UDP 报文与常规 TCP 流读）。
pub const ECHO_BUFFER_BYTES: usize = 64 * 1024;
/// Echo 日志预览最大字符长度，避免大报文污染 UI 或撑爆 JSON-RPC 帧。
pub const ECHO_PREVIEW_MAX_CHARS: usize = 64;

/// 协议保留的插件私有业务错误码区间（`-32199..=-32100`）。
pub const RPC_ERR_NOT_RUNNING: i32 = -32100;
pub const RPC_ERR_BUSY: i32 = -32101;
pub const RPC_ERR_INPUT: i32 = -32102;
pub const RPC_ERR_PATH_REJECTED: i32 = -32103;
pub const RPC_ERR_BIND: i32 = -32104;
pub const RPC_ERR_PERMISSION: i32 = -32105;
pub const RPC_ERR_STOP_TIMEOUT: i32 = -32106;
pub const RPC_ERR_INTERNAL: i32 = -32107;
