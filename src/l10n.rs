//! Sidecar 动态文案的本地化字典（中文 / 英文）。
//! @author kongweiguang
//!
//! 静态文案由 `resources/l10n/*.json` 通过 `%key%` 提供；本模块只维护必须由运行时
//! 计算的状态摘要、统计数字、错误提示与地址分组标签，并强制中英文成对定义。

use std::sync::OnceLock;

/// 运行期检测到的界面语言，未识别时回落英文。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Locale {
    Zh,
    En,
}

impl Locale {
    /// 进程内仅探测一次系统区域设置，避免每次生成快照重复查询操作系统。
    pub fn detect() -> Self {
        static CACHED: OnceLock<Locale> = OnceLock::new();
        *CACHED.get_or_init(|| {
            let tag = sys_locale::get_locale()
                .or_else(|| std::env::var("LANG").ok())
                .unwrap_or_default()
                .to_lowercase();
            if tag.starts_with("zh") {
                Self::Zh
            } else {
                Self::En
            }
        })
    }

    /// 按键获取对应语言的静态文案。
    pub fn text(self, key: Key) -> &'static str {
        let (zh, en) = key.pair();
        match self {
            Self::Zh => zh,
            Self::En => en,
        }
    }
}

/// 动态文案键枚举。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Key {
    SummaryRunningCount,
    AddressOptionLoopback,
    AddressOptionAllInterfaces,
    ActiveIpLoopback,
    GroupLan,
    GroupLocal,
    EchoModeTcpEcho,
    EchoModeTcpSink,
    EchoModeUdpEcho,
    EchoModeUdpSink,
    HttpStats,
    TftpStats,
    EchoStats,
    LogCountCaption,
    ErrorRootMissing,
    ErrorRootNotDirectory,
    ErrorRootRejected,
    ErrorPathRejected,
    ErrorAddressInvalid,
    ErrorAddressNotLocal,
    ErrorPortInvalid,
    ErrorProtocolInvalid,
    ErrorServiceInvalid,
    ErrorBindFailed,
    ErrorTftpPort69Permission,
    ErrorNotRunning,
    ErrorAlreadyRunning,
    ErrorBusy,
    ErrorStopTimeout,
    ErrorInternal,
}

impl Key {
    /// 中英文成对维护，防止单边漏配导致混合语言或空文案。
    fn pair(self) -> (&'static str, &'static str) {
        match self {
            Self::SummaryRunningCount => ("{n} 项运行中", "{n} running"),
            Self::AddressOptionLoopback => ("127.0.0.1 · 仅本机", "127.0.0.1 · This device only"),
            Self::AddressOptionAllInterfaces => {
                ("0.0.0.0 · 所有 IPv4 网卡", "0.0.0.0 · All IPv4 adapters")
            }
            Self::ActiveIpLoopback => ("仅本机", "This device only"),
            Self::GroupLan => ("局域网", "LAN"),
            Self::GroupLocal => ("本机", "Local"),
            Self::EchoModeTcpEcho => ("TCP 回显", "TCP Echo"),
            Self::EchoModeTcpSink => ("TCP 丢弃", "TCP Sink"),
            Self::EchoModeUdpEcho => ("UDP 回显", "UDP Echo"),
            Self::EchoModeUdpSink => ("UDP 丢弃", "UDP Sink"),
            Self::HttpStats => (
                "请求 {req} 次 · 已发送 {bytes}",
                "{req} requests · {bytes} sent",
            ),
            Self::TftpStats => (
                "读取 {rrq} · 写入 {wrq} · 发送 {tx} · 接收 {rx}",
                "RRQ {rrq} · WRQ {wrq} · TX {tx} · RX {rx}",
            ),
            Self::EchoStats => (
                "连接/报文 {packets} · 接收 {rx} · 回发 {tx}",
                "Packets {packets} · RX {rx} · TX {tx}",
            ),
            Self::LogCountCaption => ("保留最近 {n} 条", "Showing latest {n}"),
            Self::ErrorRootMissing => ("请选择根目录", "Choose a root directory"),
            Self::ErrorRootNotDirectory => {
                ("所选路径不是有效目录", "Selected path is not a directory")
            }
            Self::ErrorRootRejected => (
                "该目录不安全，拒绝作为根目录（符号链接、重解析点或无法访问）",
                "Directory rejected (symlink, reparse point, or inaccessible)",
            ),
            Self::ErrorPathRejected => (
                "请求路径不合法或越出根目录",
                "Path is invalid or escapes root",
            ),
            Self::ErrorAddressInvalid => ("监听地址格式无效", "Invalid bind address"),
            Self::ErrorAddressNotLocal => (
                "该监听地址不属于本机网卡",
                "Bind address does not belong to this machine",
            ),
            Self::ErrorPortInvalid => (
                "端口必须是 0 到 65535 的整数",
                "Port must be an integer between 0 and 65535",
            ),
            Self::ErrorProtocolInvalid => ("协议只支持 tcp 或 udp", "Protocol must be tcp or udp"),
            Self::ErrorServiceInvalid => ("不支持的服务类型", "Unsupported service kind"),
            Self::ErrorBindFailed => (
                "无法绑定该地址与端口（可能已被占用）",
                "Cannot bind address and port (may be in use)",
            ),
            Self::ErrorTftpPort69Permission => (
                "绑定 UDP 69 端口权限不足，建议改用 6969 或以管理员权限运行",
                "Permission denied binding UDP port 69; try port 6969 or run with elevated privileges",
            ),
            Self::ErrorNotRunning => ("服务未在运行", "Service is not running"),
            Self::ErrorAlreadyRunning => (
                "该服务已在运行，请先停止再修改配置",
                "Service is already running; stop it first",
            ),
            Self::ErrorBusy => ("服务正在切换状态，请稍候", "Service is busy, please wait"),
            Self::ErrorStopTimeout => (
                "停止服务超时，请重试",
                "Timed out stopping service; try again",
            ),
            Self::ErrorInternal => ("内部错误，请重试", "Internal error, please retry"),
        }
    }
}

/// 将字节数格式化为简洁可读的单位（B / KB / MB / GB）。
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let value = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if value < MB {
        format!("{:.1} KB", value / KB)
    } else if value < GB {
        format!("{:.2} MB", value / MB)
    } else {
        format!("{:.2} GB", value / GB)
    }
}
