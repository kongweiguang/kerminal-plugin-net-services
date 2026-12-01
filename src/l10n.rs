//! Sidecar 动态文案的本地化字典（中文 / 英文）与轻量格式化工具。
//! @author kongweiguang
//!
//! 静态文案由 `resources/l10n/*.json` 通过 `%key%` 提供；本模块只维护必须由运行时
//! 计算的状态摘要、统计数字、错误提示与地址分组标签，并强制中英文成对定义。

use std::{
    sync::OnceLock,
    time::{SystemTime, UNIX_EPOCH},
};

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
    HttpStats,
    FtpStats,
    TftpStats,
    WebhookStats,
    WebhookCopyBody,
    WebhookCopiedBody,
    WebhookEmptyBody,
    SpeedtestStats,
    LogCountCaption,
    ErrorRootMissing,
    ErrorRootNotDirectory,
    ErrorRootRejected,
    ErrorPathRejected,
    ErrorAddressInvalid,
    ErrorAddressNotLocal,
    ErrorPortInvalid,
    ErrorStatusCodeInvalid,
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
            Self::SummaryRunningCount => ("{n} 个服务运行中", "{n} running"),
            Self::AddressOptionLoopback => ("127.0.0.1 · 仅本机", "127.0.0.1 · This device only"),
            Self::AddressOptionAllInterfaces => {
                ("0.0.0.0 · 所有 IPv4 网卡", "0.0.0.0 · All IPv4 adapters")
            }
            Self::ActiveIpLoopback => ("仅本机", "This device only"),
            Self::GroupLan => ("局域网", "LAN"),
            Self::GroupLocal => ("本机", "Local"),
            Self::HttpStats => (
                "请求 {req} 次 · 已发送 {bytes}",
                "{req} requests · {bytes} sent",
            ),
            Self::FtpStats => (
                "下载 {retr} · 上传 {stor} · 发送 {tx} · 接收 {rx}",
                "RETR {retr} · STOR {stor} · TX {tx} · RX {rx}",
            ),
            Self::TftpStats => (
                "读取 {rrq} · 写入 {wrq} · 发送 {tx} · 接收 {rx}",
                "RRQ {rrq} · WRQ {wrq} · TX {tx} · RX {rx}",
            ),
            Self::WebhookStats => (
                "已捕获 {req} 条 · 共接收 {bytes}",
                "{req} captured · {bytes} received",
            ),
            Self::WebhookCopyBody => ("复制 Body", "Copy Body"),
            Self::WebhookCopiedBody => ("已复制", "Copied"),
            Self::WebhookEmptyBody => ("（空请求体）", "(empty body)"),
            Self::SpeedtestStats => (
                "已完成 {tests} 次 · 累计传输 {bytes}",
                "{tests} tests · {bytes} transferred",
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
            Self::ErrorStatusCodeInvalid => (
                "默认响应状态码仅支持 200、201 或 204",
                "Default response status code must be 200, 201, or 204",
            ),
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

/// 将 `SystemTime` 格式化为简洁 UTC 日期时间（`YYYY-MM-DD HH:MM`），不引入额外日期依赖。
pub fn format_utc_datetime(time: SystemTime) -> String {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}")
}

/// 将 `SystemTime` 格式化为 `HH:MM:SS UTC`，供 Webhook 捕获时间展示。
pub fn format_utc_hms(time: SystemTime) -> String {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    format!("{hour:02}:{minute:02}:{second:02} UTC")
}

/// Howard Hinnant 无依赖公历换算算法：由 Unix 纪元（1970-01-01）起算的天数求 `(年, 月, 日)`。
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = y + i64::from(m <= 2);
    (year, m, d)
}
