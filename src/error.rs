//! 类型化业务错误与 JSON-RPC 错误码映射。
//! @author kongweiguang
//!
//! 内部所有失败都通过 `AppError` 表达，不在生产路径随意 `unwrap`，也不向宿主泄露
//! 敏感系统细节；对外统一转换为协议保留区间（`-32199..=-32100`）的安全本地化文案。

use std::fmt;

use crate::{
    config::{
        RPC_ERR_BIND, RPC_ERR_BUSY, RPC_ERR_INPUT, RPC_ERR_INTERNAL, RPC_ERR_NOT_RUNNING,
        RPC_ERR_PATH_REJECTED, RPC_ERR_PERMISSION, RPC_ERR_STOP_TIMEOUT,
    },
    l10n::{Key, Locale},
};

/// 插件领域错误分类。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorKind {
    Input,
    PathRejected,
    BindFailed,
    PermissionDenied,
    Busy,
    NotRunning,
    StopTimeout,
    Internal,
}

/// 带本地化文案键与可选上下文细节的业务错误。
#[derive(Clone, Debug)]
pub struct AppError {
    pub kind: ErrorKind,
    pub key: Key,
    pub detail: Option<String>,
}

pub type AppResult<T> = Result<T, AppError>;

impl AppError {
    /// 构造标准本地化业务错误；不包含额外细节，确保面向用户文案简明一致。
    pub fn new(kind: ErrorKind, key: Key) -> Self {
        Self {
            kind,
            key,
            detail: None,
        }
    }

    /// 构造附带简短安全细节的错误（如端口号或冲突说明），用于帮助定位绑定问题。
    pub fn with_detail(kind: ErrorKind, key: Key, detail: impl Into<String>) -> Self {
        Self {
            kind,
            key,
            detail: Some(detail.into()),
        }
    }

    /// 映射到 JSON-RPC 插件私有错误码区间（`-32199..=-32100`）。
    pub fn rpc_code(&self) -> i32 {
        match self.kind {
            ErrorKind::NotRunning => RPC_ERR_NOT_RUNNING,
            ErrorKind::Busy => RPC_ERR_BUSY,
            ErrorKind::Input => RPC_ERR_INPUT,
            ErrorKind::PathRejected => RPC_ERR_PATH_REJECTED,
            ErrorKind::BindFailed => RPC_ERR_BIND,
            ErrorKind::PermissionDenied => RPC_ERR_PERMISSION,
            ErrorKind::StopTimeout => RPC_ERR_STOP_TIMEOUT,
            ErrorKind::Internal => RPC_ERR_INTERNAL,
        }
    }

    /// 渲染面向当前系统语言的错误消息；协议消息与面板内联 `$error` 共用此输出，
    /// 保证宿主根据逐字比对抑制重复提示。
    pub fn localized_message(&self) -> String {
        let base = Locale::detect().text(self.key);
        match &self.detail {
            Some(detail) if !detail.trim().is_empty() => format!("{base} ({detail})"),
            _ => base.to_owned(),
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.localized_message())
    }
}

impl std::error::Error for AppError {}
