//! 统一微服管理器：Sidecar 单一状态源与生命周期协调器。
//! @author kongweiguang
//!
//! 同时管理 HTTP、TFTP、Echo 三个独立微服的草稿配置、运行句柄、展示地址、活动日志与
//! 优雅回收。UI 面板与 MCP 工具共享同一实例，关闭面板不会中断任何已启动的服务。

use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::watch;

use crate::{
    config::{DEFAULT_TFTP_PORT_TEXT, SHUTDOWN_DRAIN_TIMEOUT},
    echo_service::{EchoConfig, EchoProtocol, EchoStatsSnapshot, RunningEcho},
    error::{AppError, AppResult, ErrorKind},
    http_service::{HttpConfig, HttpStatsSnapshot, RunningHttp},
    l10n::{Key, Locale, format_bytes},
    logs::{ActivityLog, LogItem},
    net::{
        AddressOption, EndpointItem, HttpUrlItem, ListenAddress, build_address_options,
        build_endpoint_items, build_http_url_items, default_bind_ip, encode_qr_matrix,
        list_addresses, parse_port_str, validate_bind_ip,
    },
    sandbox::display_root_path,
    tftp_service::{RunningTftp, TftpConfig, TftpStatsSnapshot},
};

/// 微服类型标识。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceKind {
    Http,
    Tftp,
    Echo,
}

impl ServiceKind {
    /// 解析服务名。
    pub fn parse(raw: &str) -> AppResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "http" => Ok(Self::Http),
            "tftp" => Ok(Self::Tftp),
            "echo" => Ok(Self::Echo),
            _ => Err(AppError::new(ErrorKind::Input, Key::ErrorServiceInvalid)),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Tftp => "tftp",
            Self::Echo => "echo",
        }
    }
}

/// HTTP 启动参数。
#[derive(Clone, Debug)]
pub struct HttpStartInput {
    pub root_dir: String,
    pub bind_ip: Option<String>,
    pub port: Option<u16>,
    pub directory_listing: Option<bool>,
}

/// TFTP 启动参数。
#[derive(Clone, Debug)]
pub struct TftpStartInput {
    pub root_dir: String,
    pub bind_ip: Option<String>,
    pub port: Option<u16>,
    pub allow_write: Option<bool>,
}

/// Echo 启动参数。
#[derive(Clone, Debug)]
pub struct EchoStartInput {
    pub protocol: Option<EchoProtocol>,
    pub bind_ip: Option<String>,
    pub port: Option<u16>,
    pub echo_back: Option<bool>,
}

/// 可持久化到宿主视图状态的非敏感草稿配置。
#[derive(Clone, Debug, Serialize)]
pub struct DraftSnapshot {
    pub http_root_dir: String,
    pub http_bind_ip: String,
    pub http_port: String,
    pub http_directory_listing: bool,
    pub tftp_root_dir: String,
    pub tftp_bind_ip: String,
    pub tftp_port: String,
    pub tftp_allow_write: bool,
    pub echo_protocol: String,
    pub echo_bind_ip: String,
    pub echo_port: String,
    pub echo_back: bool,
}

/// 面向 UI 与 MCP 的全量只读快照。
#[derive(Clone, Debug)]
pub struct ManagerSnapshot {
    pub bind_ip_options: Vec<AddressOption>,
    pub drafts: DraftSnapshot,
    pub http: HttpSnapshot,
    pub tftp: TftpSnapshot,
    pub echo: EchoSnapshot,
}

#[derive(Clone, Debug)]
pub struct HttpSnapshot {
    pub running: bool,
    pub bound: Option<SocketAddr>,
    pub shared_root: String,
    pub directory_listing: bool,
    pub url_items: Vec<HttpUrlItem>,
    pub active_ip: String,
    pub active_url: String,
    pub qr_matrix: String,
    pub stats: HttpStatsSnapshot,
    pub logs: Vec<LogItem>,
}

#[derive(Clone, Debug)]
pub struct TftpSnapshot {
    pub running: bool,
    pub bound: Option<SocketAddr>,
    pub shared_root: String,
    pub allow_write: bool,
    pub endpoint_items: Vec<EndpointItem>,
    pub active_ip: String,
    pub active_endpoint: String,
    pub stats: TftpStatsSnapshot,
    pub logs: Vec<LogItem>,
}

#[derive(Clone, Debug)]
pub struct EchoSnapshot {
    pub running: bool,
    pub bound: Option<SocketAddr>,
    pub protocol: EchoProtocol,
    pub echo_back: bool,
    pub endpoint_items: Vec<EndpointItem>,
    pub active_ip: String,
    pub active_endpoint: String,
    pub stats: EchoStatsSnapshot,
    pub logs: Vec<LogItem>,
}

struct InnerState {
    addresses: Vec<ListenAddress>,
    drafts: DraftSnapshot,
    http: Option<HttpSlot>,
    tftp: Option<TftpSlot>,
    echo: Option<EchoSlot>,
}

struct HttpSlot {
    running: RunningHttp,
    url_items: Vec<HttpUrlItem>,
    active_ip: String,
    qr_matrix: String,
}

struct TftpSlot {
    running: RunningTftp,
    endpoint_items: Vec<EndpointItem>,
    active_ip: String,
}

struct EchoSlot {
    running: RunningEcho,
    endpoint_items: Vec<EndpointItem>,
    active_ip: String,
}

/// 管理三个微服的协调器；各服务生命周期操作使用独立异步互斥门，避免互相阻塞。
pub struct ServiceManager {
    state: Mutex<InnerState>,
    http_logs: Arc<Mutex<ActivityLog>>,
    tftp_logs: Arc<Mutex<ActivityLog>>,
    echo_logs: Arc<Mutex<ActivityLog>>,
    http_op: tokio::sync::Mutex<()>,
    tftp_op: tokio::sync::Mutex<()>,
    echo_op: tokio::sync::Mutex<()>,
    change_tx: watch::Sender<u64>,
}

impl ServiceManager {
    /// 初始化管理器并采样一次本机网卡列表，作为默认监听地址与下拉候选项。
    pub fn new() -> Arc<Self> {
        let addresses = list_addresses();
        let default_ip = default_bind_ip(&addresses);
        let (change_tx, _rx) = watch::channel(0u64);
        Arc::new(Self {
            state: Mutex::new(InnerState {
                addresses,
                drafts: DraftSnapshot {
                    http_root_dir: String::new(),
                    http_bind_ip: default_ip.clone(),
                    http_port: "0".to_owned(),
                    http_directory_listing: false,
                    tftp_root_dir: String::new(),
                    tftp_bind_ip: default_ip.clone(),
                    tftp_port: DEFAULT_TFTP_PORT_TEXT.to_owned(),
                    tftp_allow_write: false,
                    echo_protocol: "tcp".to_owned(),
                    echo_bind_ip: default_ip,
                    echo_port: "0".to_owned(),
                    echo_back: true,
                },
                http: None,
                tftp: None,
                echo: None,
            }),
            http_logs: Arc::new(Mutex::new(ActivityLog::default())),
            tftp_logs: Arc::new(Mutex::new(ActivityLog::default())),
            echo_logs: Arc::new(Mutex::new(ActivityLog::default())),
            http_op: tokio::sync::Mutex::new(()),
            tftp_op: tokio::sync::Mutex::new(()),
            echo_op: tokio::sync::Mutex::new(()),
            change_tx,
        })
    }

    /// 订阅运行期状态、统计或日志修订号变更通道。
    pub fn subscribe_changes(&self) -> watch::Receiver<u64> {
        self.change_tx.subscribe()
    }

    fn notify_change(&self) {
        self.change_tx
            .send_modify(|rev| *rev = rev.saturating_add(1));
    }

    /// 重新枚举本机网卡并刷新停机服务的草稿绑定地址，避免切换 Wi-Fi/以太网后下拉项失效。
    pub fn refresh_addresses(&self) {
        self.refresh_addresses_with(list_addresses());
    }

    /// 使用给定网卡列表刷新内部地址候选：若停机服务的草稿绑定 IP 不再属于当前本机
    /// （且不是空串、`0.0.0.0`/`::` 或回环地址），则回退为新默认监听地址。
    pub fn refresh_addresses_with(&self, addresses: Vec<ListenAddress>) {
        let Ok(mut inner) = self.state.lock() else {
            return;
        };
        let fallback = default_bind_ip(&addresses);
        if inner.http.is_none() && is_stale_draft_bind_ip(&inner.drafts.http_bind_ip, &addresses) {
            inner.drafts.http_bind_ip = fallback.clone();
        }
        if inner.tftp.is_none() && is_stale_draft_bind_ip(&inner.drafts.tftp_bind_ip, &addresses) {
            inner.drafts.tftp_bind_ip = fallback.clone();
        }
        if inner.echo.is_none() && is_stale_draft_bind_ip(&inner.drafts.echo_bind_ip, &addresses) {
            inner.drafts.echo_bind_ip = fallback;
        }
        inner.addresses = addresses;
    }

    /// 从宿主保存的视图状态恢复非敏感草稿；仅当对应服务未运行时才覆盖草稿字段。
    pub fn restore_drafts(&self, saved: &Value) {
        let Ok(mut inner) = self.state.lock() else {
            return;
        };
        let addresses = inner.addresses.clone();
        if inner.http.is_none() {
            if let Some(v) = saved.get("http_root_dir").and_then(Value::as_str) {
                inner.drafts.http_root_dir = v.to_owned();
            }
            if let Some(v) = saved.get("http_bind_ip").and_then(Value::as_str)
                && validate_bind_ip(v, &addresses).is_ok()
            {
                inner.drafts.http_bind_ip = v.trim().to_owned();
            }
            if let Some(v) = saved.get("http_port").and_then(Value::as_str)
                && parse_port_str(v).is_ok()
            {
                inner.drafts.http_port = v.trim().to_owned();
            }
            if let Some(v) = saved.get("http_directory_listing").and_then(Value::as_bool) {
                inner.drafts.http_directory_listing = v;
            }
        }
        if inner.tftp.is_none() {
            if let Some(v) = saved.get("tftp_root_dir").and_then(Value::as_str) {
                inner.drafts.tftp_root_dir = v.to_owned();
            }
            if let Some(v) = saved.get("tftp_bind_ip").and_then(Value::as_str)
                && validate_bind_ip(v, &addresses).is_ok()
            {
                inner.drafts.tftp_bind_ip = v.trim().to_owned();
            }
            if let Some(v) = saved.get("tftp_port").and_then(Value::as_str)
                && parse_port_str(v).is_ok()
            {
                inner.drafts.tftp_port = v.trim().to_owned();
            }
            if let Some(v) = saved.get("tftp_allow_write").and_then(Value::as_bool) {
                inner.drafts.tftp_allow_write = v;
            }
        }
        if inner.echo.is_none() {
            if let Some(v) = saved.get("echo_protocol").and_then(Value::as_str)
                && let Ok(proto) = EchoProtocol::parse(v)
            {
                inner.drafts.echo_protocol = proto.as_str().to_owned();
            }
            if let Some(v) = saved.get("echo_bind_ip").and_then(Value::as_str)
                && validate_bind_ip(v, &addresses).is_ok()
            {
                inner.drafts.echo_bind_ip = v.trim().to_owned();
            }
            if let Some(v) = saved.get("echo_port").and_then(Value::as_str)
                && parse_port_str(v).is_ok()
            {
                inner.drafts.echo_port = v.trim().to_owned();
            }
            if let Some(v) = saved.get("echo_back").and_then(Value::as_bool) {
                inner.drafts.echo_back = v;
            }
        }
    }

    /// 启动只读静态 HTTP 服务。
    pub async fn start_http(&self, input: HttpStartInput) -> AppResult<HttpSnapshot> {
        let _guard = self
            .http_op
            .try_lock()
            .map_err(|_| AppError::new(ErrorKind::Busy, Key::ErrorBusy))?;

        let addresses = list_addresses();
        let (bind_ip_str, port, directory_listing) = {
            let mut inner = self
                .state
                .lock()
                .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
            inner.addresses = addresses.clone();
            if inner.http.is_some() {
                return Err(AppError::new(ErrorKind::Busy, Key::ErrorAlreadyRunning));
            }
            if input.root_dir.is_empty() {
                return Err(AppError::new(ErrorKind::Input, Key::ErrorRootMissing));
            }
            inner.drafts.http_root_dir = input.root_dir.clone();
            let bind_str = input
                .bind_ip
                .unwrap_or_else(|| inner.drafts.http_bind_ip.clone());
            let port = match input.port {
                Some(p) => p,
                None => parse_port_str(&inner.drafts.http_port)?,
            };
            let dir_listing = input
                .directory_listing
                .unwrap_or(inner.drafts.http_directory_listing);
            inner.drafts.http_bind_ip = bind_str.trim().to_owned();
            inner.drafts.http_port = port.to_string();
            inner.drafts.http_directory_listing = dir_listing;
            (bind_str, port, dir_listing)
        };

        let bind_ip = validate_bind_ip(&bind_ip_str, &addresses)?;
        let running = RunningHttp::start(
            HttpConfig {
                root_dir: PathBuf::from(&input.root_dir),
                bind_ip,
                port,
                directory_listing,
            },
            Arc::clone(&self.http_logs),
            self.change_tx.clone(),
        )
        .await?;

        let url_items = build_http_url_items(running.bound, &addresses);
        let active_ip = url_items.first().map(|i| i.ip.clone()).unwrap_or_default();
        let active_url = url_items.first().map(|i| i.url.clone()).unwrap_or_default();
        let qr_matrix = encode_qr_matrix(&active_url).unwrap_or_default();

        {
            let mut inner = self
                .state
                .lock()
                .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
            inner.http = Some(HttpSlot {
                running,
                url_items,
                active_ip,
                qr_matrix,
            });
        }
        self.notify_change();
        Ok(self.snapshot()?.http)
    }

    /// 停止 HTTP 服务并回收监听端口。
    pub async fn stop_http(&self) -> AppResult<bool> {
        let _guard = self
            .http_op
            .try_lock()
            .map_err(|_| AppError::new(ErrorKind::Busy, Key::ErrorBusy))?;
        self.stop_http_locked(SHUTDOWN_DRAIN_TIMEOUT).await
    }

    async fn stop_http_locked(&self, timeout: Duration) -> AppResult<bool> {
        let taken = {
            let mut inner = self
                .state
                .lock()
                .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
            inner.http.take()
        };
        let Some(slot) = taken else {
            return Ok(false);
        };
        let clean = slot.running.stop(timeout).await;
        self.notify_change();
        if !clean {
            return Err(AppError::new(ErrorKind::StopTimeout, Key::ErrorStopTimeout));
        }
        Ok(true)
    }

    /// 启动 RFC 1350 TFTP 服务。
    pub async fn start_tftp(&self, input: TftpStartInput) -> AppResult<TftpSnapshot> {
        let _guard = self
            .tftp_op
            .try_lock()
            .map_err(|_| AppError::new(ErrorKind::Busy, Key::ErrorBusy))?;

        let addresses = list_addresses();
        let (bind_ip_str, port, allow_write) = {
            let mut inner = self
                .state
                .lock()
                .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
            inner.addresses = addresses.clone();
            if inner.tftp.is_some() {
                return Err(AppError::new(ErrorKind::Busy, Key::ErrorAlreadyRunning));
            }
            if input.root_dir.is_empty() {
                return Err(AppError::new(ErrorKind::Input, Key::ErrorRootMissing));
            }
            inner.drafts.tftp_root_dir = input.root_dir.clone();
            let bind_str = input
                .bind_ip
                .unwrap_or_else(|| inner.drafts.tftp_bind_ip.clone());
            let port = match input.port {
                Some(p) => p,
                None => parse_port_str(&inner.drafts.tftp_port)?,
            };
            let allow_write = input.allow_write.unwrap_or(inner.drafts.tftp_allow_write);
            inner.drafts.tftp_bind_ip = bind_str.trim().to_owned();
            inner.drafts.tftp_port = port.to_string();
            inner.drafts.tftp_allow_write = allow_write;
            (bind_str, port, allow_write)
        };

        let bind_ip = validate_bind_ip(&bind_ip_str, &addresses)?;
        let running = RunningTftp::start(
            TftpConfig {
                root_dir: PathBuf::from(&input.root_dir),
                bind_ip,
                port,
                allow_write,
            },
            Arc::clone(&self.tftp_logs),
            self.change_tx.clone(),
        )
        .await?;

        let endpoint_items = build_endpoint_items(running.bound, &addresses);
        let active_ip = endpoint_items
            .first()
            .map(|i| i.ip.clone())
            .unwrap_or_default();

        {
            let mut inner = self
                .state
                .lock()
                .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
            inner.tftp = Some(TftpSlot {
                running,
                endpoint_items,
                active_ip,
            });
        }
        self.notify_change();
        Ok(self.snapshot()?.tftp)
    }

    /// 停止 TFTP 服务并等待在途传输清理临时文件。
    pub async fn stop_tftp(&self) -> AppResult<bool> {
        let _guard = self
            .tftp_op
            .try_lock()
            .map_err(|_| AppError::new(ErrorKind::Busy, Key::ErrorBusy))?;
        self.stop_tftp_locked(SHUTDOWN_DRAIN_TIMEOUT).await
    }

    async fn stop_tftp_locked(&self, timeout: Duration) -> AppResult<bool> {
        let taken = {
            let mut inner = self
                .state
                .lock()
                .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
            inner.tftp.take()
        };
        let Some(slot) = taken else {
            return Ok(false);
        };
        let clean = slot.running.stop(timeout).await;
        self.notify_change();
        if !clean {
            return Err(AppError::new(ErrorKind::StopTimeout, Key::ErrorStopTimeout));
        }
        Ok(true)
    }

    /// 启动 TCP/UDP Echo & Sink 服务。
    pub async fn start_echo(&self, input: EchoStartInput) -> AppResult<EchoSnapshot> {
        let _guard = self
            .echo_op
            .try_lock()
            .map_err(|_| AppError::new(ErrorKind::Busy, Key::ErrorBusy))?;

        let addresses = list_addresses();
        let (protocol, bind_ip_str, port, echo_back) = {
            let mut inner = self
                .state
                .lock()
                .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
            inner.addresses = addresses.clone();
            if inner.echo.is_some() {
                return Err(AppError::new(ErrorKind::Busy, Key::ErrorAlreadyRunning));
            }
            let protocol = match input.protocol {
                Some(p) => p,
                None => EchoProtocol::parse(&inner.drafts.echo_protocol)?,
            };
            let bind_str = input
                .bind_ip
                .unwrap_or_else(|| inner.drafts.echo_bind_ip.clone());
            let port = match input.port {
                Some(p) => p,
                None => parse_port_str(&inner.drafts.echo_port)?,
            };
            let echo_back = input.echo_back.unwrap_or(inner.drafts.echo_back);
            inner.drafts.echo_protocol = protocol.as_str().to_owned();
            inner.drafts.echo_bind_ip = bind_str.trim().to_owned();
            inner.drafts.echo_port = port.to_string();
            inner.drafts.echo_back = echo_back;
            (protocol, bind_str, port, echo_back)
        };

        let bind_ip = validate_bind_ip(&bind_ip_str, &addresses)?;
        let running = RunningEcho::start(
            EchoConfig {
                protocol,
                bind_ip,
                port,
                echo_back,
            },
            Arc::clone(&self.echo_logs),
            self.change_tx.clone(),
        )
        .await?;

        let endpoint_items = build_endpoint_items(running.bound, &addresses);
        let active_ip = endpoint_items
            .first()
            .map(|i| i.ip.clone())
            .unwrap_or_default();

        {
            let mut inner = self
                .state
                .lock()
                .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
            inner.echo = Some(EchoSlot {
                running,
                endpoint_items,
                active_ip,
            });
        }
        self.notify_change();
        Ok(self.snapshot()?.echo)
    }

    /// 停止 Echo 服务。
    pub async fn stop_echo(&self) -> AppResult<bool> {
        let _guard = self
            .echo_op
            .try_lock()
            .map_err(|_| AppError::new(ErrorKind::Busy, Key::ErrorBusy))?;
        self.stop_echo_locked(SHUTDOWN_DRAIN_TIMEOUT).await
    }

    async fn stop_echo_locked(&self, timeout: Duration) -> AppResult<bool> {
        let taken = {
            let mut inner = self
                .state
                .lock()
                .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
            inner.echo.take()
        };
        let Some(slot) = taken else {
            return Ok(false);
        };
        let clean = slot.running.stop(timeout).await;
        self.notify_change();
        if !clean {
            return Err(AppError::new(ErrorKind::StopTimeout, Key::ErrorStopTimeout));
        }
        Ok(true)
    }

    /// 进程退出回收入口：在共享有界截止时间内并发停止全部运行中的服务。
    pub async fn shutdown_all(&self) -> bool {
        let deadline = tokio::time::Instant::now() + SHUTDOWN_DRAIN_TIMEOUT;
        let stop_http = async {
            let _guard = self.http_op.lock().await;
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            self.stop_http_locked(rem).await.is_ok()
        };
        let stop_tftp = async {
            let _guard = self.tftp_op.lock().await;
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            self.stop_tftp_locked(rem).await.is_ok()
        };
        let stop_echo = async {
            let _guard = self.echo_op.lock().await;
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            self.stop_echo_locked(rem).await.is_ok()
        };
        let (h, t, e) = tokio::join!(stop_http, stop_tftp, stop_echo);
        h && t && e
    }

    /// 切换运行中服务的当前展示 IP（仅更新二维码与示例命令，不重启监听）。
    pub fn select_active_ip(&self, kind: ServiceKind, ip: &str) -> AppResult<()> {
        let ip = ip.trim();
        let mut inner = self
            .state
            .lock()
            .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
        match kind {
            ServiceKind::Http => {
                let slot = inner
                    .http
                    .as_mut()
                    .ok_or_else(|| AppError::new(ErrorKind::NotRunning, Key::ErrorNotRunning))?;
                let found = slot
                    .url_items
                    .iter()
                    .find(|item| item.ip == ip)
                    .ok_or_else(|| AppError::new(ErrorKind::Input, Key::ErrorAddressInvalid))?;
                slot.active_ip = found.ip.clone();
                slot.qr_matrix = encode_qr_matrix(&found.url).unwrap_or_default();
            }
            ServiceKind::Tftp => {
                let slot = inner
                    .tftp
                    .as_mut()
                    .ok_or_else(|| AppError::new(ErrorKind::NotRunning, Key::ErrorNotRunning))?;
                let found = slot
                    .endpoint_items
                    .iter()
                    .find(|item| item.ip == ip)
                    .ok_or_else(|| AppError::new(ErrorKind::Input, Key::ErrorAddressInvalid))?;
                slot.active_ip = found.ip.clone();
            }
            ServiceKind::Echo => {
                let slot = inner
                    .echo
                    .as_mut()
                    .ok_or_else(|| AppError::new(ErrorKind::NotRunning, Key::ErrorNotRunning))?;
                let found = slot
                    .endpoint_items
                    .iter()
                    .find(|item| item.ip == ip)
                    .ok_or_else(|| AppError::new(ErrorKind::Input, Key::ErrorAddressInvalid))?;
                slot.active_ip = found.ip.clone();
            }
        }
        Ok(())
    }

    /// 按服务与行 IP 查找可复制的 URL 或端点文本。
    pub fn copyable_endpoint(
        &self,
        kind: ServiceKind,
        requested_ip: Option<&str>,
    ) -> AppResult<(String, String)> {
        let inner = self
            .state
            .lock()
            .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
        match kind {
            ServiceKind::Http => {
                let slot = inner
                    .http
                    .as_ref()
                    .ok_or_else(|| AppError::new(ErrorKind::NotRunning, Key::ErrorNotRunning))?;
                let target_ip = requested_ip.unwrap_or(&slot.active_ip);
                let item = slot
                    .url_items
                    .iter()
                    .find(|i| i.ip == target_ip)
                    .or_else(|| slot.url_items.first())
                    .ok_or_else(|| AppError::new(ErrorKind::NotRunning, Key::ErrorNotRunning))?;
                Ok((item.ip.clone(), item.url.clone()))
            }
            ServiceKind::Tftp => {
                let slot = inner
                    .tftp
                    .as_ref()
                    .ok_or_else(|| AppError::new(ErrorKind::NotRunning, Key::ErrorNotRunning))?;
                let target_ip = requested_ip.unwrap_or(&slot.active_ip);
                let item = slot
                    .endpoint_items
                    .iter()
                    .find(|i| i.ip == target_ip)
                    .or_else(|| slot.endpoint_items.first())
                    .ok_or_else(|| AppError::new(ErrorKind::NotRunning, Key::ErrorNotRunning))?;
                Ok((item.ip.clone(), item.endpoint.clone()))
            }
            ServiceKind::Echo => {
                let slot = inner
                    .echo
                    .as_ref()
                    .ok_or_else(|| AppError::new(ErrorKind::NotRunning, Key::ErrorNotRunning))?;
                let target_ip = requested_ip.unwrap_or(&slot.active_ip);
                let item = slot
                    .endpoint_items
                    .iter()
                    .find(|i| i.ip == target_ip)
                    .or_else(|| slot.endpoint_items.first())
                    .ok_or_else(|| AppError::new(ErrorKind::NotRunning, Key::ErrorNotRunning))?;
                Ok((item.ip.clone(), item.endpoint.clone()))
            }
        }
    }

    /// 查找指定服务的单条日志可复制文本。
    pub fn copyable_log(&self, kind: ServiceKind, id: &str) -> Option<String> {
        let log_arc = match kind {
            ServiceKind::Http => &self.http_logs,
            ServiceKind::Tftp => &self.tftp_logs,
            ServiceKind::Echo => &self.echo_logs,
        };
        log_arc.lock().ok().and_then(|log| log.find_copy_text(id))
    }

    /// 清空指定服务的活动日志队列。
    pub fn clear_logs(&self, kind: ServiceKind) {
        let log_arc = match kind {
            ServiceKind::Http => &self.http_logs,
            ServiceKind::Tftp => &self.tftp_logs,
            ServiceKind::Echo => &self.echo_logs,
        };
        if let Ok(mut log) = log_arc.lock() {
            log.clear();
        }
        self.notify_change();
    }

    /// 读取全量只读快照，供视图渲染和 MCP 查询共用。
    pub fn snapshot(&self) -> AppResult<ManagerSnapshot> {
        let inner = self
            .state
            .lock()
            .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;

        let http_logs = self
            .http_logs
            .lock()
            .map(|l| l.snapshot())
            .unwrap_or_default();
        let tftp_logs = self
            .tftp_logs
            .lock()
            .map(|l| l.snapshot())
            .unwrap_or_default();
        let echo_logs = self
            .echo_logs
            .lock()
            .map(|l| l.snapshot())
            .unwrap_or_default();

        let http = match &inner.http {
            Some(slot) => {
                let active_url = slot
                    .url_items
                    .iter()
                    .find(|i| i.ip == slot.active_ip)
                    .map(|i| i.url.clone())
                    .unwrap_or_default();
                HttpSnapshot {
                    running: true,
                    bound: Some(slot.running.bound),
                    shared_root: display_root_path(&slot.running.canonical_root),
                    directory_listing: slot.running.directory_listing,
                    url_items: slot.url_items.clone(),
                    active_ip: slot.active_ip.clone(),
                    active_url,
                    qr_matrix: slot.qr_matrix.clone(),
                    stats: slot.running.stats(),
                    logs: http_logs,
                }
            }
            None => HttpSnapshot {
                running: false,
                bound: None,
                shared_root: String::new(),
                directory_listing: inner.drafts.http_directory_listing,
                url_items: Vec::new(),
                active_ip: String::new(),
                active_url: String::new(),
                qr_matrix: String::new(),
                stats: HttpStatsSnapshot::default(),
                logs: http_logs,
            },
        };

        let tftp = match &inner.tftp {
            Some(slot) => {
                let active_endpoint = slot
                    .endpoint_items
                    .iter()
                    .find(|i| i.ip == slot.active_ip)
                    .map(|i| i.endpoint.clone())
                    .unwrap_or_default();
                TftpSnapshot {
                    running: true,
                    bound: Some(slot.running.bound),
                    shared_root: display_root_path(&slot.running.canonical_root),
                    allow_write: slot.running.allow_write,
                    endpoint_items: slot.endpoint_items.clone(),
                    active_ip: slot.active_ip.clone(),
                    active_endpoint,
                    stats: slot.running.stats(),
                    logs: tftp_logs,
                }
            }
            None => TftpSnapshot {
                running: false,
                bound: None,
                shared_root: String::new(),
                allow_write: inner.drafts.tftp_allow_write,
                endpoint_items: Vec::new(),
                active_ip: String::new(),
                active_endpoint: String::new(),
                stats: TftpStatsSnapshot::default(),
                logs: tftp_logs,
            },
        };

        let echo = match &inner.echo {
            Some(slot) => {
                let active_endpoint = slot
                    .endpoint_items
                    .iter()
                    .find(|i| i.ip == slot.active_ip)
                    .map(|i| i.endpoint.clone())
                    .unwrap_or_default();
                EchoSnapshot {
                    running: true,
                    bound: Some(slot.running.bound),
                    protocol: slot.running.protocol,
                    echo_back: slot.running.echo_back,
                    endpoint_items: slot.endpoint_items.clone(),
                    active_ip: slot.active_ip.clone(),
                    active_endpoint,
                    stats: slot.running.stats(),
                    logs: echo_logs,
                }
            }
            None => EchoSnapshot {
                running: false,
                bound: None,
                protocol: EchoProtocol::parse(&inner.drafts.echo_protocol)
                    .unwrap_or(EchoProtocol::Tcp),
                echo_back: inner.drafts.echo_back,
                endpoint_items: Vec::new(),
                active_ip: String::new(),
                active_endpoint: String::new(),
                stats: EchoStatsSnapshot::default(),
                logs: echo_logs,
            },
        };

        Ok(ManagerSnapshot {
            bind_ip_options: build_address_options(&inner.addresses),
            drafts: inner.drafts.clone(),
            http,
            tftp,
            echo,
        })
    }
}

/// 判断草稿绑定地址是否已过期（非空、非通配、非回环且不在当前本机网卡列表中）。
fn is_stale_draft_bind_ip(raw: &str, addresses: &[ListenAddress]) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let Ok(ip) = trimmed.parse::<std::net::IpAddr>() else {
        return true;
    };
    if ip.is_unspecified() || ip.is_loopback() {
        return false;
    }
    !addresses.iter().any(|candidate| candidate.ip == ip)
}

/// 将快照投影为完整视图数据（用于 `view.open`）。
pub fn project_full_view_data(snap: &ManagerSnapshot) -> Value {
    let mut data = project_live_patch(snap);
    if let Some(obj) = data.as_object_mut() {
        obj.insert("bind_ip_options".into(), json!(snap.bind_ip_options));
        obj.insert("http_root_dir".into(), json!(snap.drafts.http_root_dir));
        obj.insert("http_bind_ip".into(), json!(snap.drafts.http_bind_ip));
        obj.insert("http_port".into(), json!(snap.drafts.http_port));
        obj.insert(
            "http_directory_listing".into(),
            json!(snap.drafts.http_directory_listing),
        );
        obj.insert("tftp_root_dir".into(), json!(snap.drafts.tftp_root_dir));
        obj.insert("tftp_bind_ip".into(), json!(snap.drafts.tftp_bind_ip));
        obj.insert("tftp_port".into(), json!(snap.drafts.tftp_port));
        obj.insert(
            "tftp_allow_write".into(),
            json!(snap.drafts.tftp_allow_write),
        );
        obj.insert("echo_protocol".into(), json!(snap.drafts.echo_protocol));
        obj.insert("echo_bind_ip".into(), json!(snap.drafts.echo_bind_ip));
        obj.insert("echo_port".into(), json!(snap.drafts.echo_port));
        obj.insert("echo_back".into(), json!(snap.drafts.echo_back));
        obj.insert("http_copied_ip".into(), json!(""));
        obj.insert("http_copied_log".into(), json!(""));
        obj.insert("tftp_copied_ip".into(), json!(""));
        obj.insert("tftp_copied_log".into(), json!(""));
        obj.insert("echo_copied_ip".into(), json!(""));
        obj.insert("echo_copied_log".into(), json!(""));
        obj.insert("error".into(), Value::Null);
        obj.insert("show_error".into(), Value::Bool(false));
    }
    data
}

/// 仅投影运行态、统计与日志字段（用于后台节流推送与跨窗口同步，绝不覆盖用户未提交的表单草稿）。
pub fn project_live_patch(snap: &ManagerSnapshot) -> Value {
    let locale = Locale::detect();
    let running_count = usize::from(snap.http.running)
        + usize::from(snap.tftp.running)
        + usize::from(snap.echo.running);
    let summary_badge = locale
        .text(Key::SummaryRunningCount)
        .replace("{n}", &running_count.to_string());

    let http_curl_cmd = if snap.http.running && !snap.http.active_url.is_empty() {
        format!("curl -fsSLO {}<file>", snap.http.active_url)
    } else {
        String::new()
    };
    let http_stats = locale
        .text(Key::HttpStats)
        .replace("{req}", &snap.http.stats.requests.to_string())
        .replace("{bytes}", &format_bytes(snap.http.stats.bytes_sent));
    let http_log_caption = locale
        .text(Key::LogCountCaption)
        .replace("{n}", &snap.http.logs.len().to_string());

    let tftp_cmd = if snap.tftp.running && !snap.tftp.active_ip.is_empty() {
        let port = snap.tftp.bound.map(|b| b.port()).unwrap_or(69);
        if port == 69 {
            format!("tftp -i {} GET <file>", snap.tftp.active_ip)
        } else {
            format!("tftp {} {port} -c get <file>", snap.tftp.active_ip)
        }
    } else {
        String::new()
    };
    let tftp_stats = locale
        .text(Key::TftpStats)
        .replace("{rrq}", &snap.tftp.stats.rrq_count.to_string())
        .replace("{wrq}", &snap.tftp.stats.wrq_count.to_string())
        .replace("{tx}", &format_bytes(snap.tftp.stats.bytes_tx))
        .replace("{rx}", &format_bytes(snap.tftp.stats.bytes_rx));
    let tftp_log_caption = locale
        .text(Key::LogCountCaption)
        .replace("{n}", &snap.tftp.logs.len().to_string());

    let echo_mode_badge = match (snap.echo.protocol, snap.echo.echo_back) {
        (EchoProtocol::Tcp, true) => locale.text(Key::EchoModeTcpEcho),
        (EchoProtocol::Tcp, false) => locale.text(Key::EchoModeTcpSink),
        (EchoProtocol::Udp, true) => locale.text(Key::EchoModeUdpEcho),
        (EchoProtocol::Udp, false) => locale.text(Key::EchoModeUdpSink),
    };
    let echo_cmd = if snap.echo.running && !snap.echo.active_ip.is_empty() {
        let port = snap.echo.bound.map(|b| b.port()).unwrap_or(0);
        match snap.echo.protocol {
            EchoProtocol::Tcp => format!("nc {} {port}", snap.echo.active_ip),
            EchoProtocol::Udp => format!("nc -u {} {port}", snap.echo.active_ip),
        }
    } else {
        String::new()
    };
    let echo_stats = locale
        .text(Key::EchoStats)
        .replace("{packets}", &snap.echo.stats.packets.to_string())
        .replace("{rx}", &format_bytes(snap.echo.stats.bytes_rx))
        .replace("{tx}", &format_bytes(snap.echo.stats.bytes_tx));
    let echo_log_caption = locale
        .text(Key::LogCountCaption)
        .replace("{n}", &snap.echo.logs.len().to_string());

    json!({
        "any_running": running_count > 0,
        "none_running": running_count == 0,
        "summary_badge": summary_badge,

        "http_running": snap.http.running,
        "http_stopped": !snap.http.running,
        "http_busy": false,
        "http_shared_root": snap.http.shared_root,
        "http_url_items": snap.http.url_items,
        "http_active_ip": snap.http.active_ip,
        "httpQr": snap.http.qr_matrix,
        "http_has_qr": !snap.http.qr_matrix.is_empty(),
        "http_curl_cmd": http_curl_cmd,
        "http_stats": http_stats,
        "http_logs": snap.http.logs,
        "http_has_logs": !snap.http.logs.is_empty(),
        "http_log_caption": http_log_caption,

        "tftp_running": snap.tftp.running,
        "tftp_stopped": !snap.tftp.running,
        "tftp_running_ro": snap.tftp.running && !snap.tftp.allow_write,
        "tftp_running_rw": snap.tftp.running && snap.tftp.allow_write,
        "tftp_busy": false,
        "tftp_shared_root": snap.tftp.shared_root,
        "tftp_endpoint_items": snap.tftp.endpoint_items,
        "tftp_active_ip": snap.tftp.active_ip,
        "tftp_cmd": tftp_cmd,
        "tftp_stats": tftp_stats,
        "tftp_logs": snap.tftp.logs,
        "tftp_has_logs": !snap.tftp.logs.is_empty(),
        "tftp_log_caption": tftp_log_caption,

        "echo_running": snap.echo.running,
        "echo_stopped": !snap.echo.running,
        "echo_busy": false,
        "echo_mode_badge": echo_mode_badge,
        "echo_endpoint_items": snap.echo.endpoint_items,
        "echo_active_ip": snap.echo.active_ip,
        "echo_cmd": echo_cmd,
        "echo_stats": echo_stats,
        "echo_logs": snap.echo.logs,
        "echo_has_logs": !snap.echo.logs.is_empty(),
        "echo_log_caption": echo_log_caption,
    })
}

/// 生成供 MCP `list_services` 返回的结构化服务状态摘要。
pub fn project_mcp_services(snap: &ManagerSnapshot) -> Value {
    json!({
        "http": {
            "running": snap.http.running,
            "bound": snap.http.bound.map(|b| b.to_string()),
            "root_dir": if snap.http.running { Some(&snap.http.shared_root) } else { None },
            "directory_listing": snap.http.directory_listing,
            "urls": snap.http.url_items.iter().map(|i| &i.url).collect::<Vec<_>>(),
            "stats": {
                "requests": snap.http.stats.requests,
                "bytes_sent": snap.http.stats.bytes_sent,
            }
        },
        "tftp": {
            "running": snap.tftp.running,
            "bound": snap.tftp.bound.map(|b| b.to_string()),
            "root_dir": if snap.tftp.running { Some(&snap.tftp.shared_root) } else { None },
            "allow_write": snap.tftp.allow_write,
            "endpoints": snap.tftp.endpoint_items.iter().map(|i| &i.endpoint).collect::<Vec<_>>(),
            "stats": {
                "rrq_count": snap.tftp.stats.rrq_count,
                "wrq_count": snap.tftp.stats.wrq_count,
                "bytes_tx": snap.tftp.stats.bytes_tx,
                "bytes_rx": snap.tftp.stats.bytes_rx,
            }
        },
        "echo": {
            "running": snap.echo.running,
            "bound": snap.echo.bound.map(|b| b.to_string()),
            "protocol": snap.echo.protocol.as_str(),
            "echo_back": snap.echo.echo_back,
            "endpoints": snap.echo.endpoint_items.iter().map(|i| &i.endpoint).collect::<Vec<_>>(),
            "stats": {
                "packets": snap.echo.stats.packets,
                "bytes_rx": snap.echo.stats.bytes_rx,
                "bytes_tx": snap.echo.stats.bytes_tx,
            }
        }
    })
}
