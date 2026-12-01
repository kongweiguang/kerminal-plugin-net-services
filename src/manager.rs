//! 统一网络服务管理器：Sidecar 单一状态源与生命周期协调器。
//! @author kongweiguang
//!
//! 同时管理 HTTP 直链、FTP 文件服务、TFTP 固件服务、Webhook 抓包、内网测速五项独立服务
//! 的草稿配置、运行句柄、展示地址、活动日志/请求仓库与优雅回收。UI 面板与 MCP 工具共享
//! 同一实例，关闭面板不会中断任何已启动的服务。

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
    config::{
        DEFAULT_FTP_PORT_TEXT, DEFAULT_FTP_USERNAME, DEFAULT_TFTP_PORT_TEXT,
        DEFAULT_WEBHOOK_STATUS_CODE, MAX_WEBHOOK_REQUESTS, SHUTDOWN_DRAIN_TIMEOUT,
    },
    error::{AppError, AppResult, ErrorKind},
    ftp_service::{FtpConfig, FtpStatsSnapshot, RunningFtp},
    http_service::{HttpConfig, HttpStatsSnapshot, RunningHttp},
    l10n::{Key, Locale, format_bytes},
    logs::{ActivityLog, LogItem},
    net::{
        AddressOption, EndpointItem, HttpUrlItem, ListenAddress, build_address_options,
        build_endpoint_items, build_ftp_url_items, build_http_url_items, default_bind_ip,
        encode_qr_matrix, list_addresses, parse_port_str, validate_bind_ip,
    },
    sandbox::{default_root_dir, display_root_path},
    speedtest_service::{RunningSpeedtest, SpeedtestConfig, SpeedtestStatsSnapshot},
    tftp_service::{RunningTftp, TftpConfig, TftpStatsSnapshot},
    webhook_service::{
        CapturedWebhookRequest, RunningWebhook, WebhookConfig, WebhookStatsSnapshot, WebhookStore,
        parse_webhook_status_code, validate_webhook_status_code,
    },
};

/// 支持的五类本地网络服务标识。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceKind {
    Http,
    Ftp,
    Tftp,
    Webhook,
    Speedtest,
}

impl ServiceKind {
    /// 解析服务名。
    pub fn parse(raw: &str) -> AppResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "http" => Ok(Self::Http),
            "ftp" => Ok(Self::Ftp),
            "tftp" => Ok(Self::Tftp),
            "webhook" => Ok(Self::Webhook),
            "speedtest" => Ok(Self::Speedtest),
            _ => Err(AppError::new(ErrorKind::Input, Key::ErrorServiceInvalid)),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Ftp => "ftp",
            Self::Tftp => "tftp",
            Self::Webhook => "webhook",
            Self::Speedtest => "speedtest",
        }
    }
}

/// HTTP 启动参数。
#[derive(Clone, Debug)]
pub struct HttpStartInput {
    pub root_dir: Option<String>,
    pub bind_ip: Option<String>,
    pub port: Option<u16>,
    pub directory_listing: Option<bool>,
}

/// FTP 启动参数（密码不进入持久化草稿，仅在本次启动传递）。
#[derive(Clone, Debug)]
pub struct FtpStartInput {
    pub root_dir: Option<String>,
    pub bind_ip: Option<String>,
    pub port: Option<u16>,
    pub allow_write: Option<bool>,
    pub anonymous: Option<bool>,
    pub username: Option<String>,
    pub password: Option<String>,
}

/// TFTP 启动参数。
#[derive(Clone, Debug)]
pub struct TftpStartInput {
    pub root_dir: Option<String>,
    pub bind_ip: Option<String>,
    pub port: Option<u16>,
    pub allow_write: Option<bool>,
}

/// Webhook 启动参数。
#[derive(Clone, Debug)]
pub struct WebhookStartInput {
    pub bind_ip: Option<String>,
    pub port: Option<u16>,
    pub status_code: Option<u16>,
}

/// 内网测速启动参数。
#[derive(Clone, Debug)]
pub struct SpeedtestStartInput {
    pub bind_ip: Option<String>,
    pub port: Option<u16>,
}

/// 可持久化到宿主视图状态的非敏感草稿配置（绝不含任何口令或密钥）。
#[derive(Clone, Debug, Serialize)]
pub struct DraftSnapshot {
    pub http_root_dir: String,
    pub http_bind_ip: String,
    pub http_port: String,
    pub http_directory_listing: bool,
    pub ftp_root_dir: String,
    pub ftp_bind_ip: String,
    pub ftp_port: String,
    pub ftp_allow_write: bool,
    pub ftp_anonymous: bool,
    pub ftp_username: String,
    pub tftp_root_dir: String,
    pub tftp_bind_ip: String,
    pub tftp_port: String,
    pub tftp_allow_write: bool,
    pub webhook_bind_ip: String,
    pub webhook_port: String,
    pub webhook_status_code: String,
    pub speedtest_bind_ip: String,
    pub speedtest_port: String,
}

/// 面向 UI 与 MCP 的全量只读快照。
#[derive(Clone, Debug)]
pub struct ManagerSnapshot {
    pub bind_ip_options: Vec<AddressOption>,
    pub drafts: DraftSnapshot,
    pub http: HttpSnapshot,
    pub ftp: FtpSnapshot,
    pub tftp: TftpSnapshot,
    pub webhook: WebhookSnapshot,
    pub speedtest: SpeedtestSnapshot,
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
pub struct FtpSnapshot {
    pub running: bool,
    pub bound: Option<SocketAddr>,
    pub shared_root: String,
    pub allow_write: bool,
    pub anonymous: bool,
    pub username: String,
    pub password: String,
    pub url_items: Vec<HttpUrlItem>,
    pub active_ip: String,
    pub active_url: String,
    pub stats: FtpStatsSnapshot,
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
pub struct WebhookSnapshot {
    pub running: bool,
    pub bound: Option<SocketAddr>,
    pub status_code: u16,
    pub url_items: Vec<HttpUrlItem>,
    pub active_ip: String,
    pub active_url: String,
    pub stats: WebhookStatsSnapshot,
    pub requests: Vec<CapturedWebhookRequest>,
    pub selected: Option<CapturedWebhookRequest>,
}

#[derive(Clone, Debug)]
pub struct SpeedtestSnapshot {
    pub running: bool,
    pub bound: Option<SocketAddr>,
    pub url_items: Vec<HttpUrlItem>,
    pub active_ip: String,
    pub active_url: String,
    pub stats: SpeedtestStatsSnapshot,
    pub logs: Vec<LogItem>,
}

struct InnerState {
    addresses: Vec<ListenAddress>,
    drafts: DraftSnapshot,
    http: Option<HttpSlot>,
    ftp: Option<FtpSlot>,
    tftp: Option<TftpSlot>,
    webhook: Option<WebhookSlot>,
    speedtest: Option<SpeedtestSlot>,
}

struct HttpSlot {
    running: RunningHttp,
    url_items: Vec<HttpUrlItem>,
    active_ip: String,
    qr_matrix: String,
}

struct FtpSlot {
    running: RunningFtp,
    url_items: Vec<HttpUrlItem>,
    active_ip: String,
}

struct TftpSlot {
    running: RunningTftp,
    endpoint_items: Vec<EndpointItem>,
    active_ip: String,
}

struct WebhookSlot {
    running: RunningWebhook,
    url_items: Vec<HttpUrlItem>,
    active_ip: String,
}

struct SpeedtestSlot {
    running: RunningSpeedtest,
    url_items: Vec<HttpUrlItem>,
    active_ip: String,
}

/// 管理五项服务的协调器；各服务生命周期操作使用独立异步互斥门，互不阻塞。
pub struct ServiceManager {
    state: Mutex<InnerState>,
    http_logs: Arc<Mutex<ActivityLog>>,
    ftp_logs: Arc<Mutex<ActivityLog>>,
    tftp_logs: Arc<Mutex<ActivityLog>>,
    webhook_store: Arc<Mutex<WebhookStore>>,
    speedtest_logs: Arc<Mutex<ActivityLog>>,
    http_op: tokio::sync::Mutex<()>,
    ftp_op: tokio::sync::Mutex<()>,
    tftp_op: tokio::sync::Mutex<()>,
    webhook_op: tokio::sync::Mutex<()>,
    speedtest_op: tokio::sync::Mutex<()>,
    change_tx: watch::Sender<u64>,
}

impl ServiceManager {
    /// 初始化管理器：采样本机网卡并自动预填系统 Downloads/主目录，确保打开面板即可一键启动。
    pub fn new() -> Arc<Self> {
        let addresses = list_addresses();
        let default_ip = default_bind_ip(&addresses);
        let default_dir = default_root_dir();
        let (change_tx, _rx) = watch::channel(0u64);
        Arc::new(Self {
            state: Mutex::new(InnerState {
                addresses,
                drafts: DraftSnapshot {
                    http_root_dir: default_dir.clone(),
                    http_bind_ip: default_ip.clone(),
                    http_port: "0".to_owned(),
                    http_directory_listing: true,
                    ftp_root_dir: default_dir.clone(),
                    ftp_bind_ip: default_ip.clone(),
                    ftp_port: DEFAULT_FTP_PORT_TEXT.to_owned(),
                    ftp_allow_write: false,
                    ftp_anonymous: true,
                    ftp_username: DEFAULT_FTP_USERNAME.to_owned(),
                    tftp_root_dir: default_dir,
                    tftp_bind_ip: default_ip.clone(),
                    tftp_port: DEFAULT_TFTP_PORT_TEXT.to_owned(),
                    tftp_allow_write: false,
                    webhook_bind_ip: default_ip.clone(),
                    webhook_port: "0".to_owned(),
                    webhook_status_code: DEFAULT_WEBHOOK_STATUS_CODE.to_string(),
                    speedtest_bind_ip: default_ip,
                    speedtest_port: "0".to_owned(),
                },
                http: None,
                ftp: None,
                tftp: None,
                webhook: None,
                speedtest: None,
            }),
            http_logs: Arc::new(Mutex::new(ActivityLog::default())),
            ftp_logs: Arc::new(Mutex::new(ActivityLog::default())),
            tftp_logs: Arc::new(Mutex::new(ActivityLog::default())),
            webhook_store: Arc::new(Mutex::new(WebhookStore::default())),
            speedtest_logs: Arc::new(Mutex::new(ActivityLog::default())),
            http_op: tokio::sync::Mutex::new(()),
            ftp_op: tokio::sync::Mutex::new(()),
            tftp_op: tokio::sync::Mutex::new(()),
            webhook_op: tokio::sync::Mutex::new(()),
            speedtest_op: tokio::sync::Mutex::new(()),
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

    /// 使用给定网卡列表刷新内部地址候选，同时为未运行且目录为空的草稿自动补齐默认目录。
    pub fn refresh_addresses_with(&self, addresses: Vec<ListenAddress>) {
        let Ok(mut inner) = self.state.lock() else {
            return;
        };
        let fallback = default_bind_ip(&addresses);
        if inner.http.is_none() && is_stale_draft_bind_ip(&inner.drafts.http_bind_ip, &addresses) {
            inner.drafts.http_bind_ip = fallback.clone();
        }
        if inner.ftp.is_none() && is_stale_draft_bind_ip(&inner.drafts.ftp_bind_ip, &addresses) {
            inner.drafts.ftp_bind_ip = fallback.clone();
        }
        if inner.tftp.is_none() && is_stale_draft_bind_ip(&inner.drafts.tftp_bind_ip, &addresses) {
            inner.drafts.tftp_bind_ip = fallback.clone();
        }
        if inner.webhook.is_none()
            && is_stale_draft_bind_ip(&inner.drafts.webhook_bind_ip, &addresses)
        {
            inner.drafts.webhook_bind_ip = fallback.clone();
        }
        if inner.speedtest.is_none()
            && is_stale_draft_bind_ip(&inner.drafts.speedtest_bind_ip, &addresses)
        {
            inner.drafts.speedtest_bind_ip = fallback;
        }
        inner.addresses = addresses;
        ensure_default_root_dirs(&mut inner);
    }

    /// 从宿主保存的视图状态恢复非敏感草稿；仅当对应服务未运行时覆盖，目录为空则自动预填默认目录。
    pub fn restore_drafts(&self, saved: &Value) {
        let Ok(mut inner) = self.state.lock() else {
            return;
        };
        let addresses = inner.addresses.clone();
        if inner.http.is_none() {
            if let Some(v) = saved.get("http_root_dir").and_then(Value::as_str)
                && !v.trim().is_empty()
            {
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
        if inner.ftp.is_none() {
            if let Some(v) = saved.get("ftp_root_dir").and_then(Value::as_str)
                && !v.trim().is_empty()
            {
                inner.drafts.ftp_root_dir = v.to_owned();
            }
            if let Some(v) = saved.get("ftp_bind_ip").and_then(Value::as_str)
                && validate_bind_ip(v, &addresses).is_ok()
            {
                inner.drafts.ftp_bind_ip = v.trim().to_owned();
            }
            if let Some(v) = saved.get("ftp_port").and_then(Value::as_str)
                && parse_port_str(v).is_ok()
            {
                inner.drafts.ftp_port = v.trim().to_owned();
            }
            if let Some(v) = saved.get("ftp_allow_write").and_then(Value::as_bool) {
                inner.drafts.ftp_allow_write = v;
            }
            if let Some(v) = saved.get("ftp_anonymous").and_then(Value::as_bool) {
                inner.drafts.ftp_anonymous = v;
            }
            if let Some(v) = saved.get("ftp_username").and_then(Value::as_str)
                && !v.trim().is_empty()
            {
                inner.drafts.ftp_username = v.trim().to_owned();
            }
        }
        if inner.tftp.is_none() {
            if let Some(v) = saved.get("tftp_root_dir").and_then(Value::as_str)
                && !v.trim().is_empty()
            {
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
        if inner.webhook.is_none() {
            if let Some(v) = saved.get("webhook_bind_ip").and_then(Value::as_str)
                && validate_bind_ip(v, &addresses).is_ok()
            {
                inner.drafts.webhook_bind_ip = v.trim().to_owned();
            }
            if let Some(v) = saved.get("webhook_port").and_then(Value::as_str)
                && parse_port_str(v).is_ok()
            {
                inner.drafts.webhook_port = v.trim().to_owned();
            }
            if let Some(v) = saved.get("webhook_status_code").and_then(Value::as_str)
                && let Ok(code) = parse_webhook_status_code(v)
            {
                inner.drafts.webhook_status_code = code.to_string();
            }
        }
        if inner.speedtest.is_none() {
            if let Some(v) = saved.get("speedtest_bind_ip").and_then(Value::as_str)
                && validate_bind_ip(v, &addresses).is_ok()
            {
                inner.drafts.speedtest_bind_ip = v.trim().to_owned();
            }
            if let Some(v) = saved.get("speedtest_port").and_then(Value::as_str)
                && parse_port_str(v).is_ok()
            {
                inner.drafts.speedtest_port = v.trim().to_owned();
            }
        }
        ensure_default_root_dirs(&mut inner);
    }

    /// 启动只读直链 HTTP 服务。
    pub async fn start_http(&self, input: HttpStartInput) -> AppResult<HttpSnapshot> {
        let _guard = self
            .http_op
            .try_lock()
            .map_err(|_| AppError::new(ErrorKind::Busy, Key::ErrorBusy))?;

        let addresses = list_addresses();
        let (root_dir, bind_ip_str, port, directory_listing) = {
            let mut inner = self
                .state
                .lock()
                .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
            inner.addresses = addresses.clone();
            if inner.http.is_some() {
                return Err(AppError::new(ErrorKind::Busy, Key::ErrorAlreadyRunning));
            }
            let root_dir = match input.root_dir {
                Some(path) => path,
                None => inner.drafts.http_root_dir.clone(),
            };
            if root_dir.is_empty() {
                return Err(AppError::new(ErrorKind::Input, Key::ErrorRootMissing));
            }
            inner.drafts.http_root_dir = root_dir.clone();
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
            (root_dir, bind_str, port, dir_listing)
        };

        let bind_ip = validate_bind_ip(&bind_ip_str, &addresses)?;
        let running = RunningHttp::start(
            HttpConfig {
                root_dir: PathBuf::from(&root_dir),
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

    /// 启动 RFC 959 FTP 文件服务。
    pub async fn start_ftp(&self, input: FtpStartInput) -> AppResult<FtpSnapshot> {
        let _guard = self
            .ftp_op
            .try_lock()
            .map_err(|_| AppError::new(ErrorKind::Busy, Key::ErrorBusy))?;

        let addresses = list_addresses();
        let (root_dir, bind_ip_str, port, allow_write, anonymous, username, password) = {
            let mut inner = self
                .state
                .lock()
                .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
            inner.addresses = addresses.clone();
            if inner.ftp.is_some() {
                return Err(AppError::new(ErrorKind::Busy, Key::ErrorAlreadyRunning));
            }
            let root_dir = match input.root_dir {
                Some(path) => path,
                None => inner.drafts.ftp_root_dir.clone(),
            };
            if root_dir.is_empty() {
                return Err(AppError::new(ErrorKind::Input, Key::ErrorRootMissing));
            }
            inner.drafts.ftp_root_dir = root_dir.clone();
            let bind_str = input
                .bind_ip
                .unwrap_or_else(|| inner.drafts.ftp_bind_ip.clone());
            let port = match input.port {
                Some(p) => p,
                None => parse_port_str(&inner.drafts.ftp_port)?,
            };
            let allow_write = input.allow_write.unwrap_or(inner.drafts.ftp_allow_write);
            let anonymous = input.anonymous.unwrap_or(inner.drafts.ftp_anonymous);
            let username = input
                .username
                .map(|u| u.trim().to_owned())
                .filter(|u| !u.is_empty())
                .unwrap_or_else(|| {
                    if inner.drafts.ftp_username.trim().is_empty() {
                        DEFAULT_FTP_USERNAME.to_owned()
                    } else {
                        inner.drafts.ftp_username.clone()
                    }
                });
            let password = input.password.unwrap_or_default();
            inner.drafts.ftp_bind_ip = bind_str.trim().to_owned();
            inner.drafts.ftp_port = port.to_string();
            inner.drafts.ftp_allow_write = allow_write;
            inner.drafts.ftp_anonymous = anonymous;
            inner.drafts.ftp_username = username.clone();
            (
                root_dir,
                bind_str,
                port,
                allow_write,
                anonymous,
                username,
                password,
            )
        };

        let bind_ip = validate_bind_ip(&bind_ip_str, &addresses)?;
        let running = RunningFtp::start(
            FtpConfig {
                root_dir: PathBuf::from(&root_dir),
                bind_ip,
                port,
                allow_write,
                anonymous,
                username,
                password,
            },
            Arc::clone(&self.ftp_logs),
            self.change_tx.clone(),
        )
        .await?;

        let url_items = build_ftp_url_items(running.bound, &addresses);
        let active_ip = url_items.first().map(|i| i.ip.clone()).unwrap_or_default();

        {
            let mut inner = self
                .state
                .lock()
                .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
            inner.ftp = Some(FtpSlot {
                running,
                url_items,
                active_ip,
            });
        }
        self.notify_change();
        Ok(self.snapshot()?.ftp)
    }

    /// 停止 FTP 服务并回收监听与在途上传临时文件。
    pub async fn stop_ftp(&self) -> AppResult<bool> {
        let _guard = self
            .ftp_op
            .try_lock()
            .map_err(|_| AppError::new(ErrorKind::Busy, Key::ErrorBusy))?;
        self.stop_ftp_locked(SHUTDOWN_DRAIN_TIMEOUT).await
    }

    async fn stop_ftp_locked(&self, timeout: Duration) -> AppResult<bool> {
        let taken = {
            let mut inner = self
                .state
                .lock()
                .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
            inner.ftp.take()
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
        let (root_dir, bind_ip_str, port, allow_write) = {
            let mut inner = self
                .state
                .lock()
                .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
            inner.addresses = addresses.clone();
            if inner.tftp.is_some() {
                return Err(AppError::new(ErrorKind::Busy, Key::ErrorAlreadyRunning));
            }
            let root_dir = match input.root_dir {
                Some(path) => path,
                None => inner.drafts.tftp_root_dir.clone(),
            };
            if root_dir.is_empty() {
                return Err(AppError::new(ErrorKind::Input, Key::ErrorRootMissing));
            }
            inner.drafts.tftp_root_dir = root_dir.clone();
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
            (root_dir, bind_str, port, allow_write)
        };

        let bind_ip = validate_bind_ip(&bind_ip_str, &addresses)?;
        let running = RunningTftp::start(
            TftpConfig {
                root_dir: PathBuf::from(&root_dir),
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

    /// 启动本地 Webhook 抓包服务。
    pub async fn start_webhook(&self, input: WebhookStartInput) -> AppResult<WebhookSnapshot> {
        let _guard = self
            .webhook_op
            .try_lock()
            .map_err(|_| AppError::new(ErrorKind::Busy, Key::ErrorBusy))?;

        let addresses = list_addresses();
        let (bind_ip_str, port, status_code) = {
            let mut inner = self
                .state
                .lock()
                .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
            inner.addresses = addresses.clone();
            if inner.webhook.is_some() {
                return Err(AppError::new(ErrorKind::Busy, Key::ErrorAlreadyRunning));
            }
            let bind_str = input
                .bind_ip
                .unwrap_or_else(|| inner.drafts.webhook_bind_ip.clone());
            let port = match input.port {
                Some(p) => p,
                None => parse_port_str(&inner.drafts.webhook_port)?,
            };
            let status_code = match input.status_code {
                Some(code) => validate_webhook_status_code(code)?,
                None => parse_webhook_status_code(&inner.drafts.webhook_status_code)?,
            };
            inner.drafts.webhook_bind_ip = bind_str.trim().to_owned();
            inner.drafts.webhook_port = port.to_string();
            inner.drafts.webhook_status_code = status_code.to_string();
            (bind_str, port, status_code)
        };

        let bind_ip = validate_bind_ip(&bind_ip_str, &addresses)?;
        let running = RunningWebhook::start(
            WebhookConfig {
                bind_ip,
                port,
                status_code,
            },
            Arc::clone(&self.webhook_store),
            self.change_tx.clone(),
        )
        .await?;

        let url_items = build_http_url_items(running.bound, &addresses);
        let active_ip = url_items.first().map(|i| i.ip.clone()).unwrap_or_default();

        {
            let mut inner = self
                .state
                .lock()
                .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
            inner.webhook = Some(WebhookSlot {
                running,
                url_items,
                active_ip,
            });
        }
        self.notify_change();
        Ok(self.snapshot()?.webhook)
    }

    /// 停止 Webhook 抓包服务。
    pub async fn stop_webhook(&self) -> AppResult<bool> {
        let _guard = self
            .webhook_op
            .try_lock()
            .map_err(|_| AppError::new(ErrorKind::Busy, Key::ErrorBusy))?;
        self.stop_webhook_locked(SHUTDOWN_DRAIN_TIMEOUT).await
    }

    async fn stop_webhook_locked(&self, timeout: Duration) -> AppResult<bool> {
        let taken = {
            let mut inner = self
                .state
                .lock()
                .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
            inner.webhook.take()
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

    /// 启动流式内网测速服务。
    pub async fn start_speedtest(
        &self,
        input: SpeedtestStartInput,
    ) -> AppResult<SpeedtestSnapshot> {
        let _guard = self
            .speedtest_op
            .try_lock()
            .map_err(|_| AppError::new(ErrorKind::Busy, Key::ErrorBusy))?;

        let addresses = list_addresses();
        let (bind_ip_str, port) = {
            let mut inner = self
                .state
                .lock()
                .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
            inner.addresses = addresses.clone();
            if inner.speedtest.is_some() {
                return Err(AppError::new(ErrorKind::Busy, Key::ErrorAlreadyRunning));
            }
            let bind_str = input
                .bind_ip
                .unwrap_or_else(|| inner.drafts.speedtest_bind_ip.clone());
            let port = match input.port {
                Some(p) => p,
                None => parse_port_str(&inner.drafts.speedtest_port)?,
            };
            inner.drafts.speedtest_bind_ip = bind_str.trim().to_owned();
            inner.drafts.speedtest_port = port.to_string();
            (bind_str, port)
        };

        let bind_ip = validate_bind_ip(&bind_ip_str, &addresses)?;
        let running = RunningSpeedtest::start(
            SpeedtestConfig { bind_ip, port },
            Arc::clone(&self.speedtest_logs),
            self.change_tx.clone(),
        )
        .await?;

        let url_items = build_http_url_items(running.bound, &addresses);
        let active_ip = url_items.first().map(|i| i.ip.clone()).unwrap_or_default();

        {
            let mut inner = self
                .state
                .lock()
                .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
            inner.speedtest = Some(SpeedtestSlot {
                running,
                url_items,
                active_ip,
            });
        }
        self.notify_change();
        Ok(self.snapshot()?.speedtest)
    }

    /// 停止内网测速服务。
    pub async fn stop_speedtest(&self) -> AppResult<bool> {
        let _guard = self
            .speedtest_op
            .try_lock()
            .map_err(|_| AppError::new(ErrorKind::Busy, Key::ErrorBusy))?;
        self.stop_speedtest_locked(SHUTDOWN_DRAIN_TIMEOUT).await
    }

    async fn stop_speedtest_locked(&self, timeout: Duration) -> AppResult<bool> {
        let taken = {
            let mut inner = self
                .state
                .lock()
                .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
            inner.speedtest.take()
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

    /// 并发停止全部运行中的服务（用于顶部「全部停止」按钮与 MCP `stop_service(all)`）。
    pub async fn stop_all(&self) -> AppResult<bool> {
        let deadline = tokio::time::Instant::now() + SHUTDOWN_DRAIN_TIMEOUT;
        let stop_http = async {
            let _guard = self.http_op.lock().await;
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            self.stop_http_locked(rem).await
        };
        let stop_ftp = async {
            let _guard = self.ftp_op.lock().await;
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            self.stop_ftp_locked(rem).await
        };
        let stop_tftp = async {
            let _guard = self.tftp_op.lock().await;
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            self.stop_tftp_locked(rem).await
        };
        let stop_webhook = async {
            let _guard = self.webhook_op.lock().await;
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            self.stop_webhook_locked(rem).await
        };
        let stop_speedtest = async {
            let _guard = self.speedtest_op.lock().await;
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            self.stop_speedtest_locked(rem).await
        };
        let (h, f, t, w, s) =
            tokio::join!(stop_http, stop_ftp, stop_tftp, stop_webhook, stop_speedtest);
        Ok(h? || f? || t? || w? || s?)
    }

    /// 进程退出回收入口：在共享 3 秒有界截止时间内并发停止全部运行中的服务。
    pub async fn shutdown_all(&self) -> bool {
        self.stop_all().await.is_ok()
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
            ServiceKind::Ftp => {
                let slot = inner
                    .ftp
                    .as_mut()
                    .ok_or_else(|| AppError::new(ErrorKind::NotRunning, Key::ErrorNotRunning))?;
                let found = slot
                    .url_items
                    .iter()
                    .find(|item| item.ip == ip)
                    .ok_or_else(|| AppError::new(ErrorKind::Input, Key::ErrorAddressInvalid))?;
                slot.active_ip = found.ip.clone();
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
            ServiceKind::Webhook => {
                let slot = inner
                    .webhook
                    .as_mut()
                    .ok_or_else(|| AppError::new(ErrorKind::NotRunning, Key::ErrorNotRunning))?;
                let found = slot
                    .url_items
                    .iter()
                    .find(|item| item.ip == ip)
                    .ok_or_else(|| AppError::new(ErrorKind::Input, Key::ErrorAddressInvalid))?;
                slot.active_ip = found.ip.clone();
            }
            ServiceKind::Speedtest => {
                let slot = inner
                    .speedtest
                    .as_mut()
                    .ok_or_else(|| AppError::new(ErrorKind::NotRunning, Key::ErrorNotRunning))?;
                let found = slot
                    .url_items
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
            ServiceKind::Ftp => {
                let slot = inner
                    .ftp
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
            ServiceKind::Webhook => {
                let slot = inner
                    .webhook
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
            ServiceKind::Speedtest => {
                let slot = inner
                    .speedtest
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
        }
    }

    /// 查找指定服务的单条日志可复制文本。
    pub fn copyable_log(&self, kind: ServiceKind, id: &str) -> Option<String> {
        match kind {
            ServiceKind::Http => self
                .http_logs
                .lock()
                .ok()
                .and_then(|log| log.find_copy_text(id)),
            ServiceKind::Ftp => self
                .ftp_logs
                .lock()
                .ok()
                .and_then(|log| log.find_copy_text(id)),
            ServiceKind::Tftp => self
                .tftp_logs
                .lock()
                .ok()
                .and_then(|log| log.find_copy_text(id)),
            ServiceKind::Webhook => self
                .webhook_store
                .lock()
                .ok()
                .and_then(|store| store.find(id).map(|req| req.copy_summary())),
            ServiceKind::Speedtest => self
                .speedtest_logs
                .lock()
                .ok()
                .and_then(|log| log.find_copy_text(id)),
        }
    }

    /// 清空指定服务的活动日志（Webhook 会同步清空抓包列表与当前选中详情）。
    pub fn clear_logs(&self, kind: ServiceKind) {
        match kind {
            ServiceKind::Http => {
                if let Ok(mut log) = self.http_logs.lock() {
                    log.clear();
                }
            }
            ServiceKind::Ftp => {
                if let Ok(mut log) = self.ftp_logs.lock() {
                    log.clear();
                }
            }
            ServiceKind::Tftp => {
                if let Ok(mut log) = self.tftp_logs.lock() {
                    log.clear();
                }
            }
            ServiceKind::Webhook => {
                if let Ok(mut store) = self.webhook_store.lock() {
                    store.clear();
                }
            }
            ServiceKind::Speedtest => {
                if let Ok(mut log) = self.speedtest_logs.lock() {
                    log.clear();
                }
            }
        }
        self.notify_change();
    }

    /// 选中一条已捕获的 Webhook 请求，在面板详情卡片中展示 Headers 与 Body。
    pub fn select_webhook_request(&self, id: &str) -> AppResult<()> {
        let mut store = self
            .webhook_store
            .lock()
            .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
        if store.select(id) {
            Ok(())
        } else {
            Err(AppError::new(ErrorKind::Input, Key::ErrorInternal))
        }
    }

    /// 获取当前选中 Webhook 请求的 Body 预览文本，用于一键复制。
    pub fn selected_webhook_body(&self) -> AppResult<String> {
        let store = self
            .webhook_store
            .lock()
            .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
        let req = store
            .selected()
            .ok_or_else(|| AppError::new(ErrorKind::Input, Key::ErrorInternal))?;
        Ok(req.body_preview)
    }

    /// 导出最近捕获的 Webhook 请求列表（供 MCP `list_webhook_requests` 调用）。
    pub fn list_webhook_requests(&self, limit: usize) -> AppResult<Vec<CapturedWebhookRequest>> {
        let store = self
            .webhook_store
            .lock()
            .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
        Ok(store.snapshot(limit.clamp(1, MAX_WEBHOOK_REQUESTS)))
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
        let ftp_logs = self
            .ftp_logs
            .lock()
            .map(|l| l.snapshot())
            .unwrap_or_default();
        let tftp_logs = self
            .tftp_logs
            .lock()
            .map(|l| l.snapshot())
            .unwrap_or_default();
        let (webhook_requests, webhook_selected) = self
            .webhook_store
            .lock()
            .map(|s| (s.snapshot(MAX_WEBHOOK_REQUESTS), s.selected()))
            .unwrap_or_default();
        let speedtest_logs = self
            .speedtest_logs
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

        let ftp = match &inner.ftp {
            Some(slot) => {
                let active_url = slot
                    .url_items
                    .iter()
                    .find(|i| i.ip == slot.active_ip)
                    .map(|i| i.url.clone())
                    .unwrap_or_default();
                FtpSnapshot {
                    running: true,
                    bound: Some(slot.running.bound),
                    shared_root: display_root_path(&slot.running.canonical_root),
                    allow_write: slot.running.allow_write,
                    anonymous: slot.running.anonymous,
                    username: slot.running.username.clone(),
                    password: slot.running.password.clone(),
                    url_items: slot.url_items.clone(),
                    active_ip: slot.active_ip.clone(),
                    active_url,
                    stats: slot.running.stats(),
                    logs: ftp_logs,
                }
            }
            None => FtpSnapshot {
                running: false,
                bound: None,
                shared_root: String::new(),
                allow_write: inner.drafts.ftp_allow_write,
                anonymous: inner.drafts.ftp_anonymous,
                username: inner.drafts.ftp_username.clone(),
                password: String::new(),
                url_items: Vec::new(),
                active_ip: String::new(),
                active_url: String::new(),
                stats: FtpStatsSnapshot::default(),
                logs: ftp_logs,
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

        let webhook = match &inner.webhook {
            Some(slot) => {
                let active_url = slot
                    .url_items
                    .iter()
                    .find(|i| i.ip == slot.active_ip)
                    .map(|i| i.url.clone())
                    .unwrap_or_default();
                WebhookSnapshot {
                    running: true,
                    bound: Some(slot.running.bound),
                    status_code: slot.running.status_code,
                    url_items: slot.url_items.clone(),
                    active_ip: slot.active_ip.clone(),
                    active_url,
                    stats: slot.running.stats(),
                    requests: webhook_requests,
                    selected: webhook_selected,
                }
            }
            None => WebhookSnapshot {
                running: false,
                bound: None,
                status_code: parse_webhook_status_code(&inner.drafts.webhook_status_code)
                    .unwrap_or(DEFAULT_WEBHOOK_STATUS_CODE),
                url_items: Vec::new(),
                active_ip: String::new(),
                active_url: String::new(),
                stats: WebhookStatsSnapshot::default(),
                requests: webhook_requests,
                selected: webhook_selected,
            },
        };

        let speedtest = match &inner.speedtest {
            Some(slot) => {
                let active_url = slot
                    .url_items
                    .iter()
                    .find(|i| i.ip == slot.active_ip)
                    .map(|i| i.url.clone())
                    .unwrap_or_default();
                SpeedtestSnapshot {
                    running: true,
                    bound: Some(slot.running.bound),
                    url_items: slot.url_items.clone(),
                    active_ip: slot.active_ip.clone(),
                    active_url,
                    stats: slot.running.stats(),
                    logs: speedtest_logs,
                }
            }
            None => SpeedtestSnapshot {
                running: false,
                bound: None,
                url_items: Vec::new(),
                active_ip: String::new(),
                active_url: String::new(),
                stats: SpeedtestStatsSnapshot::default(),
                logs: speedtest_logs,
            },
        };

        Ok(ManagerSnapshot {
            bind_ip_options: build_address_options(&inner.addresses),
            drafts: inner.drafts.clone(),
            http,
            ftp,
            tftp,
            webhook,
            speedtest,
        })
    }
}

/// 为未运行且目录草稿为空的 HTTP / FTP / TFTP 补填系统默认根目录（Downloads 或主目录）。
fn ensure_default_root_dirs(inner: &mut InnerState) {
    let needs_default = (inner.http.is_none() && inner.drafts.http_root_dir.trim().is_empty())
        || (inner.ftp.is_none() && inner.drafts.ftp_root_dir.trim().is_empty())
        || (inner.tftp.is_none() && inner.drafts.tftp_root_dir.trim().is_empty());
    if !needs_default {
        return;
    }
    let default_dir = default_root_dir();
    if default_dir.is_empty() {
        return;
    }
    if inner.http.is_none() && inner.drafts.http_root_dir.trim().is_empty() {
        inner.drafts.http_root_dir = default_dir.clone();
    }
    if inner.ftp.is_none() && inner.drafts.ftp_root_dir.trim().is_empty() {
        inner.drafts.ftp_root_dir = default_dir.clone();
    }
    if inner.tftp.is_none() && inner.drafts.tftp_root_dir.trim().is_empty() {
        inner.drafts.tftp_root_dir = default_dir;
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
    let locale = Locale::detect();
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
        obj.insert("ftp_root_dir".into(), json!(snap.drafts.ftp_root_dir));
        obj.insert("ftp_bind_ip".into(), json!(snap.drafts.ftp_bind_ip));
        obj.insert("ftp_port".into(), json!(snap.drafts.ftp_port));
        obj.insert("ftp_allow_write".into(), json!(snap.drafts.ftp_allow_write));
        obj.insert("ftp_anonymous".into(), json!(snap.drafts.ftp_anonymous));
        obj.insert("ftp_username".into(), json!(snap.drafts.ftp_username));
        obj.insert("ftp_password".into(), json!(""));
        obj.insert("tftp_root_dir".into(), json!(snap.drafts.tftp_root_dir));
        obj.insert("tftp_bind_ip".into(), json!(snap.drafts.tftp_bind_ip));
        obj.insert("tftp_port".into(), json!(snap.drafts.tftp_port));
        obj.insert(
            "tftp_allow_write".into(),
            json!(snap.drafts.tftp_allow_write),
        );
        obj.insert("webhook_bind_ip".into(), json!(snap.drafts.webhook_bind_ip));
        obj.insert("webhook_port".into(), json!(snap.drafts.webhook_port));
        obj.insert(
            "webhook_status_code".into(),
            json!(snap.drafts.webhook_status_code),
        );
        obj.insert(
            "speedtest_bind_ip".into(),
            json!(snap.drafts.speedtest_bind_ip),
        );
        obj.insert("speedtest_port".into(), json!(snap.drafts.speedtest_port));
        obj.insert("http_copied_ip".into(), json!(""));
        obj.insert("http_copied_log".into(), json!(""));
        obj.insert("ftp_copied_ip".into(), json!(""));
        obj.insert("ftp_copied_log".into(), json!(""));
        obj.insert("tftp_copied_ip".into(), json!(""));
        obj.insert("tftp_copied_log".into(), json!(""));
        obj.insert("webhook_copied_ip".into(), json!(""));
        obj.insert("webhook_copied_req".into(), json!(""));
        obj.insert(
            "webhook_copy_body_label".into(),
            json!(locale.text(Key::WebhookCopyBody)),
        );
        obj.insert("speedtest_copied_ip".into(), json!(""));
        obj.insert("speedtest_copied_log".into(), json!(""));
        obj.insert("error".into(), Value::Null);
        obj.insert("show_error".into(), Value::Bool(false));
    }
    data
}

/// 仅投影运行态、总览徽章/入口、统计与日志字段（绝不覆盖用户未提交的表单草稿）。
pub fn project_live_patch(snap: &ManagerSnapshot) -> Value {
    let locale = Locale::detect();
    let running_count = usize::from(snap.http.running)
        + usize::from(snap.ftp.running)
        + usize::from(snap.tftp.running)
        + usize::from(snap.webhook.running)
        + usize::from(snap.speedtest.running);
    let summary_badge = locale
        .text(Key::SummaryRunningCount)
        .replace("{n}", &running_count.to_string());

    let http_port_badge = snap
        .http
        .bound
        .map(|b| format!(":{}", b.port()))
        .unwrap_or_default();
    let http_curl_cmd = if snap.http.running && !snap.http.active_url.is_empty() {
        format!("curl -fLO {}<file>", snap.http.active_url)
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

    let ftp_port_badge = snap
        .ftp
        .bound
        .map(|b| format!(":{}", b.port()))
        .unwrap_or_default();
    let ftp_credentials = if snap.ftp.running && !snap.ftp.anonymous {
        format!("{} / {}", snap.ftp.username, snap.ftp.password)
    } else {
        String::new()
    };
    let ftp_curl_cmd = if snap.ftp.running && !snap.ftp.active_url.is_empty() {
        if snap.ftp.anonymous {
            format!("curl {}", snap.ftp.active_url)
        } else {
            format!(
                "curl -u {}:{} {}",
                snap.ftp.username, snap.ftp.password, snap.ftp.active_url
            )
        }
    } else {
        String::new()
    };
    let ftp_stats = locale
        .text(Key::FtpStats)
        .replace("{retr}", &snap.ftp.stats.retr_count.to_string())
        .replace("{stor}", &snap.ftp.stats.stor_count.to_string())
        .replace("{tx}", &format_bytes(snap.ftp.stats.bytes_tx))
        .replace("{rx}", &format_bytes(snap.ftp.stats.bytes_rx));
    let ftp_log_caption = locale
        .text(Key::LogCountCaption)
        .replace("{n}", &snap.ftp.logs.len().to_string());

    let tftp_port_badge = snap
        .tftp
        .bound
        .map(|b| format!(":{}", b.port()))
        .unwrap_or_default();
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

    let webhook_port_badge = snap
        .webhook
        .bound
        .map(|b| format!(":{}", b.port()))
        .unwrap_or_default();
    let webhook_base = snap.webhook.active_url.trim_end_matches('/');
    let webhook_test_cmd = if snap.webhook.running && !webhook_base.is_empty() {
        format!(
            "curl -X POST {webhook_base}/hook -H \"Content-Type: application/json\" -d '{{\"hello\":\"kerminal\"}}'"
        )
    } else {
        String::new()
    };
    let webhook_status_badge = format!("HTTP {}", snap.webhook.status_code);
    let webhook_stats = locale
        .text(Key::WebhookStats)
        .replace("{req}", &snap.webhook.stats.requests.to_string())
        .replace("{bytes}", &format_bytes(snap.webhook.stats.bytes_rx));
    let webhook_request_items: Vec<LogItem> = snap
        .webhook
        .requests
        .iter()
        .map(CapturedWebhookRequest::to_list_item)
        .collect();
    let webhook_log_caption = locale
        .text(Key::LogCountCaption)
        .replace("{n}", &webhook_request_items.len().to_string());

    let (
        webhook_has_selected,
        webhook_selected_id,
        webhook_detail_target,
        webhook_detail_meta,
        webhook_detail_headers,
        webhook_detail_body,
    ) = match &snap.webhook.selected {
        Some(req) => {
            let body = if req.body_preview.is_empty() {
                locale.text(Key::WebhookEmptyBody).to_owned()
            } else {
                req.body_preview.clone()
            };
            (
                true,
                req.id.clone(),
                format!("{} {}", req.method, req.path_and_query),
                format!(
                    "{} · {} · {}",
                    req.peer_ip,
                    req.time,
                    format_bytes(req.body_size)
                ),
                req.headers_text.clone(),
                body,
            )
        }
        None => (
            false,
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
        ),
    };

    let speedtest_port_badge = snap
        .speedtest
        .bound
        .map(|b| format!(":{}", b.port()))
        .unwrap_or_default();
    let speedtest_base = snap.speedtest.active_url.trim_end_matches('/');
    let speedtest_down_cmd = if snap.speedtest.running && !speedtest_base.is_empty() {
        format!("curl -o /dev/null {speedtest_base}/down?mb=64")
    } else {
        String::new()
    };
    let speedtest_up_cmd = if snap.speedtest.running && !speedtest_base.is_empty() {
        format!("dd if=/dev/zero bs=1M count=64 2>/dev/null | curl -sS -T - {speedtest_base}/up")
    } else {
        String::new()
    };
    let speedtest_stats = locale
        .text(Key::SpeedtestStats)
        .replace("{tests}", &snap.speedtest.stats.tests.to_string())
        .replace("{bytes}", &format_bytes(snap.speedtest.stats.bytes_total));
    let speedtest_log_caption = locale
        .text(Key::LogCountCaption)
        .replace("{n}", &snap.speedtest.logs.len().to_string());

    let mut map = serde_json::Map::with_capacity(96);
    map.insert("any_running".into(), json!(running_count > 0));
    map.insert("none_running".into(), json!(running_count == 0));
    map.insert("summary_badge".into(), json!(summary_badge));

    map.insert("http_running".into(), json!(snap.http.running));
    map.insert("http_stopped".into(), json!(!snap.http.running));
    map.insert("http_busy".into(), json!(false));
    map.insert("http_port_badge".into(), json!(http_port_badge));
    map.insert("http_primary_entry".into(), json!(snap.http.active_url));
    map.insert("http_shared_root".into(), json!(snap.http.shared_root));
    map.insert("http_url_items".into(), json!(snap.http.url_items));
    map.insert("http_active_ip".into(), json!(snap.http.active_ip));
    map.insert("httpQr".into(), json!(snap.http.qr_matrix));
    map.insert("http_has_qr".into(), json!(!snap.http.qr_matrix.is_empty()));
    map.insert("http_curl_cmd".into(), json!(http_curl_cmd));
    map.insert("http_stats".into(), json!(http_stats));
    map.insert("http_logs".into(), json!(snap.http.logs));
    map.insert("http_has_logs".into(), json!(!snap.http.logs.is_empty()));
    map.insert("http_log_caption".into(), json!(http_log_caption));

    map.insert("ftp_running".into(), json!(snap.ftp.running));
    map.insert("ftp_stopped".into(), json!(!snap.ftp.running));
    map.insert("ftp_busy".into(), json!(false));
    map.insert("ftp_port_badge".into(), json!(ftp_port_badge));
    map.insert("ftp_primary_entry".into(), json!(snap.ftp.active_url));
    map.insert(
        "ftp_running_ro".into(),
        json!(snap.ftp.running && !snap.ftp.allow_write),
    );
    map.insert(
        "ftp_running_rw".into(),
        json!(snap.ftp.running && snap.ftp.allow_write),
    );
    map.insert(
        "ftp_running_anon".into(),
        json!(snap.ftp.running && snap.ftp.anonymous),
    );
    map.insert(
        "ftp_running_auth".into(),
        json!(snap.ftp.running && !snap.ftp.anonymous),
    );
    map.insert("ftp_shared_root".into(), json!(snap.ftp.shared_root));
    map.insert("ftp_url_items".into(), json!(snap.ftp.url_items));
    map.insert("ftp_active_ip".into(), json!(snap.ftp.active_ip));
    map.insert("ftp_credentials".into(), json!(ftp_credentials));
    map.insert("ftp_curl_cmd".into(), json!(ftp_curl_cmd));
    map.insert("ftp_stats".into(), json!(ftp_stats));
    map.insert("ftp_logs".into(), json!(snap.ftp.logs));
    map.insert("ftp_has_logs".into(), json!(!snap.ftp.logs.is_empty()));
    map.insert("ftp_log_caption".into(), json!(ftp_log_caption));

    map.insert("tftp_running".into(), json!(snap.tftp.running));
    map.insert("tftp_stopped".into(), json!(!snap.tftp.running));
    map.insert("tftp_busy".into(), json!(false));
    map.insert("tftp_port_badge".into(), json!(tftp_port_badge));
    map.insert(
        "tftp_primary_entry".into(),
        json!(snap.tftp.active_endpoint),
    );
    map.insert(
        "tftp_running_ro".into(),
        json!(snap.tftp.running && !snap.tftp.allow_write),
    );
    map.insert(
        "tftp_running_rw".into(),
        json!(snap.tftp.running && snap.tftp.allow_write),
    );
    map.insert("tftp_shared_root".into(), json!(snap.tftp.shared_root));
    map.insert(
        "tftp_endpoint_items".into(),
        json!(snap.tftp.endpoint_items),
    );
    map.insert("tftp_active_ip".into(), json!(snap.tftp.active_ip));
    map.insert("tftp_cmd".into(), json!(tftp_cmd));
    map.insert("tftp_stats".into(), json!(tftp_stats));
    map.insert("tftp_logs".into(), json!(snap.tftp.logs));
    map.insert("tftp_has_logs".into(), json!(!snap.tftp.logs.is_empty()));
    map.insert("tftp_log_caption".into(), json!(tftp_log_caption));

    map.insert("webhook_running".into(), json!(snap.webhook.running));
    map.insert("webhook_stopped".into(), json!(!snap.webhook.running));
    map.insert("webhook_busy".into(), json!(false));
    map.insert("webhook_port_badge".into(), json!(webhook_port_badge));
    map.insert(
        "webhook_primary_entry".into(),
        json!(snap.webhook.active_url),
    );
    map.insert("webhook_status_badge".into(), json!(webhook_status_badge));
    map.insert("webhook_url_items".into(), json!(snap.webhook.url_items));
    map.insert("webhook_active_ip".into(), json!(snap.webhook.active_ip));
    map.insert("webhook_test_cmd".into(), json!(webhook_test_cmd));
    map.insert("webhook_stats".into(), json!(webhook_stats));
    map.insert("webhook_requests".into(), json!(webhook_request_items));
    map.insert(
        "webhook_has_requests".into(),
        json!(!snap.webhook.requests.is_empty()),
    );
    map.insert("webhook_log_caption".into(), json!(webhook_log_caption));
    map.insert("webhook_selected_id".into(), json!(webhook_selected_id));
    map.insert("webhook_has_selected".into(), json!(webhook_has_selected));
    map.insert("webhook_detail_target".into(), json!(webhook_detail_target));
    map.insert("webhook_detail_meta".into(), json!(webhook_detail_meta));
    map.insert(
        "webhook_detail_headers".into(),
        json!(webhook_detail_headers),
    );
    map.insert("webhook_detail_body".into(), json!(webhook_detail_body));

    map.insert("speedtest_running".into(), json!(snap.speedtest.running));
    map.insert("speedtest_stopped".into(), json!(!snap.speedtest.running));
    map.insert("speedtest_busy".into(), json!(false));
    map.insert("speedtest_port_badge".into(), json!(speedtest_port_badge));
    map.insert(
        "speedtest_primary_entry".into(),
        json!(snap.speedtest.active_url),
    );
    map.insert(
        "speedtest_url_items".into(),
        json!(snap.speedtest.url_items),
    );
    map.insert(
        "speedtest_active_ip".into(),
        json!(snap.speedtest.active_ip),
    );
    map.insert("speedtest_down_cmd".into(), json!(speedtest_down_cmd));
    map.insert("speedtest_up_cmd".into(), json!(speedtest_up_cmd));
    map.insert("speedtest_stats".into(), json!(speedtest_stats));
    map.insert("speedtest_logs".into(), json!(snap.speedtest.logs));
    map.insert(
        "speedtest_has_logs".into(),
        json!(!snap.speedtest.logs.is_empty()),
    );
    map.insert("speedtest_log_caption".into(), json!(speedtest_log_caption));
    Value::Object(map)
}

/// 生成供 MCP `list_services` 返回的结构化服务状态摘要（绝不泄露 FTP 明文口令）。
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
        "ftp": {
            "running": snap.ftp.running,
            "bound": snap.ftp.bound.map(|b| b.to_string()),
            "root_dir": if snap.ftp.running { Some(&snap.ftp.shared_root) } else { None },
            "allow_write": snap.ftp.allow_write,
            "anonymous": snap.ftp.anonymous,
            "username": if snap.ftp.running && !snap.ftp.anonymous { Some(&snap.ftp.username) } else { None },
            "urls": snap.ftp.url_items.iter().map(|i| &i.url).collect::<Vec<_>>(),
            "stats": {
                "retr_count": snap.ftp.stats.retr_count,
                "stor_count": snap.ftp.stats.stor_count,
                "bytes_tx": snap.ftp.stats.bytes_tx,
                "bytes_rx": snap.ftp.stats.bytes_rx,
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
        "webhook": {
            "running": snap.webhook.running,
            "bound": snap.webhook.bound.map(|b| b.to_string()),
            "status_code": snap.webhook.status_code,
            "urls": snap.webhook.url_items.iter().map(|i| &i.url).collect::<Vec<_>>(),
            "captured_count": snap.webhook.requests.len(),
            "stats": {
                "requests": snap.webhook.stats.requests,
                "bytes_rx": snap.webhook.stats.bytes_rx,
            }
        },
        "speedtest": {
            "running": snap.speedtest.running,
            "bound": snap.speedtest.bound.map(|b| b.to_string()),
            "urls": snap.speedtest.url_items.iter().map(|i| &i.url).collect::<Vec<_>>(),
            "stats": {
                "tests": snap.speedtest.stats.tests,
                "bytes_total": snap.speedtest.stats.bytes_total,
            }
        }
    })
}
