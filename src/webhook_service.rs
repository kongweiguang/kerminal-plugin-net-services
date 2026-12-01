//! 本地临时 Webhook 请求抓包服务（基于 axum 0.8）。
//! @author kongweiguang
//!
//! 接收任意路径与 HTTP 方法的回调请求，按可配置状态码（200/201/204）即时应答，并在
//! 内存中保留最近 20 条完整记录（单次读取上限 1 MiB 防 OOM、UTF-8 预览截断至 16 KiB），
//! 供面板点击展开详情以及外部 MCP 工具 `list_webhook_requests` 查询。

use std::{
    collections::VecDeque,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime},
};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{ConnectInfo, State},
    http::{Method, Request, StatusCode, header},
    response::Response,
    routing::any,
};
use serde::Serialize;
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{MAX_WEBHOOK_BODY_BYTES, MAX_WEBHOOK_BODY_PREVIEW_BYTES, MAX_WEBHOOK_REQUESTS},
    error::{AppError, AppResult, ErrorKind},
    l10n::{Key, format_bytes, format_utc_hms},
    logs::{LogItem, format_binary_summary},
};

/// 校验允许的 Webhook 默认响应状态码（200 / 201 / 204）。
pub fn validate_webhook_status_code(code: u16) -> AppResult<u16> {
    match code {
        200 | 201 | 204 => Ok(code),
        _ => Err(AppError::new(ErrorKind::Input, Key::ErrorStatusCodeInvalid)),
    }
}

/// 解析字符串形式的 Webhook 状态码。
pub fn parse_webhook_status_code(raw: &str) -> AppResult<u16> {
    let parsed = raw
        .trim()
        .parse::<u16>()
        .map_err(|_| AppError::new(ErrorKind::Input, Key::ErrorStatusCodeInvalid))?;
    validate_webhook_status_code(parsed)
}

/// Webhook 抓包服务启动配置。
#[derive(Clone, Debug)]
pub struct WebhookConfig {
    pub bind_ip: IpAddr,
    pub port: u16,
    pub status_code: u16,
}

/// Webhook 运行期统计快照。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WebhookStatsSnapshot {
    pub requests: u64,
    pub bytes_rx: u64,
}

/// 单条捕获到的 Webhook HTTP 请求记录。
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CapturedWebhookRequest {
    pub id: String,
    pub time: String,
    pub peer_ip: String,
    pub method: String,
    pub path_and_query: String,
    pub content_type: String,
    pub headers_text: String,
    pub body_preview: String,
    pub body_size: u64,
    pub truncated: bool,
}

impl CapturedWebhookRequest {
    /// 投影为面板 `flat-copy-list` 的摘要行。
    pub fn to_list_item(&self) -> LogItem {
        let summary = format!(
            "{} {} · {}",
            self.method,
            self.path_and_query,
            format_bytes(self.body_size)
        );
        let hint = format!("{} · {} · {}", self.time, self.peer_ip, self.content_type);
        LogItem {
            id: self.id.clone(),
            summary,
            group: self.method.clone(),
            hint,
        }
    }

    /// 供行尾快速复制的文本摘要。
    pub fn copy_summary(&self) -> String {
        format!(
            "{} {} ({}, {}, {})",
            self.method,
            self.path_and_query,
            self.peer_ip,
            self.time,
            format_bytes(self.body_size)
        )
    }
}

/// 有界 Webhook 抓包仓库（保留最近 20 条，同时维护当前选中查看的请求 ID）。
#[derive(Clone, Debug, Default)]
pub struct WebhookStore {
    next_id: u64,
    items: VecDeque<CapturedWebhookRequest>,
    selected_id: Option<String>,
}

impl WebhookStore {
    /// 写入新捕获的请求到队首，超出容量时淘汰最旧记录；若当前选中项被淘汰则一并清除。
    pub fn push(&mut self, mut req: CapturedWebhookRequest) {
        self.next_id = self.next_id.saturating_add(1);
        req.id = self.next_id.to_string();
        self.items.push_front(req);
        while self.items.len() > MAX_WEBHOOK_REQUESTS {
            self.items.pop_back();
        }
        if let Some(selected) = &self.selected_id
            && !self.items.iter().any(|item| &item.id == selected)
        {
            self.selected_id = None;
        }
    }

    /// 选中某条请求以在面板下方展示完整 Headers 与 Body。
    pub fn select(&mut self, id: &str) -> bool {
        if self.items.iter().any(|item| item.id == id) {
            self.selected_id = Some(id.to_owned());
            true
        } else {
            false
        }
    }

    /// 清空全部抓包记录并同步重置选中详情。
    pub fn clear(&mut self) {
        self.items.clear();
        self.selected_id = None;
    }

    /// 导出最近请求列表（最新在前，可按 `limit` 截取）。
    pub fn snapshot(&self, limit: usize) -> Vec<CapturedWebhookRequest> {
        self.items.iter().take(limit).cloned().collect()
    }

    /// 返回当前选中的请求详情（若有）。
    pub fn selected(&self) -> Option<CapturedWebhookRequest> {
        let selected = self.selected_id.as_deref()?;
        self.items.iter().find(|item| item.id == selected).cloned()
    }

    /// 按 ID 查找请求记录。
    pub fn find(&self, id: &str) -> Option<CapturedWebhookRequest> {
        self.items.iter().find(|item| item.id == id).cloned()
    }
}

struct WebhookRuntime {
    status_code: StatusCode,
    requests: AtomicU64,
    bytes_rx: AtomicU64,
    store: Arc<Mutex<WebhookStore>>,
    change_tx: watch::Sender<u64>,
}

/// 正在运行的 Webhook 抓包服务句柄。
pub struct RunningWebhook {
    pub bound: SocketAddr,
    pub status_code: u16,
    runtime: Arc<WebhookRuntime>,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl RunningWebhook {
    /// 启动本地 Webhook 监听服务。
    pub async fn start(
        config: WebhookConfig,
        store: Arc<Mutex<WebhookStore>>,
        change_tx: watch::Sender<u64>,
    ) -> AppResult<Self> {
        let code = validate_webhook_status_code(config.status_code)?;
        let status_code = StatusCode::from_u16(code)
            .map_err(|_| AppError::new(ErrorKind::Input, Key::ErrorStatusCodeInvalid))?;

        let addr = SocketAddr::new(config.bind_ip, config.port);
        let listener = TcpListener::bind(addr).await.map_err(|err| {
            AppError::with_detail(ErrorKind::BindFailed, Key::ErrorBindFailed, err.to_string())
        })?;
        let bound = listener
            .local_addr()
            .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;

        let runtime = Arc::new(WebhookRuntime {
            status_code,
            requests: AtomicU64::new(0),
            bytes_rx: AtomicU64::new(0),
            store,
            change_tx,
        });

        let app = Router::new()
            .route("/", any(handle_webhook))
            .route("/{*path}", any(handle_webhook))
            .with_state(Arc::clone(&runtime));

        let cancel = CancellationToken::new();
        let shutdown_token = cancel.clone();
        let task = tokio::spawn(async move {
            let service = app.into_make_service_with_connect_info::<SocketAddr>();
            let _ = axum::serve(listener, service)
                .with_graceful_shutdown(async move {
                    shutdown_token.cancelled().await;
                })
                .await;
        });

        Ok(Self {
            bound,
            status_code: code,
            runtime,
            cancel,
            task,
        })
    }

    /// 读取当前捕获条数与总接收字节数。
    pub fn stats(&self) -> WebhookStatsSnapshot {
        WebhookStatsSnapshot {
            requests: self.runtime.requests.load(Ordering::Relaxed),
            bytes_rx: self.runtime.bytes_rx.load(Ordering::Relaxed),
        }
    }

    /// 在有界截止时间内优雅停止服务。
    pub async fn stop(self, timeout: Duration) -> bool {
        self.cancel.cancel();
        let mut task = self.task;
        match tokio::time::timeout(timeout, &mut task).await {
            Ok(_) => true,
            Err(_) => {
                task.abort();
                let _ = task.await;
                false
            }
        }
    }
}

/// 捕获任意 HTTP 回调请求：限制单次请求体不超过 1 MiB，提取 Headers 与截断预览后按配置状态码应答。
async fn handle_webhook(
    State(runtime): State<Arc<WebhookRuntime>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request<Body>,
) -> Response {
    let (parts, body) = request.into_parts();
    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| "/".to_owned());

    // 浏览器误点监听链接产生的 `GET /favicon.ico` 直接静默返回 204，不干扰抓包列表。
    if parts.method == Method::GET && parts.uri.path() == "/favicon.ico" {
        return Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Body::empty())
            .unwrap_or_else(|_| Response::new(Body::empty()));
    }

    let bytes = match to_bytes(body, MAX_WEBHOOK_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return Response::builder()
                .status(StatusCode::PAYLOAD_TOO_LARGE)
                .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                .body(Body::from("Payload exceeds 1 MiB webhook capture limit\n"))
                .unwrap_or_else(|_| Response::new(Body::empty()));
        }
    };

    let content_type = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("-")
        .to_owned();

    let mut headers_lines = Vec::with_capacity(parts.headers.len());
    for (name, val) in &parts.headers {
        let value = val.to_str().unwrap_or("<non-utf8>");
        headers_lines.push(format!("{}: {value}", name.as_str()));
    }
    let headers_text = if headers_lines.is_empty() {
        "(none)".to_owned()
    } else {
        headers_lines.join("\n")
    };

    let (body_preview, truncated) = build_body_preview(&bytes);
    let body_size = bytes.len() as u64;

    let captured = CapturedWebhookRequest {
        id: String::new(),
        time: format_utc_hms(SystemTime::now()),
        peer_ip: peer.ip().to_string(),
        method: parts.method.as_str().to_owned(),
        path_and_query,
        content_type,
        headers_text,
        body_preview,
        body_size,
        truncated,
    };

    runtime.requests.fetch_add(1, Ordering::Relaxed);
    runtime.bytes_rx.fetch_add(body_size, Ordering::Relaxed);
    if let Ok(mut store) = runtime.store.lock() {
        store.push(captured);
    }
    runtime
        .change_tx
        .send_modify(|rev| *rev = rev.saturating_add(1));

    let resp_body = match runtime.status_code {
        StatusCode::NO_CONTENT => Body::empty(),
        StatusCode::CREATED => Body::from("created\n"),
        _ => Body::from("ok\n"),
    };
    Response::builder()
        .status(runtime.status_code)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(resp_body)
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// 生成安全的请求体预览：UTF-8 文本按字符边界截断至 16 KiB，二进制负载返回紧凑十六进制摘要。
fn build_body_preview(bytes: &[u8]) -> (String, bool) {
    if bytes.is_empty() {
        return (String::new(), false);
    }
    match std::str::from_utf8(bytes) {
        Ok(text) => {
            if text.len() <= MAX_WEBHOOK_BODY_PREVIEW_BYTES {
                (text.to_owned(), false)
            } else {
                let mut end = MAX_WEBHOOK_BODY_PREVIEW_BYTES;
                while end > 0 && !text.is_char_boundary(end) {
                    end -= 1;
                }
                let mut out = text[..end].to_owned();
                out.push_str("\n... [truncated]");
                (out, true)
            }
        }
        Err(_) => (format_binary_summary(bytes), bytes.len() > 32),
    }
}
