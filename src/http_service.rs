//! 只读直链静态 HTTP 服务（基于 axum 0.8）。
//! @author kongweiguang
//!
//! 仅开放 `GET` 与 `HEAD`，支持 HTTP `Range` 断点续传、静态网页（`index.html`）预览
//! 以及自适应浅/深色主题的现代只读目录浏览页（默认开启，内置每文件一键复制 `curl`）。
//! 当根目录不存在 `favicon.ico` 时静默返回 `204 No Content` 且不污染请求日志。

use std::{
    fs,
    io::SeekFrom,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::SystemTime,
};

use axum::{
    Router,
    body::Body,
    extract::{ConnectInfo, State},
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header},
    response::Response,
    routing::any,
};
use tokio::{
    io::{AsyncReadExt, AsyncSeekExt},
    net::TcpListener,
    sync::watch,
    task::JoinHandle,
};
use tokio_util::{io::ReaderStream, sync::CancellationToken};

use crate::{
    error::{AppError, AppResult, ErrorKind},
    l10n::{Key, format_bytes, format_utc_datetime},
    logs::ActivityLog,
    sandbox::{self, ResolveError},
};

/// HTTP 服务启动配置。
#[derive(Clone, Debug)]
pub struct HttpConfig {
    pub root_dir: PathBuf,
    pub bind_ip: IpAddr,
    pub port: u16,
    pub directory_listing: bool,
}

/// HTTP 运行期统计快照。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HttpStatsSnapshot {
    pub requests: u64,
    pub bytes_sent: u64,
}

/// 供 axum 处理函数与管理器共享的运行期上下文。
struct HttpRuntime {
    canonical_root: PathBuf,
    directory_listing: bool,
    requests: AtomicU64,
    bytes_sent: AtomicU64,
    logs: Arc<Mutex<ActivityLog>>,
    change_tx: watch::Sender<u64>,
}

/// 正在运行的 HTTP 服务句柄。
pub struct RunningHttp {
    pub bound: SocketAddr,
    pub canonical_root: PathBuf,
    pub directory_listing: bool,
    runtime: Arc<HttpRuntime>,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl RunningHttp {
    /// 启动 HTTP 监听服务：先校验根目录与绑定端口，再启动 axum 异步服务循环。
    pub async fn start(
        config: HttpConfig,
        logs: Arc<Mutex<ActivityLog>>,
        change_tx: watch::Sender<u64>,
    ) -> AppResult<Self> {
        let canonical_root = sandbox::verify_root_dir(&config.root_dir)?;
        let addr = SocketAddr::new(config.bind_ip, config.port);
        let listener = TcpListener::bind(addr).await.map_err(|err| {
            AppError::with_detail(ErrorKind::BindFailed, Key::ErrorBindFailed, err.to_string())
        })?;
        let bound = listener
            .local_addr()
            .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;

        let runtime = Arc::new(HttpRuntime {
            canonical_root: canonical_root.clone(),
            directory_listing: config.directory_listing,
            requests: AtomicU64::new(0),
            bytes_sent: AtomicU64::new(0),
            logs,
            change_tx,
        });

        let app = Router::new()
            .route("/", any(handle_request))
            .route("/{*path}", any(handle_request))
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
            canonical_root,
            directory_listing: config.directory_listing,
            runtime,
            cancel,
            task,
        })
    }

    /// 读取当前请求次数与已发送字节数。
    pub fn stats(&self) -> HttpStatsSnapshot {
        HttpStatsSnapshot {
            requests: self.runtime.requests.load(Ordering::Relaxed),
            bytes_sent: self.runtime.bytes_sent.load(Ordering::Relaxed),
        }
    }

    /// 触发优雅关闭并等待服务任务在给定超时内退出；超时则强制中止以防泄露端口。
    pub async fn stop(self, timeout: std::time::Duration) -> bool {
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

/// 统一处理所有 HTTP 请求：校验方法、静默处理缺失的 `/favicon.ico`、沙箱解析并记录日志。
async fn handle_request(
    State(runtime): State<Arc<HttpRuntime>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request<Body>,
) -> Response {
    let method = request.method().clone();
    let raw_uri_path = request.uri().path().to_owned();
    let headers = request.headers().clone();

    if method != Method::GET && method != Method::HEAD {
        let resp = plain_response(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed");
        record_request(
            &runtime,
            &method,
            &raw_uri_path,
            StatusCode::METHOD_NOT_ALLOWED,
            0,
            peer,
        );
        return resp;
    }

    let is_head = method == Method::HEAD;
    let (response, sent_bytes, log_this) =
        serve_path(&runtime, &raw_uri_path, &headers, is_head).await;
    if log_this {
        record_request(
            &runtime,
            &method,
            &raw_uri_path,
            response.status(),
            sent_bytes,
            peer,
        );
    }
    response
}

/// 解析请求路径并构造对应的文件内容、Range 分片或目录索引响应；第三项指示是否写入请求日志。
async fn serve_path(
    runtime: &HttpRuntime,
    raw_uri_path: &str,
    headers: &HeaderMap,
    is_head: bool,
) -> (Response, u64, bool) {
    let trimmed = raw_uri_path.trim_start_matches('/').trim_end_matches('/');
    let decoded = match percent_decode(trimmed) {
        Some(decoded) => decoded,
        None => {
            return (
                plain_response(StatusCode::BAD_REQUEST, "Bad Request"),
                0,
                true,
            );
        }
    };

    let segments = match sandbox::normalize_optional_rel_path(&decoded) {
        Ok(segments) => segments,
        Err(_) => return (plain_response(StatusCode::FORBIDDEN, "Forbidden"), 0, true),
    };

    let resolved = match sandbox::resolve_existing_path(&runtime.canonical_root, &segments, true) {
        Ok(path) => path,
        Err(ResolveError::NotFound) => {
            // 浏览器访问页面时会自动请求 `/favicon.ico`；根目录无此文件时返回 204
            // 且不写入「最近请求」日志，避免每次打开浏览器都刷一条无意义的 404。
            if segments.len() == 1 && segments[0] == "favicon.ico" {
                let resp = Response::builder()
                    .status(StatusCode::NO_CONTENT)
                    .header(header::CACHE_CONTROL, "max-age=3600")
                    .body(Body::empty())
                    .unwrap_or_else(|_| Response::new(Body::empty()));
                return (resp, 0, false);
            }
            return (plain_response(StatusCode::NOT_FOUND, "Not Found"), 0, true);
        }
        Err(ResolveError::Forbidden) => {
            return (plain_response(StatusCode::FORBIDDEN, "Forbidden"), 0, true);
        }
    };

    let meta = match tokio::fs::symlink_metadata(&resolved).await {
        Ok(meta) if !sandbox::is_symlink_or_reparse(&meta) => meta,
        Ok(_) => return (plain_response(StatusCode::FORBIDDEN, "Forbidden"), 0, true),
        Err(_) => return (plain_response(StatusCode::NOT_FOUND, "Not Found"), 0, true),
    };

    if meta.is_dir() {
        // 优先预览目录内的 `index.html`（静态站点开箱即用）；不存在时再按开关渲染只读索引页。
        let mut index_segments = segments.clone();
        index_segments.push("index.html".to_owned());
        if let Ok(index_path) =
            sandbox::resolve_existing_path(&runtime.canonical_root, &index_segments, false)
        {
            let (resp, sent) = serve_file(&index_path, headers, is_head).await;
            return (resp, sent, true);
        }
        if runtime.directory_listing {
            let (resp, sent) = render_directory_listing(&resolved, &segments, is_head);
            return (resp, sent, true);
        }
        return (
            plain_response(StatusCode::FORBIDDEN, "Directory listing disabled"),
            0,
            true,
        );
    }

    let (resp, sent) = serve_file(&resolved, headers, is_head).await;
    (resp, sent, true)
}

/// 按流式方式输出常规文件，完整支持单区间 `Range: bytes=...` 请求。
async fn serve_file(path: &Path, headers: &HeaderMap, is_head: bool) -> (Response, u64) {
    let mut file = match tokio::fs::File::open(path).await {
        Ok(file) => file,
        Err(_) => return (plain_response(StatusCode::NOT_FOUND, "Not Found"), 0),
    };
    let meta = match file.metadata().await {
        Ok(meta) if meta.is_file() => meta,
        _ => return (plain_response(StatusCode::FORBIDDEN, "Forbidden"), 0),
    };
    let total_len = meta.len();
    let content_type = guess_content_type(path);

    if let Some(range_header) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        match parse_single_byte_range(range_header, total_len) {
            RangeOutcome::Valid { start, end } => {
                let chunk_len = end - start + 1;
                if file.seek(SeekFrom::Start(start)).await.is_err() {
                    return (
                        plain_response(StatusCode::INTERNAL_SERVER_ERROR, "Read Error"),
                        0,
                    );
                }
                let body = if is_head {
                    Body::empty()
                } else {
                    let limited = file.take(chunk_len);
                    Body::from_stream(ReaderStream::new(limited))
                };
                let mut builder = Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(header::CONTENT_TYPE, content_type)
                    .header(header::ACCEPT_RANGES, "bytes")
                    .header(header::CONTENT_LENGTH, chunk_len.to_string())
                    .header(
                        header::CONTENT_RANGE,
                        format!("bytes {start}-{end}/{total_len}"),
                    )
                    .header(header::CACHE_CONTROL, "no-store");
                if let Some(headers_mut) = builder.headers_mut() {
                    headers_mut.insert(
                        header::X_CONTENT_TYPE_OPTIONS,
                        HeaderValue::from_static("nosniff"),
                    );
                }
                let resp = builder
                    .body(body)
                    .unwrap_or_else(|_| plain_response(StatusCode::INTERNAL_SERVER_ERROR, "Error"));
                return (resp, if is_head { 0 } else { chunk_len });
            }
            RangeOutcome::Unsatisfiable => {
                let resp = Response::builder()
                    .status(StatusCode::RANGE_NOT_SATISFIABLE)
                    .header(header::CONTENT_RANGE, format!("bytes */{total_len}"))
                    .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                    .body(Body::from("Range Not Satisfiable"))
                    .unwrap_or_else(|_| {
                        plain_response(StatusCode::RANGE_NOT_SATISFIABLE, "Range Not Satisfiable")
                    });
                return (resp, 0);
            }
            RangeOutcome::Ignore => {}
        }
    }

    let body = if is_head {
        Body::empty()
    } else {
        Body::from_stream(ReaderStream::new(file))
    };
    let resp = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, total_len.to_string())
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(body)
        .unwrap_or_else(|_| plain_response(StatusCode::INTERNAL_SERVER_ERROR, "Error"));
    (resp, if is_head { 0 } else { total_len })
}

struct DirRow {
    is_dir: bool,
    name: String,
    size: u64,
    modified: Option<SystemTime>,
}

/// 渲染现代浅/深色自适应的只读 HTML 目录索引页：
/// - 显示面包屑导航、返回上级、文件名直链、大小、修改时间（UTC）；
/// - 每个文件提供「复制 curl」按钮，纯内联极简 JS（兼容局域网明文 HTTP 剪贴板回退），无外部 CDN；
/// - 自动跳过隐藏项与符号链接/重解析点，所有动态文本与属性均严格 HTML 转义并附带 CSP 头部。
fn render_directory_listing(dir: &Path, segments: &[String], is_head: bool) -> (Response, u64) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return (plain_response(StatusCode::FORBIDDEN, "Forbidden"), 0),
    };

    let mut rows: Vec<DirRow> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.is_empty() || name_str.starts_with('.') {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if sandbox::is_symlink_or_reparse(&meta) {
            continue;
        }
        let modified = meta.modified().ok();
        if meta.is_dir() {
            rows.push(DirRow {
                is_dir: true,
                name: name_str.to_owned(),
                size: 0,
                modified,
            });
        } else if meta.is_file() {
            rows.push(DirRow {
                is_dir: false,
                name: name_str.to_owned(),
                size: meta.len(),
                modified,
            });
        }
    }
    rows.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    let display_dir = if segments.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}/", segments.join("/"))
    };
    let base_href = if segments.is_empty() {
        "/".to_owned()
    } else {
        let encoded: Vec<String> = segments.iter().map(|s| percent_encode_segment(s)).collect();
        format!("/{}/", encoded.join("/"))
    };

    // 面包屑导航 HTML
    let mut breadcrumb = String::from("<a href=\"/\">/</a>");
    let mut acc_href = String::from("/");
    for seg in segments {
        acc_href.push_str(&percent_encode_segment(seg));
        acc_href.push('/');
        breadcrumb.push_str("<span class=\"sep\">/</span><a href=\"");
        breadcrumb.push_str(&escape_html(&acc_href));
        breadcrumb.push_str("\">");
        breadcrumb.push_str(&escape_html(seg));
        breadcrumb.push_str("</a>");
    }

    let mut html = String::with_capacity(4096);
    html.push_str("<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">");
    html.push_str("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
    html.push_str("<title>Index of ");
    html.push_str(&escape_html(&display_dir));
    html.push_str("</title><style>");
    html.push_str(
        ":root{--bg:#f8fafc;--card:#ffffff;--fg:#0f172a;--muted:#64748b;--border:#e2e8f0;--accent:#2563eb;--hover:#f1f5f9;--btn-bg:#f1f5f9;--btn-hover:#e2e8f0;--ok:#16a34a}\
@media(prefers-color-scheme:dark){:root{--bg:#0b0f17;--card:#111827;--fg:#e5e7eb;--muted:#9ca3af;--border:#1f2937;--accent:#60a5fa;--hover:#1e293b;--btn-bg:#1f2937;--btn-hover:#374151;--ok:#4ade80}}\
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;line-height:1.5}\
.wrap{max-width:960px;margin:28px auto;padding:0 16px}\
.head{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:14px}\
.crumb{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:15px;font-weight:600;word-break:break-all}\
.crumb a{color:var(--accent);text-decoration:none}.crumb a:hover{text-decoration:underline}\
.crumb .sep{color:var(--muted);margin:0 4px}\
.sub{font-size:12px;color:var(--muted)}\
.card{background:var(--card);border:1px solid var(--border);border-radius:10px;overflow:hidden}\
table{width:100%;border-collapse:collapse}\
th,td{padding:9px 12px;border-bottom:1px solid var(--border);text-align:left;font-size:13px}\
tr:last-child td{border-bottom:none}\
tbody tr:hover{background:var(--hover)}\
th{font-size:12px;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:.03em}\
.name{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;word-break:break-all}\
.name a{color:var(--fg);text-decoration:none}.name a:hover{color:var(--accent);text-decoration:underline}\
.dir a{color:var(--accent);font-weight:600}\
.sz,.tm{white-space:nowrap;color:var(--muted);font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px}\
.sz{text-align:right}.act{text-align:right;white-space:nowrap}\
.btn{border:1px solid var(--border);background:var(--btn-bg);color:var(--fg);border-radius:6px;padding:3px 9px;font-size:12px;cursor:pointer;font-family:inherit}\
.btn:hover{background:var(--btn-hover)}.btn.ok{color:var(--ok);border-color:var(--ok)}\
.empty{padding:28px;text-align:center;color:var(--muted);font-size:13px}",
    );
    html.push_str(
        "</style></head><body><div class=\"wrap\"><div class=\"head\"><div class=\"crumb\">",
    );
    html.push_str(&breadcrumb);
    html.push_str("</div><div class=\"sub\">Kerminal HTTP Direct · Read-Only</div></div><div class=\"card\"><table><thead><tr><th>Name</th><th class=\"sz\">Size</th><th class=\"tm\">Modified (UTC)</th><th class=\"act\">Action</th></tr></thead><tbody>");

    if !segments.is_empty() {
        let parent_href = if segments.len() == 1 {
            "/".to_owned()
        } else {
            let encoded: Vec<String> = segments[..segments.len() - 1]
                .iter()
                .map(|s| percent_encode_segment(s))
                .collect();
            format!("/{}/", encoded.join("/"))
        };
        html.push_str("<tr><td class=\"name dir\"><a href=\"");
        html.push_str(&escape_html(&parent_href));
        html.push_str("\">../</a></td><td class=\"sz\">-</td><td class=\"tm\">-</td><td class=\"act\"></td></tr>");
    }

    if rows.is_empty() {
        html.push_str("<tr><td colspan=\"4\" class=\"empty\">Empty directory</td></tr>");
    } else {
        for row in rows {
            let encoded_name = percent_encode_segment(&row.name);
            let href = if row.is_dir {
                format!("{base_href}{encoded_name}/")
            } else {
                format!("{base_href}{encoded_name}")
            };
            let label = if row.is_dir {
                format!("{}/", row.name)
            } else {
                row.name
            };
            let size_str = if row.is_dir {
                "-".to_owned()
            } else {
                format_bytes(row.size)
            };
            let mtime_str = row
                .modified
                .map(format_utc_datetime)
                .unwrap_or_else(|| "-".to_owned());

            html.push_str("<tr><td class=\"name");
            if row.is_dir {
                html.push_str(" dir");
            }
            html.push_str("\"><a href=\"");
            html.push_str(&escape_html(&href));
            html.push_str("\">");
            html.push_str(&escape_html(&label));
            html.push_str("</a></td><td class=\"sz\">");
            html.push_str(&escape_html(&size_str));
            html.push_str("</td><td class=\"tm\">");
            html.push_str(&escape_html(&mtime_str));
            html.push_str("</td><td class=\"act\">");
            if !row.is_dir {
                html.push_str("<button type=\"button\" class=\"btn\" data-href=\"");
                html.push_str(&escape_html(&href));
                html.push_str("\">复制 curl</button>");
            }
            html.push_str("</td></tr>");
        }
    }

    html.push_str("</tbody></table></div></div><script>");
    html.push_str(
        "document.addEventListener('click',function(e){\
var b=e.target.closest('button[data-href]');if(!b)return;\
var u=new URL(b.getAttribute('data-href'),location.href).href;\
var cmd='curl -fLO \\''+u.replace(/'/g,\"'\\\\''\")+'\\'';\
function done(){b.textContent='已复制';b.classList.add('ok');setTimeout(function(){b.textContent='复制 curl';b.classList.remove('ok');},1400);}\
if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(cmd).then(done,fallback);}else{fallback();}\
function fallback(){var t=document.createElement('textarea');t.value=cmd;t.style.position='fixed';t.style.opacity='0';document.body.appendChild(t);t.select();try{document.execCommand('copy');done();}finally{document.body.removeChild(t);}}\
});",
    );
    html.push_str("</script></body></html>");

    let len = html.len() as u64;
    let body = if is_head {
        Body::empty()
    } else {
        Body::from(html)
    };
    let resp = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CONTENT_LENGTH, len.to_string())
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'",
        )
        .body(body)
        .unwrap_or_else(|_| plain_response(StatusCode::INTERNAL_SERVER_ERROR, "Error"));
    (resp, if is_head { 0 } else { len })
}

enum RangeOutcome {
    Valid { start: u64, end: u64 },
    Unsatisfiable,
    Ignore,
}

/// 解析单个 HTTP `Range: bytes=...` 请求头；多区间按 RFC 9110 回落整文件返回。
fn parse_single_byte_range(header_val: &str, total_len: u64) -> RangeOutcome {
    let Some(spec) = header_val.trim().strip_prefix("bytes=") else {
        return RangeOutcome::Ignore;
    };
    if spec.contains(',') {
        return RangeOutcome::Ignore;
    }
    let Some((start_str, end_str)) = spec.split_once('-') else {
        return RangeOutcome::Ignore;
    };
    let start_str = start_str.trim();
    let end_str = end_str.trim();
    if total_len == 0 {
        return RangeOutcome::Unsatisfiable;
    }
    if start_str.is_empty() {
        let Ok(suffix) = end_str.parse::<u64>() else {
            return RangeOutcome::Ignore;
        };
        if suffix == 0 {
            return RangeOutcome::Unsatisfiable;
        }
        let start = total_len.saturating_sub(suffix);
        return RangeOutcome::Valid {
            start,
            end: total_len - 1,
        };
    }
    let Ok(start) = start_str.parse::<u64>() else {
        return RangeOutcome::Ignore;
    };
    if start >= total_len {
        return RangeOutcome::Unsatisfiable;
    }
    let end = if end_str.is_empty() {
        total_len - 1
    } else {
        let Ok(parsed_end) = end_str.parse::<u64>() else {
            return RangeOutcome::Ignore;
        };
        if parsed_end < start {
            return RangeOutcome::Unsatisfiable;
        }
        parsed_end.min(total_len - 1)
    };
    RangeOutcome::Valid { start, end }
}

/// 更新统计计数、追加活动日志并通知状态变更通道。
fn record_request(
    runtime: &HttpRuntime,
    method: &Method,
    uri_path: &str,
    status: StatusCode,
    bytes: u64,
    peer: SocketAddr,
) {
    runtime.requests.fetch_add(1, Ordering::Relaxed);
    runtime.bytes_sent.fetch_add(bytes, Ordering::Relaxed);
    let summary = format!(
        "{method} {uri_path} · {} · {}",
        status.as_u16(),
        format_bytes(bytes)
    );
    let group = status.as_u16().to_string();
    let hint = format!("{} · {method} {uri_path}", peer.ip());
    if let Ok(mut logs) = runtime.logs.lock() {
        logs.push(group, summary, hint);
    }
    runtime
        .change_tx
        .send_modify(|rev| *rev = rev.saturating_add(1));
}

fn plain_response(status: StatusCode, text: &'static str) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Body::from(text))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// 对 URI 路径做严格百分号解码；非法转义或非 UTF-8 字节序列一律拒绝。
fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            if idx + 2 >= bytes.len() {
                return None;
            }
            let hi = from_hex(bytes[idx + 1])?;
            let lo = from_hex(bytes[idx + 2])?;
            out.push((hi << 4) | lo);
            idx += 3;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn from_hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// 对单个路径段做 URL 百分号编码，用于生成安全的目录索引超链接。
fn percent_encode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        let safe = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if safe {
            out.push(byte as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{byte:02X}");
        }
    }
    out
}

/// 转义 HTML 文本与属性值中的特殊字符，防止文件名包含脚本或引号造成 XSS。
fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// 按扩展名推断常见静态资源 MIME 类型，未知扩展名安全回落 `application/octet-stream`。
fn guess_content_type(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext.as_deref() {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("xml") => "application/xml; charset=utf-8",
        Some("txt" | "log" | "md" | "toml" | "yaml" | "yml" | "ini" | "cfg" | "sh") => {
            "text/plain; charset=utf-8"
        }
        Some("csv") => "text/csv; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("pdf") => "application/pdf",
        Some("zip") => "application/zip",
        Some("gz" | "tgz") => "application/gzip",
        Some("tar") => "application/x-tar",
        Some("wasm") => "application/wasm",
        _ => "application/octet-stream",
    }
}
