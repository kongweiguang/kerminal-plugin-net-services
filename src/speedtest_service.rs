//! 纯 Rust 流式内网带宽测速服务（无需远端安装 iperf3）。
//! @author kongweiguang
//!
//! 复用 `axum` 与 `tokio` 提供零磁盘 IO 的上下行吞吐测试：
//! - `GET /down?mb=64`（范围 1..=512 MiB）：流式输出静态零字节块并在完成后记录速率；
//! - `PUT /up` / `POST /up`（单次上限 512 MiB）：流式丢弃计数并直接返回 MB/s 与 Mbps 报告；
//! - `GET /`：返回简洁说明文本；最多允许 4 路并发测速流以保护本机网络资源。

use std::{
    future::poll_fn,
    net::{IpAddr, SocketAddr},
    pin::pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    Router,
    body::{Body, HttpBody},
    extract::{ConnectInfo, State},
    http::{Method, Request, StatusCode, header},
    response::Response,
    routing::any,
};
use tokio::{
    io::AsyncWriteExt,
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinHandle,
};
use tokio_util::{io::ReaderStream, sync::CancellationToken};

use crate::{
    config::{
        MAX_SPEEDTEST_STREAMS, SPEEDTEST_CHUNK_BYTES, SPEEDTEST_DEFAULT_DOWN_MIB,
        SPEEDTEST_MAX_DOWN_MIB, SPEEDTEST_MAX_UP_BYTES, SPEEDTEST_MIN_DOWN_MIB,
    },
    error::{AppError, AppResult, ErrorKind},
    l10n::{Key, format_bytes},
    logs::ActivityLog,
};

/// 静态只读零字节块，所有下行测速流共享同一片只读内存，零磁盘 IO、零重复分配。
static ZERO_CHUNK: [u8; SPEEDTEST_CHUNK_BYTES] = [0u8; SPEEDTEST_CHUNK_BYTES];

/// 内网测速服务启动配置。
#[derive(Clone, Debug)]
pub struct SpeedtestConfig {
    pub bind_ip: IpAddr,
    pub port: u16,
}

/// 内网测速运行期统计快照。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SpeedtestStatsSnapshot {
    pub tests: u64,
    pub bytes_total: u64,
}

struct SpeedtestRuntime {
    semaphore: Arc<Semaphore>,
    tests: AtomicU64,
    bytes_total: AtomicU64,
    logs: Arc<Mutex<ActivityLog>>,
    change_tx: watch::Sender<u64>,
    cancel: CancellationToken,
}

/// 正在运行的内网测速服务句柄。
pub struct RunningSpeedtest {
    pub bound: SocketAddr,
    runtime: Arc<SpeedtestRuntime>,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl RunningSpeedtest {
    /// 启动流式内网测速服务。
    pub async fn start(
        config: SpeedtestConfig,
        logs: Arc<Mutex<ActivityLog>>,
        change_tx: watch::Sender<u64>,
    ) -> AppResult<Self> {
        let addr = SocketAddr::new(config.bind_ip, config.port);
        let listener = TcpListener::bind(addr).await.map_err(|err| {
            AppError::with_detail(ErrorKind::BindFailed, Key::ErrorBindFailed, err.to_string())
        })?;
        let bound = listener
            .local_addr()
            .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;

        let cancel = CancellationToken::new();
        let runtime = Arc::new(SpeedtestRuntime {
            semaphore: Arc::new(Semaphore::new(MAX_SPEEDTEST_STREAMS)),
            tests: AtomicU64::new(0),
            bytes_total: AtomicU64::new(0),
            logs,
            change_tx,
            cancel: cancel.clone(),
        });

        let app = Router::new()
            .route("/", any(handle_speedtest))
            .route("/{*path}", any(handle_speedtest))
            .with_state(Arc::clone(&runtime));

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
            runtime,
            cancel,
            task,
        })
    }

    /// 获取累计完成测速次数与总传输字节数。
    pub fn stats(&self) -> SpeedtestStatsSnapshot {
        SpeedtestStatsSnapshot {
            tests: self.runtime.tests.load(Ordering::Relaxed),
            bytes_total: self.runtime.bytes_total.load(Ordering::Relaxed),
        }
    }

    /// 取消全部进行中测速流并在有界截止时间内回收监听端口。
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

/// 分派测速路由：`/` 说明页、`/favicon.ico` 静默 204、`/down` 下行流、`/up` 上行接收。
async fn handle_speedtest(
    State(runtime): State<Arc<SpeedtestRuntime>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request<Body>,
) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let query = request.uri().query().map(str::to_owned);

    match (method.clone(), path.as_str()) {
        (Method::GET, "/") => plain_response(
            StatusCode::OK,
            "Kerminal LAN Speedtest\n\nDownload test:\n  GET /down?mb=64   (1..=512 MiB)\n\nUpload test:\n  PUT /up or POST /up (max 512 MiB)\n",
        ),
        (Method::GET, "/favicon.ico") => Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Body::empty())
            .unwrap_or_else(|_| Response::new(Body::empty())),
        (Method::GET, "/down") => handle_download(runtime, peer, query.as_deref()).await,
        (Method::PUT | Method::POST, "/up") => handle_upload(runtime, peer, request).await,
        _ => plain_response(
            StatusCode::NOT_FOUND,
            "Not Found. Use GET /down?mb=64 or PUT /up\n",
        ),
    }
}

/// 处理下行测速：通过内存管道持续推送零字节块，完成后自动统计并记录真实吞吐速率。
async fn handle_download(
    runtime: Arc<SpeedtestRuntime>,
    peer: SocketAddr,
    query: Option<&str>,
) -> Response {
    let mb = match parse_down_mb(query) {
        Ok(mb) => mb,
        Err(msg) => return plain_response(StatusCode::BAD_REQUEST, msg),
    };
    let Ok(permit) = Arc::clone(&runtime.semaphore).try_acquire_owned() else {
        return plain_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "Too many concurrent speedtest streams (max 4)\n",
        );
    };

    let total_bytes = mb * 1024 * 1024;
    let (mut writer, reader) = tokio::io::duplex(SPEEDTEST_CHUNK_BYTES);
    let rt = Arc::clone(&runtime);

    tokio::spawn(async move {
        let _permit = permit;
        let started = Instant::now();
        let mut remaining = total_bytes;
        while remaining > 0 {
            let chunk_len = remaining.min(ZERO_CHUNK.len() as u64) as usize;
            let write_res = tokio::select! {
                _ = rt.cancel.cancelled() => return,
                res = writer.write_all(&ZERO_CHUNK[..chunk_len]) => res,
            };
            if write_res.is_err() {
                return;
            }
            remaining -= chunk_len as u64;
        }
        if writer.shutdown().await.is_ok() {
            let elapsed = started.elapsed();
            record_result(&rt, "DOWN", peer, total_bytes, elapsed);
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, total_bytes.to_string())
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from_stream(ReaderStream::new(reader)))
        .unwrap_or_else(|_| plain_response(StatusCode::INTERNAL_SERVER_ERROR, "Error\n"))
}

/// 处理上行测速：按帧流式读取丢弃计数，超限立即返回 413，完成后返回含速率的纯文本报告。
async fn handle_upload(
    runtime: Arc<SpeedtestRuntime>,
    peer: SocketAddr,
    request: Request<Body>,
) -> Response {
    if let Some(len) = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        && len > SPEEDTEST_MAX_UP_BYTES
    {
        return plain_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Upload exceeds 512 MiB limit\n",
        );
    }

    let Ok(_permit) = Arc::clone(&runtime.semaphore).try_acquire_owned() else {
        return plain_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "Too many concurrent speedtest streams (max 4)\n",
        );
    };

    let started = Instant::now();
    let mut total_bytes: u64 = 0;
    let mut body = pin!(request.into_body());

    loop {
        let next = tokio::select! {
            _ = runtime.cancel.cancelled() => {
                return plain_response(StatusCode::SERVICE_UNAVAILABLE, "Speedtest service stopped\n");
            }
            frame = poll_fn(|cx| body.as_mut().poll_frame(cx)) => frame,
        };
        let Some(frame_res) = next else {
            break;
        };
        let Ok(frame) = frame_res else {
            return plain_response(StatusCode::BAD_REQUEST, "Failed reading upload stream\n");
        };
        if let Some(data) = frame.data_ref() {
            total_bytes = total_bytes.saturating_add(data.len() as u64);
            if total_bytes > SPEEDTEST_MAX_UP_BYTES {
                return plain_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "Upload exceeds 512 MiB limit\n",
                );
            }
        }
    }

    let elapsed = started.elapsed();
    let (mib, secs, mb_s, mbps) = compute_rates(total_bytes, elapsed);
    record_result(&runtime, "UP", peer, total_bytes, elapsed);

    let report = format!("Uploaded {mib:.1} MiB in {secs:.2}s ({mb_s:.1} MB/s, {mbps:.1} Mbps)\n");
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(report))
        .unwrap_or_else(|_| plain_response(StatusCode::INTERNAL_SERVER_ERROR, "Error\n"))
}

/// 解析 `/down?mb=N` 查询参数；未指定时默认 64 MiB，超出 1..=512 范围明确拒绝。
fn parse_down_mb(query: Option<&str>) -> Result<u64, &'static str> {
    let Some(query) = query else {
        return Ok(SPEEDTEST_DEFAULT_DOWN_MIB);
    };
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == "mb"
        {
            let parsed = v
                .trim()
                .parse::<u64>()
                .map_err(|_| "Invalid mb parameter; expected integer 1..=512\n")?;
            if (SPEEDTEST_MIN_DOWN_MIB..=SPEEDTEST_MAX_DOWN_MIB).contains(&parsed) {
                return Ok(parsed);
            }
            return Err("Parameter mb out of range; allowed 1..=512 MiB\n");
        }
    }
    Ok(SPEEDTEST_DEFAULT_DOWN_MIB)
}

/// 计算 MiB、耗时（秒）、MB/s 与 Mbps，防止极短回环耗时产生除零或无穷大。
fn compute_rates(bytes: u64, elapsed: Duration) -> (f64, f64, f64, f64) {
    let mib = bytes as f64 / (1024.0 * 1024.0);
    let secs = elapsed.as_secs_f64().max(0.0001);
    let mb_s = (bytes as f64 / 1_000_000.0) / secs;
    let mbps = mb_s * 8.0;
    (mib, secs, mb_s, mbps)
}

fn record_result(
    runtime: &SpeedtestRuntime,
    direction: &str,
    peer: SocketAddr,
    bytes: u64,
    elapsed: Duration,
) {
    runtime.tests.fetch_add(1, Ordering::Relaxed);
    runtime.bytes_total.fetch_add(bytes, Ordering::Relaxed);
    let (mib, secs, mb_s, mbps) = compute_rates(bytes, elapsed);
    let size_label = if bytes >= 1024 * 1024 {
        format!("{mib:.1} MiB")
    } else {
        format_bytes(bytes)
    };
    let summary =
        format!("{direction} {size_label} · {secs:.2}s · {mb_s:.1} MB/s ({mbps:.1} Mbps)");
    let hint = format!("{} · {summary}", peer.ip());
    if let Ok(mut logs) = runtime.logs.lock() {
        logs.push(direction.to_owned(), summary, hint);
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
