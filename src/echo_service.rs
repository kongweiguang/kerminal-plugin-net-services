//! TCP / UDP Echo 与 Sink 调试微服。
//! @author kongweiguang
//!
//! 用于快速排查防火墙放行、NAT 映射、串口转网络透传与客户端报文格式：支持回显（Echo）
//! 与静默丢弃（Sink）两种模式，具备有界并发 TCP 连接与空闲超时，实时记录脱敏报文预览。

use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Semaphore, watch},
    task::{JoinHandle, JoinSet},
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{ECHO_BUFFER_BYTES, ECHO_TCP_IDLE_TIMEOUT, MAX_ECHO_TCP_CONNS},
    error::{AppError, AppResult, ErrorKind},
    l10n::{Key, format_bytes},
    logs::{ActivityLog, sanitize_payload_preview},
};

/// Echo 传输层协议。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EchoProtocol {
    Tcp,
    Udp,
}

impl EchoProtocol {
    /// 解析协议文本（大小写不敏感）。
    pub fn parse(raw: &str) -> AppResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            _ => Err(AppError::new(ErrorKind::Input, Key::ErrorProtocolInvalid)),
        }
    }

    /// 返回小写协议名。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// Echo 服务启动配置。
#[derive(Clone, Debug)]
pub struct EchoConfig {
    pub protocol: EchoProtocol,
    pub bind_ip: IpAddr,
    pub port: u16,
    pub echo_back: bool,
}

/// Echo 运行期统计快照。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EchoStatsSnapshot {
    pub packets: u64,
    pub bytes_rx: u64,
    pub bytes_tx: u64,
}

struct EchoRuntime {
    protocol: EchoProtocol,
    echo_back: bool,
    packets: AtomicU64,
    bytes_rx: AtomicU64,
    bytes_tx: AtomicU64,
    logs: Arc<Mutex<ActivityLog>>,
    change_tx: watch::Sender<u64>,
}

/// 正在运行的 Echo/Sink 微服句柄。
pub struct RunningEcho {
    pub bound: SocketAddr,
    pub protocol: EchoProtocol,
    pub echo_back: bool,
    runtime: Arc<EchoRuntime>,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl RunningEcho {
    /// 按选定协议启动 TCP 或 UDP 监听，并在后台异步处理连接或数据报。
    pub async fn start(
        config: EchoConfig,
        logs: Arc<Mutex<ActivityLog>>,
        change_tx: watch::Sender<u64>,
    ) -> AppResult<Self> {
        let addr = SocketAddr::new(config.bind_ip, config.port);
        let runtime = Arc::new(EchoRuntime {
            protocol: config.protocol,
            echo_back: config.echo_back,
            packets: AtomicU64::new(0),
            bytes_rx: AtomicU64::new(0),
            bytes_tx: AtomicU64::new(0),
            logs,
            change_tx,
        });
        let cancel = CancellationToken::new();

        let (bound, task) = match config.protocol {
            EchoProtocol::Tcp => {
                let listener = TcpListener::bind(addr).await.map_err(|err| {
                    AppError::with_detail(
                        ErrorKind::BindFailed,
                        Key::ErrorBindFailed,
                        err.to_string(),
                    )
                })?;
                let bound = listener
                    .local_addr()
                    .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
                let rt = Arc::clone(&runtime);
                let token = cancel.clone();
                let task = tokio::spawn(async move {
                    run_tcp_loop(listener, rt, token).await;
                });
                (bound, task)
            }
            EchoProtocol::Udp => {
                let socket = UdpSocket::bind(addr).await.map_err(|err| {
                    AppError::with_detail(
                        ErrorKind::BindFailed,
                        Key::ErrorBindFailed,
                        err.to_string(),
                    )
                })?;
                let bound = socket
                    .local_addr()
                    .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;
                let rt = Arc::clone(&runtime);
                let token = cancel.clone();
                let task = tokio::spawn(async move {
                    run_udp_loop(socket, rt, token).await;
                });
                (bound, task)
            }
        };

        Ok(Self {
            bound,
            protocol: config.protocol,
            echo_back: config.echo_back,
            runtime,
            cancel,
            task,
        })
    }

    /// 读取当前收发统计。
    pub fn stats(&self) -> EchoStatsSnapshot {
        EchoStatsSnapshot {
            packets: self.runtime.packets.load(Ordering::Relaxed),
            bytes_rx: self.runtime.bytes_rx.load(Ordering::Relaxed),
            bytes_tx: self.runtime.bytes_tx.load(Ordering::Relaxed),
        }
    }

    /// 停止监听并在有界截止时间内等待全部连接/任务退出。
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

/// TCP 监听循环：通过信号量限制最大并发连接数，取消后回收所有连接任务。
async fn run_tcp_loop(listener: TcpListener, runtime: Arc<EchoRuntime>, cancel: CancellationToken) {
    let semaphore = Arc::new(Semaphore::new(MAX_ECHO_TCP_CONNS));
    let mut conns = JoinSet::new();

    loop {
        while conns.try_join_next().is_some() {}
        let accepted = tokio::select! {
            _ = cancel.cancelled() => break,
            res = listener.accept() => res,
        };
        let Ok((stream, peer)) = accepted else {
            continue;
        };
        let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let conn_rt = Arc::clone(&runtime);
        let conn_cancel = cancel.child_token();
        conns.spawn(async move {
            let _permit = permit;
            handle_tcp_conn(stream, peer, conn_rt, conn_cancel).await;
        });
    }

    while conns.join_next().await.is_some() {}
}

/// 单个 TCP 连接读写循环，具备空闲超时与取消感知。
async fn handle_tcp_conn(
    mut stream: TcpStream,
    peer: SocketAddr,
    runtime: Arc<EchoRuntime>,
    cancel: CancellationToken,
) {
    let mut buf = vec![0u8; ECHO_BUFFER_BYTES];
    loop {
        let read_res = tokio::select! {
            _ = cancel.cancelled() => break,
            res = tokio::time::timeout(ECHO_TCP_IDLE_TIMEOUT, stream.read(&mut buf)) => res,
        };
        let Ok(Ok(n)) = read_res else {
            break;
        };
        if n == 0 {
            break;
        }
        let payload = &buf[..n];
        let mut tx_bytes = 0u64;
        if runtime.echo_back {
            if stream.write_all(payload).await.is_err() {
                break;
            }
            tx_bytes = n as u64;
        }
        record_packet(&runtime, peer, payload, tx_bytes);
    }
}

/// UDP 数据报接收循环，支持回显与静默丢弃两种模式。
async fn run_udp_loop(socket: UdpSocket, runtime: Arc<EchoRuntime>, cancel: CancellationToken) {
    let mut buf = vec![0u8; ECHO_BUFFER_BYTES];
    loop {
        let recv_res = tokio::select! {
            _ = cancel.cancelled() => break,
            res = socket.recv_from(&mut buf) => res,
        };
        let Ok((n, peer)) = recv_res else {
            continue;
        };
        let payload = &buf[..n];
        let mut tx_bytes = 0u64;
        if runtime.echo_back && socket.send_to(payload, peer).await.is_ok() {
            tx_bytes = n as u64;
        }
        record_packet(&runtime, peer, payload, tx_bytes);
    }
}

/// 更新收发统计并追加脱敏预览日志。
fn record_packet(runtime: &EchoRuntime, peer: SocketAddr, payload: &[u8], tx_bytes: u64) {
    runtime.packets.fetch_add(1, Ordering::Relaxed);
    runtime
        .bytes_rx
        .fetch_add(payload.len() as u64, Ordering::Relaxed);
    runtime.bytes_tx.fetch_add(tx_bytes, Ordering::Relaxed);

    let proto = match runtime.protocol {
        EchoProtocol::Tcp => "TCP",
        EchoProtocol::Udp => "UDP",
    };
    let mode = if runtime.echo_back { "ECHO" } else { "SINK" };
    let preview = sanitize_payload_preview(payload);
    let summary = format!("{} · {}", format_bytes(payload.len() as u64), preview);
    let group = format!("{proto}/{mode}");
    let hint = format!("{peer} · rx={} tx={}", payload.len(), tx_bytes);
    if let Ok(mut logs) = runtime.logs.lock() {
        logs.push(group, summary, hint);
    }
    runtime
        .change_tx
        .send_modify(|rev| *rev = rev.saturating_add(1));
}
