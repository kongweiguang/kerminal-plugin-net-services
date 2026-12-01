//! 纯 Rust RFC 1350 / 2347 / 2348 / 2349 UDP TFTP 服务器。
//! @author kongweiguang
//!
//! 严格实现每传输独立临时端口（TID）模型、选项协商（`blksize`、`tsize`、`timeout`）、
//! 超时重传（最多 5 次）与有界并发会话（最多 16 路）；写入（WRQ）默认关闭，开启后通过
//! 共享沙箱的隐藏临时文件与原子无覆盖提交保证安全，停止或异常时自动清理临时文件。

use std::{
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::{
    net::UdpSocket,
    sync::{Semaphore, watch},
    task::{JoinHandle, JoinSet},
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{
        MAX_TFTP_SESSIONS, MAX_TFTP_WRITE_BYTES, TFTP_DEFAULT_BLKSIZE, TFTP_DEFAULT_TIMEOUT_SECS,
        TFTP_MAX_BLKSIZE, TFTP_MAX_RETRIES, TFTP_MAX_TIMEOUT_SECS, TFTP_MIN_BLKSIZE,
        TFTP_MIN_TIMEOUT_SECS,
    },
    error::{AppError, AppResult, ErrorKind},
    l10n::{Key, format_bytes},
    logs::ActivityLog,
    sandbox::{self, ResolveError, TempWriteGuard, WritePrepareError},
};

const OP_RRQ: u16 = 1;
const OP_WRQ: u16 = 2;
const OP_DATA: u16 = 3;
const OP_ACK: u16 = 4;
const OP_ERROR: u16 = 5;
const OP_OACK: u16 = 6;

const ERR_NOT_DEFINED: u16 = 0;
const ERR_FILE_NOT_FOUND: u16 = 1;
const ERR_ACCESS_VIOLATION: u16 = 2;
const ERR_DISK_FULL: u16 = 3;
const ERR_ILLEGAL_OP: u16 = 4;
const ERR_UNKNOWN_TID: u16 = 5;
const ERR_FILE_EXISTS: u16 = 6;

/// TFTP 服务启动配置。
#[derive(Clone, Debug)]
pub struct TftpConfig {
    pub root_dir: PathBuf,
    pub bind_ip: IpAddr,
    pub port: u16,
    pub allow_write: bool,
}

/// TFTP 运行期统计快照。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TftpStatsSnapshot {
    pub rrq_count: u64,
    pub wrq_count: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
}

struct TftpRuntime {
    canonical_root: PathBuf,
    allow_write: bool,
    ephemeral_bind_ip: IpAddr,
    rrq_count: AtomicU64,
    wrq_count: AtomicU64,
    bytes_tx: AtomicU64,
    bytes_rx: AtomicU64,
    logs: Arc<Mutex<ActivityLog>>,
    change_tx: watch::Sender<u64>,
}

/// 正在运行的 TFTP 服务句柄。
pub struct RunningTftp {
    pub bound: SocketAddr,
    pub canonical_root: PathBuf,
    pub allow_write: bool,
    runtime: Arc<TftpRuntime>,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl RunningTftp {
    /// 启动 UDP TFTP 服务；若绑定 69 端口权限不足则返回明确提示。
    pub async fn start(
        config: TftpConfig,
        logs: Arc<Mutex<ActivityLog>>,
        change_tx: watch::Sender<u64>,
    ) -> AppResult<Self> {
        let canonical_root = sandbox::verify_root_dir(&config.root_dir)?;
        let addr = SocketAddr::new(config.bind_ip, config.port);
        let socket = UdpSocket::bind(addr).await.map_err(|err| {
            if err.kind() == io::ErrorKind::PermissionDenied && config.port == 69 {
                AppError::new(ErrorKind::PermissionDenied, Key::ErrorTftpPort69Permission)
            } else {
                AppError::with_detail(ErrorKind::BindFailed, Key::ErrorBindFailed, err.to_string())
            }
        })?;
        let bound = socket
            .local_addr()
            .map_err(|_| AppError::new(ErrorKind::Internal, Key::ErrorInternal))?;

        let ephemeral_bind_ip = if bound.ip().is_unspecified() {
            match bound.ip() {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            }
        } else {
            bound.ip()
        };

        let runtime = Arc::new(TftpRuntime {
            canonical_root: canonical_root.clone(),
            allow_write: config.allow_write,
            ephemeral_bind_ip,
            rrq_count: AtomicU64::new(0),
            wrq_count: AtomicU64::new(0),
            bytes_tx: AtomicU64::new(0),
            bytes_rx: AtomicU64::new(0),
            logs,
            change_tx,
        });

        let cancel = CancellationToken::new();
        let listener_cancel = cancel.clone();
        let listener_rt = Arc::clone(&runtime);
        let task = tokio::spawn(async move {
            run_listener(socket, listener_rt, listener_cancel).await;
        });

        Ok(Self {
            bound,
            canonical_root,
            allow_write: config.allow_write,
            runtime,
            cancel,
            task,
        })
    }

    /// 获取当前读取/写入次数与流量统计。
    pub fn stats(&self) -> TftpStatsSnapshot {
        TftpStatsSnapshot {
            rrq_count: self.runtime.rrq_count.load(Ordering::Relaxed),
            wrq_count: self.runtime.wrq_count.load(Ordering::Relaxed),
            bytes_tx: self.runtime.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.runtime.bytes_rx.load(Ordering::Relaxed),
        }
    }

    /// 取消监听并在有界时间内回收全部在途传输会话（确保未提交临时文件全部清理）。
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

/// 主监听循环：分发 RRQ/WRQ 至独立临时端口任务，并在取消后统一等待在途传输回收。
async fn run_listener(socket: UdpSocket, runtime: Arc<TftpRuntime>, cancel: CancellationToken) {
    let semaphore = Arc::new(Semaphore::new(MAX_TFTP_SESSIONS));
    let mut sessions = JoinSet::new();
    let mut buf = vec![0u8; 2048];

    loop {
        while sessions.try_join_next().is_some() {}
        let recv = tokio::select! {
            _ = cancel.cancelled() => break,
            res = socket.recv_from(&mut buf) => res,
        };
        let Ok((len, peer)) = recv else {
            continue;
        };
        let packet = &buf[..len];
        let Some(req) = parse_request_packet(packet) else {
            let _ = send_error(&socket, peer, ERR_ILLEGAL_OP, "Illegal TFTP operation").await;
            continue;
        };

        let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
            let _ = send_error(&socket, peer, ERR_NOT_DEFINED, "Server busy").await;
            continue;
        };

        let session_rt = Arc::clone(&runtime);
        let session_cancel = cancel.child_token();
        sessions.spawn(async move {
            let _permit = permit;
            match req.opcode {
                OP_RRQ => handle_rrq(session_rt, peer, req, session_cancel).await,
                OP_WRQ => handle_wrq(session_rt, peer, req, session_cancel).await,
                _ => {}
            }
        });
    }

    // 取消后等待所有子传输退出，使 TempWriteGuard 正常 Drop 清理临时文件。
    while sessions.join_next().await.is_some() {}
}

#[derive(Debug)]
struct TftpRequest {
    opcode: u16,
    filename: String,
    blksize: usize,
    blksize_negotiated: bool,
    tsize: Option<u64>,
    timeout_secs: u64,
    timeout_negotiated: bool,
}

/// 解析 RRQ / WRQ 报文及可选 RFC 2347 扩展参数。
fn parse_request_packet(packet: &[u8]) -> Option<TftpRequest> {
    if packet.len() < 4 {
        return None;
    }
    let opcode = u16::from_be_bytes([packet[0], packet[1]]);
    if opcode != OP_RRQ && opcode != OP_WRQ {
        return None;
    }
    let fields: Vec<&[u8]> = packet[2..].split(|&b| b == 0).collect();
    // 报文末尾必须以 NUL 结尾，至少包含 filename\0mode\0。
    if fields.len() < 3 || !packet.ends_with(&[0]) {
        return None;
    }
    let filename = std::str::from_utf8(fields[0]).ok()?.to_owned();
    let mode = std::str::from_utf8(fields[1]).ok()?.to_ascii_lowercase();
    if mode != "octet" && mode != "netascii" {
        return None;
    }

    let mut blksize = TFTP_DEFAULT_BLKSIZE;
    let mut blksize_negotiated = false;
    let mut tsize = None;
    let mut timeout_secs = TFTP_DEFAULT_TIMEOUT_SECS;
    let mut timeout_negotiated = false;

    let opt_slice = &fields[2..fields.len() - 1];
    let mut idx = 0;
    while idx + 1 < opt_slice.len() {
        let key = std::str::from_utf8(opt_slice[idx])
            .ok()
            .map(|s| s.to_ascii_lowercase());
        let val = std::str::from_utf8(opt_slice[idx + 1]).ok();
        if let (Some(k), Some(v)) = (key, val) {
            match k.as_str() {
                "blksize" => {
                    if let Ok(parsed) = v.parse::<usize>()
                        && parsed >= TFTP_MIN_BLKSIZE
                    {
                        blksize = parsed.min(TFTP_MAX_BLKSIZE);
                        blksize_negotiated = true;
                    }
                }
                "tsize" => {
                    if let Ok(parsed) = v.parse::<u64>() {
                        tsize = Some(parsed);
                    }
                }
                "timeout" => {
                    if let Ok(parsed) = v.parse::<u64>()
                        && (TFTP_MIN_TIMEOUT_SECS..=TFTP_MAX_TIMEOUT_SECS).contains(&parsed)
                    {
                        timeout_secs = parsed;
                        timeout_negotiated = true;
                    }
                }
                _ => {}
            }
        }
        idx += 2;
    }

    Some(TftpRequest {
        opcode,
        filename,
        blksize,
        blksize_negotiated,
        tsize,
        timeout_secs,
        timeout_negotiated,
    })
}

/// 处理单个 RRQ 读取传输，使用独立临时 UDP 端口满足 RFC 1350 TID 规范。
async fn handle_rrq(
    runtime: Arc<TftpRuntime>,
    peer: SocketAddr,
    req: TftpRequest,
    cancel: CancellationToken,
) {
    let Ok(socket) = UdpSocket::bind(SocketAddr::new(runtime.ephemeral_bind_ip, 0)).await else {
        return;
    };

    let segments = match sandbox::normalize_rel_path(&req.filename) {
        Ok(segs) => segs,
        Err(_) => {
            let _ = send_error(&socket, peer, ERR_ACCESS_VIOLATION, "Access violation").await;
            record_transfer(&runtime, "RRQ", &req.filename, "ERR", 0, peer);
            return;
        }
    };

    let resolved = match sandbox::resolve_existing_path(&runtime.canonical_root, &segments, false) {
        Ok(path) => path,
        Err(ResolveError::NotFound) => {
            let _ = send_error(&socket, peer, ERR_FILE_NOT_FOUND, "File not found").await;
            record_transfer(&runtime, "RRQ", &req.filename, "404", 0, peer);
            return;
        }
        Err(ResolveError::Forbidden) => {
            let _ = send_error(&socket, peer, ERR_ACCESS_VIOLATION, "Access violation").await;
            record_transfer(&runtime, "RRQ", &req.filename, "403", 0, peer);
            return;
        }
    };

    let mut file = match std::fs::File::open(&resolved) {
        Ok(file) => file,
        Err(_) => {
            let _ = send_error(&socket, peer, ERR_ACCESS_VIOLATION, "Cannot open file").await;
            return;
        }
    };
    let file_len = match file.metadata() {
        Ok(meta) if meta.is_file() => meta.len(),
        _ => {
            let _ = send_error(&socket, peer, ERR_ACCESS_VIOLATION, "Not a regular file").await;
            return;
        }
    };

    let timeout = Duration::from_secs(req.timeout_secs);
    let mut oack_options: Vec<(&str, String)> = Vec::new();
    if req.blksize_negotiated {
        oack_options.push(("blksize", req.blksize.to_string()));
    }
    if req.tsize.is_some() {
        oack_options.push(("tsize", file_len.to_string()));
    }
    if req.timeout_negotiated {
        oack_options.push(("timeout", req.timeout_secs.to_string()));
    }

    if !oack_options.is_empty() {
        let oack = build_oack(&oack_options);
        if !send_and_wait_ack(&socket, peer, &oack, 0, timeout, &cancel).await {
            record_transfer(&runtime, "RRQ", &req.filename, "TIMEOUT", 0, peer);
            return;
        }
    }

    let mut block: u16 = 1;
    let mut chunk = vec![0u8; req.blksize];
    let mut total_sent: u64 = 0;

    loop {
        let read_len = match read_full_chunk(&mut file, &mut chunk) {
            Ok(n) => n,
            Err(_) => {
                let _ = send_error(&socket, peer, ERR_NOT_DEFINED, "Read error").await;
                record_transfer(&runtime, "RRQ", &req.filename, "ERR", total_sent, peer);
                return;
            }
        };

        let mut packet = Vec::with_capacity(4 + read_len);
        packet.extend_from_slice(&OP_DATA.to_be_bytes());
        packet.extend_from_slice(&block.to_be_bytes());
        packet.extend_from_slice(&chunk[..read_len]);

        if !send_and_wait_ack(&socket, peer, &packet, block, timeout, &cancel).await {
            record_transfer(&runtime, "RRQ", &req.filename, "ABORT", total_sent, peer);
            return;
        }

        total_sent = total_sent.saturating_add(read_len as u64);
        if read_len < req.blksize {
            break;
        }
        block = block.wrapping_add(1);
    }

    runtime.rrq_count.fetch_add(1, Ordering::Relaxed);
    runtime.bytes_tx.fetch_add(total_sent, Ordering::Relaxed);
    record_transfer(&runtime, "RRQ", &req.filename, "OK", total_sent, peer);
}

/// 处理单个 WRQ 写入传输：默认拒绝，开启时通过隐藏临时文件与原子无覆盖提交落盘。
async fn handle_wrq(
    runtime: Arc<TftpRuntime>,
    peer: SocketAddr,
    req: TftpRequest,
    cancel: CancellationToken,
) {
    let Ok(socket) = UdpSocket::bind(SocketAddr::new(runtime.ephemeral_bind_ip, 0)).await else {
        return;
    };

    if !runtime.allow_write {
        let _ = send_error(&socket, peer, ERR_ACCESS_VIOLATION, "Write disabled").await;
        record_transfer(&runtime, "WRQ", &req.filename, "DENIED", 0, peer);
        return;
    }

    if let Some(declared_size) = req.tsize
        && declared_size > MAX_TFTP_WRITE_BYTES
    {
        let _ = send_error(
            &socket,
            peer,
            ERR_DISK_FULL,
            "File size exceeds 64 MiB limit",
        )
        .await;
        record_transfer(&runtime, "WRQ", &req.filename, "LIMIT", 0, peer);
        return;
    }

    let (guard, mut file) = match TempWriteGuard::prepare(&runtime.canonical_root, &req.filename) {
        Ok(pair) => pair,
        Err(WritePrepareError::AlreadyExists) => {
            let _ = send_error(&socket, peer, ERR_FILE_EXISTS, "File already exists").await;
            record_transfer(&runtime, "WRQ", &req.filename, "EXISTS", 0, peer);
            return;
        }
        Err(WritePrepareError::ParentMissing) => {
            let _ = send_error(&socket, peer, ERR_FILE_NOT_FOUND, "Directory not found").await;
            record_transfer(&runtime, "WRQ", &req.filename, "404", 0, peer);
            return;
        }
        Err(WritePrepareError::Forbidden) => {
            let _ = send_error(&socket, peer, ERR_ACCESS_VIOLATION, "Access violation").await;
            record_transfer(&runtime, "WRQ", &req.filename, "403", 0, peer);
            return;
        }
        Err(WritePrepareError::Io(_)) => {
            let _ = send_error(&socket, peer, ERR_NOT_DEFINED, "Cannot create temp file").await;
            record_transfer(&runtime, "WRQ", &req.filename, "ERR", 0, peer);
            return;
        }
    };

    let timeout = Duration::from_secs(req.timeout_secs);
    let mut oack_options: Vec<(&str, String)> = Vec::new();
    if req.blksize_negotiated {
        oack_options.push(("blksize", req.blksize.to_string()));
    }
    if let Some(size) = req.tsize {
        oack_options.push(("tsize", size.to_string()));
    }
    if req.timeout_negotiated {
        oack_options.push(("timeout", req.timeout_secs.to_string()));
    }

    let mut last_ack = if !oack_options.is_empty() {
        build_oack(&oack_options)
    } else {
        build_ack(0)
    };

    if socket.send_to(&last_ack, peer).await.is_err() {
        return;
    }

    let mut expected_block: u16 = 1;
    let mut total_rx: u64 = 0;
    let mut recv_buf = vec![0u8; 4 + req.blksize + 64];

    loop {
        let data = match recv_data_with_retry(
            &socket,
            peer,
            &last_ack,
            expected_block,
            timeout,
            &mut recv_buf,
            &cancel,
        )
        .await
        {
            Some(data) => data,
            None => {
                // `guard` 在此处离开作用域并自动删除隐藏临时文件。
                record_transfer(&runtime, "WRQ", &req.filename, "ABORT", total_rx, peer);
                return;
            }
        };

        let next_total = total_rx.saturating_add(data.len() as u64);
        if next_total > MAX_TFTP_WRITE_BYTES {
            let _ = send_error(
                &socket,
                peer,
                ERR_DISK_FULL,
                "File size exceeds 64 MiB limit",
            )
            .await;
            record_transfer(&runtime, "WRQ", &req.filename, "LIMIT", total_rx, peer);
            return;
        }

        if file.write_all(&data).is_err() {
            let _ = send_error(&socket, peer, ERR_DISK_FULL, "Write error").await;
            record_transfer(&runtime, "WRQ", &req.filename, "ERR", total_rx, peer);
            return;
        }
        total_rx = next_total;

        let ack = build_ack(expected_block);
        let is_final = data.len() < req.blksize;
        if is_final {
            if file.flush().is_err() {
                let _ = send_error(&socket, peer, ERR_DISK_FULL, "Flush error").await;
                record_transfer(&runtime, "WRQ", &req.filename, "ERR", total_rx, peer);
                return;
            }
            drop(file);
            match guard.commit() {
                Ok(_) => {
                    let _ = socket.send_to(&ack, peer).await;
                    runtime.wrq_count.fetch_add(1, Ordering::Relaxed);
                    runtime.bytes_rx.fetch_add(total_rx, Ordering::Relaxed);
                    record_transfer(&runtime, "WRQ", &req.filename, "OK", total_rx, peer);
                }
                Err(WritePrepareError::AlreadyExists) => {
                    let _ = send_error(&socket, peer, ERR_FILE_EXISTS, "File already exists").await;
                    record_transfer(&runtime, "WRQ", &req.filename, "EXISTS", total_rx, peer);
                }
                Err(_) => {
                    let _ =
                        send_error(&socket, peer, ERR_ACCESS_VIOLATION, "Commit rejected").await;
                    record_transfer(&runtime, "WRQ", &req.filename, "ERR", total_rx, peer);
                }
            }
            return;
        }

        if socket.send_to(&ack, peer).await.is_err() {
            return;
        }
        last_ack = ack;
        expected_block = expected_block.wrapping_add(1);
    }
}

/// 发送 DATA/OACK 并等待目标对端的匹配 ACK，超时后最多重传 `TFTP_MAX_RETRIES` 次。
async fn send_and_wait_ack(
    socket: &UdpSocket,
    peer: SocketAddr,
    packet: &[u8],
    expected_block: u16,
    timeout: Duration,
    cancel: &CancellationToken,
) -> bool {
    let mut ack_buf = [0u8; 516];
    for attempt in 0..=TFTP_MAX_RETRIES {
        if attempt > 0 && cancel.is_cancelled() {
            return false;
        }
        if socket.send_to(packet, peer).await.is_err() {
            return false;
        }
        let deadline = tokio::time::Instant::now() + timeout;
        while let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) {
            let recv = tokio::select! {
                _ = cancel.cancelled() => return false,
                res = tokio::time::timeout(remaining, socket.recv_from(&mut ack_buf)) => res,
            };
            let Ok(Ok((len, src))) = recv else {
                break;
            };
            if src != peer {
                let _ = send_error(socket, src, ERR_UNKNOWN_TID, "Unknown transfer ID").await;
                continue;
            }
            if len < 4 {
                continue;
            }
            let op = u16::from_be_bytes([ack_buf[0], ack_buf[1]]);
            if op == OP_ERROR {
                return false;
            }
            if op == OP_ACK {
                let ack_block = u16::from_be_bytes([ack_buf[2], ack_buf[3]]);
                if ack_block == expected_block {
                    return true;
                }
            }
        }
    }
    false
}

/// 等待目标对端的下一块 DATA 报文，超时重发上一个 ACK/OACK（最多 `TFTP_MAX_RETRIES` 次）。
async fn recv_data_with_retry(
    socket: &UdpSocket,
    peer: SocketAddr,
    last_ack: &[u8],
    expected_block: u16,
    timeout: Duration,
    recv_buf: &mut [u8],
    cancel: &CancellationToken,
) -> Option<Vec<u8>> {
    for attempt in 0..=TFTP_MAX_RETRIES {
        if attempt > 0 && (cancel.is_cancelled() || socket.send_to(last_ack, peer).await.is_err()) {
            return None;
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.checked_duration_since(tokio::time::Instant::now())?;
            let recv = tokio::select! {
                _ = cancel.cancelled() => return None,
                res = tokio::time::timeout(remaining, socket.recv_from(recv_buf)) => res,
            };
            let Ok(Ok((len, src))) = recv else {
                break;
            };
            if src != peer {
                let _ = send_error(socket, src, ERR_UNKNOWN_TID, "Unknown transfer ID").await;
                continue;
            }
            if len < 4 {
                continue;
            }
            let op = u16::from_be_bytes([recv_buf[0], recv_buf[1]]);
            if op == OP_ERROR {
                return None;
            }
            if op == OP_DATA {
                let block = u16::from_be_bytes([recv_buf[2], recv_buf[3]]);
                if block == expected_block {
                    return Some(recv_buf[4..len].to_vec());
                }
                if block == expected_block.wrapping_sub(1) {
                    let _ = socket.send_to(last_ack, peer).await;
                }
            }
        }
    }
    None
}

/// 从文件读满单个 TFTP 块，直到遇到 EOF，避免短读把文件错误截断为最后一块。
fn read_full_chunk(file: &mut std::fs::File, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = file.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

fn build_ack(block: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(4);
    pkt.extend_from_slice(&OP_ACK.to_be_bytes());
    pkt.extend_from_slice(&block.to_be_bytes());
    pkt
}

fn build_oack(options: &[(&str, String)]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(32);
    pkt.extend_from_slice(&OP_OACK.to_be_bytes());
    for (k, v) in options {
        pkt.extend_from_slice(k.as_bytes());
        pkt.push(0);
        pkt.extend_from_slice(v.as_bytes());
        pkt.push(0);
    }
    pkt
}

async fn send_error(socket: &UdpSocket, peer: SocketAddr, code: u16, msg: &str) -> io::Result<()> {
    let mut pkt = Vec::with_capacity(5 + msg.len());
    pkt.extend_from_slice(&OP_ERROR.to_be_bytes());
    pkt.extend_from_slice(&code.to_be_bytes());
    pkt.extend_from_slice(msg.as_bytes());
    pkt.push(0);
    socket.send_to(&pkt, peer).await.map(|_| ())
}

fn record_transfer(
    runtime: &TftpRuntime,
    op: &str,
    filename: &str,
    status: &str,
    bytes: u64,
    peer: SocketAddr,
) {
    let summary = format!("{op} {filename} · {status} · {}", format_bytes(bytes));
    let hint = format!("{} · {op} {filename}", peer.ip());
    if let Ok(mut logs) = runtime.logs.lock() {
        logs.push(op.to_owned(), summary, hint);
    }
    runtime
        .change_tx
        .send_modify(|rev| *rev = rev.saturating_add(1));
}
