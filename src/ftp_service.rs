//! 纯 Rust 零外部依赖 RFC 959 / 2428 FTP 文件服务（被动模式 PASV / EPSV）。
//! @author kongweiguang
//!
//! 复用 `tokio::net::TcpListener`、`tokio::io` 与共享路径沙箱 `sandbox.rs`：
//! - 支持匿名模式（默认开启）与账号密码模式（空密码时自动生成 8 位一次性随机口令，永不落盘）；
//! - 默认只读；开启写入后允许 `STOR` 上传但不覆盖已有文件，单文件上限 256 MiB，先写隐藏临时文件再原子提交；
//! - 被动数据连接绑定于同监听 IP 的临时端口 `0`，仅接受与控制连接相同客户端 IP 的接入，30s 超时自动回收。

use std::{
    collections::hash_map::RandomState,
    fs,
    hash::{BuildHasher, Hasher},
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    task::{JoinHandle, JoinSet},
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{
        DEFAULT_FTP_USERNAME, FTP_CONTROL_IDLE_TIMEOUT, FTP_DATA_TIMEOUT, FTP_MAX_CMD_LINE_BYTES,
        MAX_FTP_CONNS, MAX_FTP_WRITE_BYTES,
    },
    error::{AppError, AppResult, ErrorKind},
    l10n::{Key, format_bytes},
    logs::ActivityLog,
    sandbox::{self, ResolveError, TempWriteGuard, WritePrepareError},
};

static PASSWORD_COUNTER: AtomicU64 = AtomicU64::new(1);

/// FTP 服务启动配置。
#[derive(Clone, Debug)]
pub struct FtpConfig {
    pub root_dir: PathBuf,
    pub bind_ip: IpAddr,
    pub port: u16,
    pub allow_write: bool,
    pub anonymous: bool,
    pub username: String,
    pub password: String,
}

/// FTP 运行期统计快照。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FtpStatsSnapshot {
    pub retr_count: u64,
    pub stor_count: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
}

struct FtpRuntime {
    canonical_root: PathBuf,
    allow_write: bool,
    anonymous: bool,
    username: String,
    password: String,
    retr_count: AtomicU64,
    stor_count: AtomicU64,
    bytes_tx: AtomicU64,
    bytes_rx: AtomicU64,
    logs: Arc<Mutex<ActivityLog>>,
    change_tx: watch::Sender<u64>,
}

/// 正在运行的 FTP 服务句柄。
pub struct RunningFtp {
    pub bound: SocketAddr,
    pub canonical_root: PathBuf,
    pub allow_write: bool,
    pub anonymous: bool,
    pub username: String,
    /// 非匿名模式下的生效口令（仅保存在运行期内存中，绝不写入持久化快照或日志）。
    pub password: String,
    runtime: Arc<FtpRuntime>,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl RunningFtp {
    /// 启动 FTP 服务：校验根目录、生成必要的一次性随机口令并监听 TCP 控制端口。
    pub async fn start(
        config: FtpConfig,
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

        let username = {
            let trimmed = config.username.trim();
            if trimmed.is_empty() {
                DEFAULT_FTP_USERNAME.to_owned()
            } else {
                trimmed.to_owned()
            }
        };
        let password = if config.anonymous {
            String::new()
        } else if config.password.is_empty() {
            generate_one_time_password(8)
        } else {
            config.password.clone()
        };

        let runtime = Arc::new(FtpRuntime {
            canonical_root: canonical_root.clone(),
            allow_write: config.allow_write,
            anonymous: config.anonymous,
            username: username.clone(),
            password: password.clone(),
            retr_count: AtomicU64::new(0),
            stor_count: AtomicU64::new(0),
            bytes_tx: AtomicU64::new(0),
            bytes_rx: AtomicU64::new(0),
            logs,
            change_tx,
        });

        let cancel = CancellationToken::new();
        let loop_cancel = cancel.clone();
        let loop_rt = Arc::clone(&runtime);
        let task = tokio::spawn(async move {
            run_ftp_listener(listener, loop_rt, loop_cancel).await;
        });

        Ok(Self {
            bound,
            canonical_root,
            allow_write: config.allow_write,
            anonymous: config.anonymous,
            username,
            password,
            runtime,
            cancel,
            task,
        })
    }

    /// 读取当前下载/上传计数与传输字节数。
    pub fn stats(&self) -> FtpStatsSnapshot {
        FtpStatsSnapshot {
            retr_count: self.runtime.retr_count.load(Ordering::Relaxed),
            stor_count: self.runtime.stor_count.load(Ordering::Relaxed),
            bytes_tx: self.runtime.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.runtime.bytes_rx.load(Ordering::Relaxed),
        }
    }

    /// 停止监听并在有界截止时间内等待全部控制与数据会话退出（确保在途临时文件清理）。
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

/// 生成不含易混淆符号的 8 位安全随机字母数字一次性口令（纯 `std`，基于 OS 随机种子）。
fn generate_one_time_password(len: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut out = String::with_capacity(len);
    for idx in 0..len {
        let state = RandomState::new();
        let mut hasher = state.build_hasher();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = PASSWORD_COUNTER.fetch_add(1, Ordering::Relaxed);
        hasher.write_u128(nanos);
        hasher.write_u64(seq);
        hasher.write_usize(idx);
        let pick = (hasher.finish() as usize) % ALPHABET.len();
        out.push(ALPHABET[pick] as char);
    }
    out
}

/// 常量时间字节比较，避免口令校验暴露逐字符耗时差异。
fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let max_len = ab.len().max(bb.len());
    let mut diff = ab.len() ^ bb.len();
    for idx in 0..max_len {
        let lhs = ab.get(idx).copied().unwrap_or(0);
        let rhs = bb.get(idx).copied().unwrap_or(0);
        diff |= usize::from(lhs ^ rhs);
    }
    diff == 0
}

/// 主控制端口监听循环：通过信号量限制并发连接数为 8，取消后回收全部会话。
async fn run_ftp_listener(
    listener: TcpListener,
    runtime: Arc<FtpRuntime>,
    cancel: CancellationToken,
) {
    let semaphore = Arc::new(Semaphore::new(MAX_FTP_CONNS));
    let mut sessions = JoinSet::new();

    loop {
        while sessions.try_join_next().is_some() {}
        let accepted = tokio::select! {
            _ = cancel.cancelled() => break,
            res = listener.accept() => res,
        };
        let Ok((mut stream, peer)) = accepted else {
            continue;
        };
        let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
            let _ = stream
                .write_all(b"421 Too many concurrent connections\r\n")
                .await;
            drop(stream);
            continue;
        };
        let session_rt = Arc::clone(&runtime);
        let session_cancel = cancel.child_token();
        sessions.spawn(async move {
            let _permit = permit;
            handle_ftp_session(stream, peer, session_rt, session_cancel).await;
        });
    }

    while sessions.join_next().await.is_some() {}
}

struct SessionState {
    peer: SocketAddr,
    local_ip: IpAddr,
    pending_user: Option<String>,
    authenticated: bool,
    cwd: Vec<String>,
    pasv_listener: Option<TcpListener>,
}

/// 处理单个 FTP 控制连接命令循环。
async fn handle_ftp_session(
    stream: TcpStream,
    peer: SocketAddr,
    runtime: Arc<FtpRuntime>,
    cancel: CancellationToken,
) {
    let Ok(local_addr) = stream.local_addr() else {
        return;
    };
    let (read_half, mut writer) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    if send_reply(&mut writer, "220 Kerminal Local FTP Server Ready")
        .await
        .is_err()
    {
        return;
    }

    let mut state = SessionState {
        peer,
        local_ip: local_addr.ip(),
        pending_user: None,
        authenticated: false,
        cwd: Vec::new(),
        pasv_listener: None,
    };

    loop {
        let line = match read_ftp_line(&mut reader, &cancel).await {
            Ok(Some(line)) => line,
            Ok(None) | Err(_) => break,
        };
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            continue;
        }
        let (cmd_raw, arg_raw) = match trimmed.split_once(' ') {
            Some((c, a)) => (c, a.trim_start()),
            None => (trimmed, ""),
        };
        let cmd = cmd_raw.to_ascii_uppercase();

        let keep_open = match cmd.as_str() {
            "USER" => {
                state.authenticated = false;
                state.pending_user = Some(arg_raw.trim().to_owned());
                if runtime.anonymous {
                    send_reply(&mut writer, "331 Anonymous login ok, send password").await
                } else {
                    send_reply(&mut writer, "331 Password required").await
                }
                .is_ok()
            }
            "PASS" => {
                let user = state.pending_user.as_deref().unwrap_or("");
                let ok = if runtime.anonymous {
                    user.eq_ignore_ascii_case("anonymous") || user.eq_ignore_ascii_case("ftp")
                } else {
                    user == runtime.username && constant_time_eq(arg_raw, &runtime.password)
                };
                if ok {
                    state.authenticated = true;
                    send_reply(&mut writer, "230 User logged in").await.is_ok()
                } else {
                    state.authenticated = false;
                    send_reply(&mut writer, "530 Login incorrect").await.is_ok()
                }
            }
            "SYST" => send_reply(&mut writer, "215 UNIX Type: L8").await.is_ok(),
            "FEAT" => writer
                .write_all(b"211-Features:\r\n EPSV\r\n PASV\r\n SIZE\r\n UTF8\r\n211 End\r\n")
                .await
                .is_ok(),
            "OPTS" => {
                if arg_raw.eq_ignore_ascii_case("UTF8 ON") {
                    send_reply(&mut writer, "200 UTF8 set to on").await.is_ok()
                } else {
                    send_reply(&mut writer, "501 Option not supported")
                        .await
                        .is_ok()
                }
            }
            "NOOP" => send_reply(&mut writer, "200 NOOP ok").await.is_ok(),
            "QUIT" => {
                let _ = send_reply(&mut writer, "221 Goodbye").await;
                false
            }
            _ if !state.authenticated => send_reply(&mut writer, "530 Please login first")
                .await
                .is_ok(),
            "TYPE" => {
                let upper = arg_raw.trim().to_ascii_uppercase();
                if upper.starts_with('I') || upper.starts_with('A') || upper.starts_with("L 8") {
                    send_reply(&mut writer, &format!("200 Type set to {upper}"))
                        .await
                        .is_ok()
                } else {
                    send_reply(&mut writer, "504 Unsupported type")
                        .await
                        .is_ok()
                }
            }
            "PWD" | "XPWD" => {
                let vpath = format_virtual_path(&state.cwd);
                let escaped = vpath.replace('"', "\"\"");
                send_reply(
                    &mut writer,
                    &format!("257 \"{escaped}\" is current directory"),
                )
                .await
                .is_ok()
            }
            "CWD" => handle_cwd(&runtime, &mut state, arg_raw, &mut writer).await,
            "CDUP" | "XCUP" => {
                state.cwd.pop();
                send_reply(&mut writer, "250 Directory changed")
                    .await
                    .is_ok()
            }
            "PASV" => handle_pasv(&mut state, &mut writer).await,
            "EPSV" => handle_epsv(&mut state, &mut writer).await,
            "SIZE" => handle_size(&runtime, &state, arg_raw, &mut writer).await,
            "LIST" => handle_list(&runtime, &mut state, arg_raw, false, &mut writer, &cancel).await,
            "NLST" => handle_list(&runtime, &mut state, arg_raw, true, &mut writer, &cancel).await,
            "RETR" => handle_retr(&runtime, &mut state, arg_raw, &mut writer, &cancel).await,
            "STOR" => handle_stor(&runtime, &mut state, arg_raw, &mut writer, &cancel).await,
            _ => send_reply(&mut writer, "502 Command not implemented")
                .await
                .is_ok(),
        };

        if !keep_open {
            break;
        }
    }
}

/// 读取单行有界 FTP 命令（上限 4 KiB），带空闲超时与取消感知。
async fn read_ftp_line(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    cancel: &CancellationToken,
) -> io::Result<Option<String>> {
    let mut buf = Vec::new();
    let deadline = tokio::time::Instant::now() + FTP_CONTROL_IDLE_TIMEOUT;
    loop {
        let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "control idle timeout",
            ));
        };
        let available = tokio::select! {
            _ = cancel.cancelled() => return Ok(None),
            res = tokio::time::timeout(remaining, reader.fill_buf()) => match res {
                Ok(inner) => inner?,
                Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "control idle timeout")),
            }
        };
        if available.is_empty() {
            return if buf.is_empty() {
                Ok(None)
            } else {
                Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
            };
        }
        let newline = available.iter().position(|&b| b == b'\n');
        let take = newline.map(|pos| pos + 1).unwrap_or(available.len());
        if buf.len() + take > FTP_MAX_CMD_LINE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "FTP command line too long",
            ));
        }
        buf.extend_from_slice(&available[..take]);
        reader.consume(take);
        if newline.is_some() {
            let line = String::from_utf8(buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8"))?;
            return Ok(Some(line));
        }
    }
}

async fn send_reply(writer: &mut tokio::net::tcp::OwnedWriteHalf, line: &str) -> io::Result<()> {
    writer.write_all(line.as_bytes()).await?;
    writer.write_all(b"\r\n").await?;
    writer.flush().await
}

fn format_virtual_path(segments: &[String]) -> String {
    if segments.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", segments.join("/"))
    }
}

/// 将 FTP 客户端传入的目录/文件路径解析为严格安全的虚拟段列表。
///
/// 拒绝反斜杠、盘符、控制字符与任何 `.` 开头隐藏段；仅在 `allow_parent_step == true`
///（即 `CWD ..`）时允许单步回退到父目录，且严格禁止越出根目录或组合 `..` 穿越。
fn resolve_ftp_segments(
    cwd: &[String],
    raw: &str,
    allow_parent_step: bool,
) -> Result<Vec<String>, ()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(cwd.to_vec());
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || ch == '\\' || ch == ':')
    {
        return Err(());
    }
    if allow_parent_step && trimmed == ".." {
        if cwd.is_empty() {
            return Err(());
        }
        let mut next = cwd.to_vec();
        next.pop();
        return Ok(next);
    }
    if trimmed == "/" {
        return Ok(Vec::new());
    }

    let (mut base, rest) = if let Some(stripped) = trimmed.strip_prefix('/') {
        (Vec::new(), stripped)
    } else {
        (cwd.to_vec(), trimmed)
    };

    let clean_rest = rest.trim_end_matches('/');
    if clean_rest.is_empty() {
        return Ok(base);
    }
    for seg in clean_rest.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.starts_with('.') {
            return Err(());
        }
        base.push(seg.to_owned());
    }
    Ok(base)
}

async fn handle_cwd(
    runtime: &FtpRuntime,
    state: &mut SessionState,
    arg: &str,
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
) -> bool {
    let Ok(segments) = resolve_ftp_segments(&state.cwd, arg, true) else {
        return send_reply(writer, "550 Access denied").await.is_ok();
    };
    match sandbox::resolve_existing_path(&runtime.canonical_root, &segments, true) {
        Ok(path) if path.is_dir() => {
            state.cwd = segments;
            send_reply(writer, "250 Directory changed").await.is_ok()
        }
        _ => send_reply(writer, "550 Failed to change directory")
            .await
            .is_ok(),
    }
}

async fn handle_pasv(
    state: &mut SessionState,
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
) -> bool {
    let IpAddr::V4(v4) = state.local_ip else {
        return send_reply(writer, "522 Network protocol not supported, use EPSV")
            .await
            .is_ok();
    };
    let Ok(data_listener) = TcpListener::bind(SocketAddr::new(IpAddr::V4(v4), 0)).await else {
        return send_reply(writer, "425 Cannot open passive port")
            .await
            .is_ok();
    };
    let Ok(bound) = data_listener.local_addr() else {
        return send_reply(writer, "425 Cannot resolve passive port")
            .await
            .is_ok();
    };
    state.pasv_listener = Some(data_listener);
    let octets = v4.octets();
    let p1 = bound.port() >> 8;
    let p2 = bound.port() & 0xff;
    send_reply(
        writer,
        &format!(
            "227 Entering Passive Mode ({},{},{},{},{},{})",
            octets[0], octets[1], octets[2], octets[3], p1, p2
        ),
    )
    .await
    .is_ok()
}

async fn handle_epsv(
    state: &mut SessionState,
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
) -> bool {
    let Ok(data_listener) = TcpListener::bind(SocketAddr::new(state.local_ip, 0)).await else {
        return send_reply(writer, "425 Cannot open extended passive port")
            .await
            .is_ok();
    };
    let Ok(bound) = data_listener.local_addr() else {
        return send_reply(writer, "425 Cannot resolve extended passive port")
            .await
            .is_ok();
    };
    state.pasv_listener = Some(data_listener);
    send_reply(
        writer,
        &format!("229 Entering Extended Passive Mode (|||{}|)", bound.port()),
    )
    .await
    .is_ok()
}

/// 接受被动数据连接：仅放行与当前控制连接同一客户端 IP 的连接，并受 30 秒超时与取消约束。
async fn accept_data_stream(
    state: &mut SessionState,
    cancel: &CancellationToken,
) -> Option<TcpStream> {
    let listener = state.pasv_listener.take()?;
    let expected_ip = state.peer.ip();
    let deadline = tokio::time::Instant::now() + FTP_DATA_TIMEOUT;

    while let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) {
        let accepted = tokio::select! {
            _ = cancel.cancelled() => return None,
            res = tokio::time::timeout(remaining, listener.accept()) => res,
        };
        let Ok(Ok((stream, data_peer))) = accepted else {
            return None;
        };
        if data_peer.ip() == expected_ip {
            return Some(stream);
        }
        // 非同一控制连接客户端 IP 的误连/探测立即丢弃，继续等待合法客户端。
        drop(stream);
    }
    None
}

async fn handle_size(
    runtime: &FtpRuntime,
    state: &SessionState,
    arg: &str,
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
) -> bool {
    let Ok(segments) = resolve_ftp_segments(&state.cwd, arg, false) else {
        return send_reply(writer, "550 Access denied").await.is_ok();
    };
    if segments.is_empty() {
        return send_reply(writer, "550 Not a regular file").await.is_ok();
    }
    match sandbox::resolve_existing_path(&runtime.canonical_root, &segments, false) {
        Ok(path) => match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() && !sandbox::is_symlink_or_reparse(&meta) => {
                send_reply(writer, &format!("213 {}", meta.len()))
                    .await
                    .is_ok()
            }
            _ => send_reply(writer, "550 File not found").await.is_ok(),
        },
        Err(ResolveError::NotFound) => send_reply(writer, "550 File not found").await.is_ok(),
        Err(ResolveError::Forbidden) => send_reply(writer, "550 Access denied").await.is_ok(),
    }
}

/// 处理 `LIST` 与 `NLST` 目录列举，自动跳过隐藏项与符号链接/重解析点。
async fn handle_list(
    runtime: &FtpRuntime,
    state: &mut SessionState,
    arg: &str,
    names_only: bool,
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    cancel: &CancellationToken,
) -> bool {
    // 某些传统客户端会发送 `LIST -la` 或 `LIST -a /sub`，剥离前导选项参数。
    let path_arg = strip_list_flags(arg);
    let Ok(segments) = resolve_ftp_segments(&state.cwd, path_arg, false) else {
        state.pasv_listener.take();
        return send_reply(writer, "550 Access denied").await.is_ok();
    };
    let resolved = match sandbox::resolve_existing_path(&runtime.canonical_root, &segments, true) {
        Ok(path) => path,
        Err(ResolveError::NotFound) => {
            state.pasv_listener.take();
            return send_reply(writer, "550 Directory not found").await.is_ok();
        }
        Err(ResolveError::Forbidden) => {
            state.pasv_listener.take();
            return send_reply(writer, "550 Access denied").await.is_ok();
        }
    };
    if state.pasv_listener.is_none() {
        return send_reply(writer, "425 Use PASV or EPSV first")
            .await
            .is_ok();
    }
    let listing = match build_ftp_listing(&resolved, names_only) {
        Ok(text) => text,
        Err(_) => {
            state.pasv_listener.take();
            return send_reply(writer, "550 Failed to read directory")
                .await
                .is_ok();
        }
    };
    if send_reply(writer, "150 Opening ASCII mode data connection")
        .await
        .is_err()
    {
        return false;
    }
    let Some(mut data_stream) = accept_data_stream(state, cancel).await else {
        return send_reply(writer, "425 Cannot open data connection")
            .await
            .is_ok();
    };
    let write_res = tokio::select! {
        _ = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
        res = async {
            data_stream.write_all(listing.as_bytes()).await?;
            data_stream.shutdown().await
        } => res,
    };
    if write_res.is_err() {
        return send_reply(writer, "426 Data connection closed abnormally")
            .await
            .is_ok();
    }
    send_reply(writer, "226 Transfer complete").await.is_ok()
}

/// 处理 `RETR` 文件下载，流式拷贝并更新统计与日志。
async fn handle_retr(
    runtime: &FtpRuntime,
    state: &mut SessionState,
    arg: &str,
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    cancel: &CancellationToken,
) -> bool {
    let Ok(segments) = resolve_ftp_segments(&state.cwd, arg, false) else {
        state.pasv_listener.take();
        return send_reply(writer, "550 Access denied").await.is_ok();
    };
    if segments.is_empty() {
        state.pasv_listener.take();
        return send_reply(writer, "550 Invalid file path").await.is_ok();
    }
    let rel_display = format!("/{}", segments.join("/"));
    let resolved = match sandbox::resolve_existing_path(&runtime.canonical_root, &segments, false) {
        Ok(path) => path,
        Err(ResolveError::NotFound) => {
            state.pasv_listener.take();
            record_transfer(runtime, "RETR", &rel_display, "404", 0, state.peer);
            return send_reply(writer, "550 File not found").await.is_ok();
        }
        Err(ResolveError::Forbidden) => {
            state.pasv_listener.take();
            record_transfer(runtime, "RETR", &rel_display, "403", 0, state.peer);
            return send_reply(writer, "550 Access denied").await.is_ok();
        }
    };
    if state.pasv_listener.is_none() {
        return send_reply(writer, "425 Use PASV or EPSV first")
            .await
            .is_ok();
    }
    let mut file = match tokio::fs::File::open(&resolved).await {
        Ok(file) => file,
        Err(_) => {
            state.pasv_listener.take();
            return send_reply(writer, "550 Cannot open file").await.is_ok();
        }
    };
    if send_reply(writer, "150 Opening binary mode data connection")
        .await
        .is_err()
    {
        return false;
    }
    let Some(mut data_stream) = accept_data_stream(state, cancel).await else {
        return send_reply(writer, "425 Cannot open data connection")
            .await
            .is_ok();
    };

    let copy_res = tokio::select! {
        _ = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
        res = async {
            let copied = tokio::io::copy(&mut file, &mut data_stream).await?;
            data_stream.shutdown().await?;
            Ok::<u64, io::Error>(copied)
        } => res,
    };

    match copy_res {
        Ok(bytes) => {
            runtime.retr_count.fetch_add(1, Ordering::Relaxed);
            runtime.bytes_tx.fetch_add(bytes, Ordering::Relaxed);
            record_transfer(runtime, "RETR", &rel_display, "OK", bytes, state.peer);
            send_reply(writer, "226 Transfer complete").await.is_ok()
        }
        Err(_) => {
            record_transfer(runtime, "RETR", &rel_display, "ABORT", 0, state.peer);
            send_reply(writer, "426 Transfer aborted").await.is_ok()
        }
    }
}

/// 处理 `STOR` 上传：默认拒绝；开启写入时先写隐藏临时文件、限流 256 MiB 并原子无覆盖提交。
async fn handle_stor(
    runtime: &FtpRuntime,
    state: &mut SessionState,
    arg: &str,
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    cancel: &CancellationToken,
) -> bool {
    if !runtime.allow_write {
        state.pasv_listener.take();
        record_transfer(runtime, "STOR", arg, "DENIED", 0, state.peer);
        return send_reply(writer, "550 Write disabled (read-only mode)")
            .await
            .is_ok();
    }
    let Ok(segments) = resolve_ftp_segments(&state.cwd, arg, false) else {
        state.pasv_listener.take();
        record_transfer(runtime, "STOR", arg, "403", 0, state.peer);
        return send_reply(writer, "550 Access denied").await.is_ok();
    };
    if segments.is_empty() {
        state.pasv_listener.take();
        return send_reply(writer, "550 Invalid file path").await.is_ok();
    }
    let rel_path = segments.join("/");
    let rel_display = format!("/{rel_path}");
    let (guard, mut file) = match TempWriteGuard::prepare(&runtime.canonical_root, &rel_path) {
        Ok(pair) => pair,
        Err(WritePrepareError::AlreadyExists) => {
            state.pasv_listener.take();
            record_transfer(runtime, "STOR", &rel_display, "EXISTS", 0, state.peer);
            return send_reply(writer, "553 File already exists (overwrite disabled)")
                .await
                .is_ok();
        }
        Err(WritePrepareError::ParentMissing) => {
            state.pasv_listener.take();
            record_transfer(runtime, "STOR", &rel_display, "404", 0, state.peer);
            return send_reply(writer, "550 Directory not found").await.is_ok();
        }
        Err(WritePrepareError::Forbidden) => {
            state.pasv_listener.take();
            record_transfer(runtime, "STOR", &rel_display, "403", 0, state.peer);
            return send_reply(writer, "550 Access denied").await.is_ok();
        }
        Err(WritePrepareError::Io(_)) => {
            state.pasv_listener.take();
            return send_reply(writer, "451 Failed to allocate temp file")
                .await
                .is_ok();
        }
    };

    if state.pasv_listener.is_none() {
        return send_reply(writer, "425 Use PASV or EPSV first")
            .await
            .is_ok();
    }
    if send_reply(writer, "150 Ready to receive binary data")
        .await
        .is_err()
    {
        return false;
    }
    let Some(mut data_stream) = accept_data_stream(state, cancel).await else {
        return send_reply(writer, "425 Cannot open data connection")
            .await
            .is_ok();
    };

    let mut total_rx: u64 = 0;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let read_res = tokio::select! {
            _ = cancel.cancelled() => {
                record_transfer(runtime, "STOR", &rel_display, "ABORT", total_rx, state.peer);
                return send_reply(writer, "426 Transfer cancelled").await.is_ok();
            }
            res = tokio::time::timeout(FTP_DATA_TIMEOUT, data_stream.read(&mut buf)) => res,
        };
        let Ok(Ok(n)) = read_res else {
            record_transfer(runtime, "STOR", &rel_display, "ABORT", total_rx, state.peer);
            return send_reply(writer, "426 Data connection error")
                .await
                .is_ok();
        };
        if n == 0 {
            break;
        }
        let next = total_rx.saturating_add(n as u64);
        if next > MAX_FTP_WRITE_BYTES {
            record_transfer(runtime, "STOR", &rel_display, "LIMIT", total_rx, state.peer);
            return send_reply(writer, "552 File exceeds 256 MiB limit")
                .await
                .is_ok();
        }
        if file.write_all(&buf[..n]).is_err() {
            record_transfer(runtime, "STOR", &rel_display, "ERR", total_rx, state.peer);
            return send_reply(writer, "451 Local write error").await.is_ok();
        }
        total_rx = next;
    }

    if file.flush().is_err() {
        return send_reply(writer, "451 Flush failed").await.is_ok();
    }
    drop(file);

    match guard.commit() {
        Ok(_) => {
            runtime.stor_count.fetch_add(1, Ordering::Relaxed);
            runtime.bytes_rx.fetch_add(total_rx, Ordering::Relaxed);
            record_transfer(runtime, "STOR", &rel_display, "OK", total_rx, state.peer);
            send_reply(writer, "226 Transfer complete").await.is_ok()
        }
        Err(WritePrepareError::AlreadyExists) => {
            record_transfer(
                runtime,
                "STOR",
                &rel_display,
                "EXISTS",
                total_rx,
                state.peer,
            );
            send_reply(writer, "553 File already exists (overwrite disabled)")
                .await
                .is_ok()
        }
        Err(_) => {
            record_transfer(runtime, "STOR", &rel_display, "ERR", total_rx, state.peer);
            send_reply(writer, "550 Commit failed").await.is_ok()
        }
    }
}

fn strip_list_flags(arg: &str) -> &str {
    let mut rest = arg.trim();
    while rest.starts_with('-') {
        match rest.split_once(' ') {
            Some((_, tail)) => rest = tail.trim_start(),
            None => return "",
        }
    }
    rest
}

/// 生成标准 UNIX 风格 `LIST` 或 `NLST` 输出，跳过隐藏项与符号链接/重解析点。
fn build_ftp_listing(path: &Path, names_only: bool) -> io::Result<String> {
    let meta = fs::symlink_metadata(path)?;
    if sandbox::is_symlink_or_reparse(&meta) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "symlink"));
    }

    let mut entries: Vec<(bool, String, u64)> = Vec::new();
    if meta.is_file() {
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            entries.push((false, name.to_owned(), meta.len()));
        }
    } else if meta.is_dir() {
        for entry in fs::read_dir(path)?.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name.is_empty() || name.starts_with('.') {
                continue;
            }
            let Ok(child_meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if sandbox::is_symlink_or_reparse(&child_meta) {
                continue;
            }
            if child_meta.is_dir() {
                entries.push((true, name, 0));
            } else if child_meta.is_file() {
                entries.push((false, name, child_meta.len()));
            }
        }
        entries.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.to_lowercase().cmp(&b.1.to_lowercase()))
        });
    }

    let mut out = String::new();
    for (is_dir, name, size) in entries {
        if names_only {
            out.push_str(&name);
            out.push_str("\r\n");
        } else {
            let perms = if is_dir { "drwxr-xr-x" } else { "-rw-r--r--" };
            out.push_str(&format!(
                "{perms} 1 ftp ftp {size:>10} Jan 01 00:00 {name}\r\n"
            ));
        }
    }
    Ok(out)
}

fn record_transfer(
    runtime: &FtpRuntime,
    op: &str,
    path: &str,
    status: &str,
    bytes: u64,
    peer: SocketAddr,
) {
    let summary = format!("{op} {path} · {status} · {}", format_bytes(bytes));
    let hint = format!("{} · {op} {path}", peer.ip());
    if let Ok(mut logs) = runtime.logs.lock() {
        logs.push(op.to_owned(), summary, hint);
    }
    runtime
        .change_tx
        .send_modify(|rev| *rev = rev.saturating_add(1));
}
