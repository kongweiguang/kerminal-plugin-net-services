//! 真实回环网络测试：覆盖 HTTP 默认目录页/favicon/index.html/Range、TFTP RRQ/WRQ/防覆盖、Webhook 抓包与内网测速。
//! @author kongweiguang

use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use kerminal_plugin_net_services::{
    config::{SANDBOX_TEMP_PREFIX, TFTP_TEMP_PREFIX},
    ftp_service::{FtpConfig, RunningFtp},
    http_service::{HttpConfig, RunningHttp},
    logs::ActivityLog,
    speedtest_service::{RunningSpeedtest, SpeedtestConfig},
    tftp_service::{RunningTftp, TftpConfig},
    webhook_service::{RunningWebhook, WebhookConfig, WebhookStore},
};
use tempfile::tempdir;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpStream, UdpSocket},
    sync::watch,
};

/// 发送原始 HTTP/1.1 请求字节并返回状态码、响应头与响应体。
async fn raw_http_bytes(addr: SocketAddr, request: &[u8]) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();

    let sep = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("missing HTTP header separator");
    let head = String::from_utf8(buf[..sep].to_vec()).unwrap();
    let body = buf[sep + 4..].to_vec();
    let status_line = head.lines().next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, head, body)
}

async fn raw_http_request(addr: SocketAddr, request: &str) -> (u16, String, Vec<u8>) {
    raw_http_bytes(addr, request.as_bytes()).await
}

/// 验证 HTTP 直链：默认目录浏览（含 curl 按钮与严格转义）、缺失 `/favicon.ico` 返回 204 不入日志、
/// 有 `index.html` 正常预览、`Range`/`HEAD`/`404`/`403`/`405` 以及关闭目录浏览返回 403。
#[tokio::test]
async fn http_service_loopback_contract() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("hello.txt"), b"0123456789abcdef").unwrap();
    fs::write(dir.path().join(".secret"), b"hidden").unwrap();
    fs::write(dir.path().join("a&b'1.txt"), b"escaped").unwrap();

    let logs = Arc::new(Mutex::new(ActivityLog::default()));
    let (tx, _rx) = watch::channel(0u64);

    // 1. 默认模式：directory_listing = true 且目录无 index.html
    let srv = RunningHttp::start(
        HttpConfig {
            root_dir: dir.path().to_path_buf(),
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 0,
            directory_listing: true,
        },
        Arc::clone(&logs),
        tx.clone(),
    )
    .await
    .unwrap();
    let addr = srv.bound;

    // 缺失 `/favicon.ico` 必须返回 204 且不计入请求统计与日志
    let (status, _head, body) = raw_http_request(
        addr,
        &format!("GET /favicon.ico HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 204);
    assert!(body.is_empty());
    assert_eq!(srv.stats().requests, 0);
    assert!(logs.lock().unwrap().snapshot().is_empty());

    // `GET /` 无 index.html 时返回 200 现代 HTML 索引页，含下载链接、复制 curl 按钮、严格转义与 CSP，跳过 `.secret`
    let (status, head, body) = raw_http_request(
        addr,
        &format!("GET / HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 200);
    assert!(head.to_ascii_lowercase().contains("text/html"));
    assert!(
        head.to_ascii_lowercase()
            .contains("content-security-policy:")
    );
    let html = String::from_utf8(body).unwrap();
    assert!(html.contains("prefers-color-scheme:dark"));
    assert!(html.contains("hello.txt"));
    assert!(html.contains("a&amp;b&#39;1.txt"));
    assert!(html.contains("data-href=\"/hello.txt\""));
    assert!(html.contains("curl -fLO"));
    assert!(!html.contains(".secret"));

    // GET 正常文件
    let (status, head, body) = raw_http_request(
        addr,
        &format!("GET /hello.txt HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 200);
    assert!(head.to_ascii_lowercase().contains("accept-ranges: bytes"));
    assert_eq!(body, b"0123456789abcdef");

    // HEAD 仅返回头，空体
    let (status, head, body) = raw_http_request(
        addr,
        &format!("HEAD /hello.txt HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 200);
    assert!(head.to_ascii_lowercase().contains("content-length: 16"));
    assert!(body.is_empty());

    // Range 正向区间与后缀区间
    let (status, head, body) = raw_http_request(
        addr,
        &format!(
            "GET /hello.txt HTTP/1.1\r\nHost: {addr}\r\nRange: bytes=2-6\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 206);
    assert!(
        head.to_ascii_lowercase()
            .contains("content-range: bytes 2-6/16")
    );
    assert_eq!(body, b"23456");

    let (status, _head, body) = raw_http_request(
        addr,
        &format!(
            "GET /hello.txt HTTP/1.1\r\nHost: {addr}\r\nRange: bytes=-4\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 206);
    assert_eq!(body, b"cdef");

    // Range 越界 -> 416
    let (status, _, _) = raw_http_request(
        addr,
        &format!(
            "GET /hello.txt HTTP/1.1\r\nHost: {addr}\r\nRange: bytes=999-\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 416);

    // 不存在 -> 404；隐藏/穿越 -> 403；POST -> 405
    let (status, _, _) = raw_http_request(
        addr,
        &format!("GET /nope.bin HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 404);
    let (status, _, _) = raw_http_request(
        addr,
        &format!("GET /.secret HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 403);
    let (status, _, _) = raw_http_request(
        addr,
        &format!("GET /%2e%2e/outside HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 403);
    let (status, _, _) = raw_http_request(
        addr,
        &format!(
            "POST /hello.txt HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 405);

    // 存在 index.html 时，GET / 直接返回静态页面内容
    fs::write(dir.path().join("index.html"), b"<h1>Static Site</h1>").unwrap();
    let (status, _head, body) = raw_http_request(
        addr,
        &format!("GET / HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body, b"<h1>Static Site</h1>");

    assert!(srv.stop(Duration::from_secs(2)).await);

    // 2. 显式关闭目录浏览且移除 index.html -> GET / 返回 403
    fs::remove_file(dir.path().join("index.html")).unwrap();
    let srv_no_list = RunningHttp::start(
        HttpConfig {
            root_dir: dir.path().to_path_buf(),
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 0,
            directory_listing: false,
        },
        logs,
        tx,
    )
    .await
    .unwrap();
    let no_list_addr = srv_no_list.bound;
    let (status, _, _) = raw_http_request(
        no_list_addr,
        &format!("GET / HTTP/1.1\r\nHost: {no_list_addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 403);
    assert!(srv_no_list.stop(Duration::from_secs(2)).await);
}

fn build_tftp_req(opcode: u16, filename: &str, opts: &[(&str, &str)]) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&opcode.to_be_bytes());
    pkt.extend_from_slice(filename.as_bytes());
    pkt.push(0);
    pkt.extend_from_slice(b"octet");
    pkt.push(0);
    for (k, v) in opts {
        pkt.extend_from_slice(k.as_bytes());
        pkt.push(0);
        pkt.extend_from_slice(v.as_bytes());
        pkt.push(0);
    }
    pkt
}

/// 验证真实回环 UDP TFTP：RRQ（默认块与 blksize/tsize 协商）、禁用写入拒绝、开启写入落盘与禁止覆盖。
#[tokio::test]
async fn tftp_service_loopback_rrq_wrq_and_options() {
    let dir = tempdir().unwrap();
    let sample: Vec<u8> = (0u32..2500).map(|i| (i % 251) as u8).collect();
    fs::write(dir.path().join("firmware.bin"), &sample).unwrap();

    let logs = Arc::new(Mutex::new(ActivityLog::default()));
    let (tx, _rx) = watch::channel(0u64);

    let srv_ro = RunningTftp::start(
        TftpConfig {
            root_dir: dir.path().to_path_buf(),
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 0,
            allow_write: false,
        },
        Arc::clone(&logs),
        tx.clone(),
    )
    .await
    .unwrap();
    let server_addr = srv_ro.bound;

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rrq = build_tftp_req(1, "firmware.bin", &[]);
    client.send_to(&rrq, server_addr).await.unwrap();

    let mut received = Vec::new();
    let mut buf = [0u8; 2048];
    let mut expected_block: u16 = 1;
    let mut transfer_tid = None;
    loop {
        let (len, from) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(
            from.port(),
            server_addr.port(),
            "TFTP server must reply from ephemeral TID"
        );
        if let Some(tid) = transfer_tid {
            assert_eq!(from, tid);
        } else {
            transfer_tid = Some(from);
        }
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), 3);
        let blk = u16::from_be_bytes([buf[2], buf[3]]);
        assert_eq!(blk, expected_block);
        let chunk = &buf[4..len];
        received.extend_from_slice(chunk);

        let ack = [0, 4, (blk >> 8) as u8, blk as u8];
        client.send_to(&ack, from).await.unwrap();
        if chunk.len() < 512 {
            break;
        }
        expected_block += 1;
    }
    assert_eq!(received, sample);

    let client2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rrq_opt = build_tftp_req(1, "firmware.bin", &[("blksize", "1024"), ("tsize", "0")]);
    client2.send_to(&rrq_opt, server_addr).await.unwrap();
    let (len, tid) = tokio::time::timeout(Duration::from_secs(2), client2.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), 6);
    let oack_text = String::from_utf8_lossy(&buf[2..len]);
    assert!(oack_text.contains("blksize\x001024\x00"));
    assert!(oack_text.contains("tsize\x002500\x00"));
    client2.send_to(&[0, 4, 0, 0], tid).await.unwrap();

    let mut received_opt = Vec::new();
    let mut blocks = 0;
    loop {
        let (len, from) = tokio::time::timeout(Duration::from_secs(2), client2.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, tid);
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), 3);
        let blk = u16::from_be_bytes([buf[2], buf[3]]);
        blocks += 1;
        assert_eq!(blk, blocks);
        let chunk = &buf[4..len];
        received_opt.extend_from_slice(chunk);
        client2
            .send_to(&[0, 4, (blk >> 8) as u8, blk as u8], tid)
            .await
            .unwrap();
        if chunk.len() < 1024 {
            break;
        }
    }
    assert_eq!(blocks, 3);
    assert_eq!(received_opt, sample);

    let wrq_denied = build_tftp_req(2, "new.bin", &[]);
    client2.send_to(&wrq_denied, server_addr).await.unwrap();
    let (len, _) = tokio::time::timeout(Duration::from_secs(2), client2.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert!(len >= 5);
    assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), 5);
    assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), 2);
    assert!(!dir.path().join("new.bin").exists());

    assert!(srv_ro.stop(Duration::from_secs(2)).await);

    let srv_rw = RunningTftp::start(
        TftpConfig {
            root_dir: dir.path().to_path_buf(),
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 0,
            allow_write: true,
        },
        logs,
        tx,
    )
    .await
    .unwrap();
    let rw_addr = srv_rw.bound;

    let upload_data: Vec<u8> = (0u32..1800).map(|i| ((i * 7) % 256) as u8).collect();
    let uploader = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let wrq = build_tftp_req(2, "uploaded.bin", &[("blksize", "1024"), ("tsize", "1800")]);
    uploader.send_to(&wrq, rw_addr).await.unwrap();
    let (len, tid) = tokio::time::timeout(Duration::from_secs(2), uploader.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), 6);
    assert!(String::from_utf8_lossy(&buf[2..len]).contains("blksize\x001024\x00"));

    for (idx, chunk) in upload_data.chunks(1024).enumerate() {
        let blk = (idx + 1) as u16;
        let mut pkt = Vec::with_capacity(4 + chunk.len());
        pkt.extend_from_slice(&3u16.to_be_bytes());
        pkt.extend_from_slice(&blk.to_be_bytes());
        pkt.extend_from_slice(chunk);
        uploader.send_to(&pkt, tid).await.unwrap();

        let (ack_len, from) =
            tokio::time::timeout(Duration::from_secs(2), uploader.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(from, tid);
        assert_eq!(ack_len, 4);
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), 4);
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), blk);
    }
    assert_eq!(
        fs::read(dir.path().join("uploaded.bin")).unwrap(),
        upload_data
    );

    let wrq_exists = build_tftp_req(2, "uploaded.bin", &[]);
    uploader.send_to(&wrq_exists, rw_addr).await.unwrap();
    let (_len, _) = tokio::time::timeout(Duration::from_secs(2), uploader.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), 5);
    assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), 6);
    assert_eq!(
        fs::read(dir.path().join("uploaded.bin")).unwrap(),
        upload_data
    );

    let wrq_partial = build_tftp_req(2, "incomplete.bin", &[]);
    uploader.send_to(&wrq_partial, rw_addr).await.unwrap();
    let (_len, _tid) = tokio::time::timeout(Duration::from_secs(2), uploader.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert!(srv_rw.stop(Duration::from_secs(2)).await);

    for entry in fs::read_dir(dir.path()).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(TFTP_TEMP_PREFIX),
            "leftover TFTP temp file found: {name}"
        );
    }
    assert!(!dir.path().join("incomplete.bin").exists());
}

/// 验证本地 Webhook 抓包服务：自定义响应码、实时捕获 Method/Path/Headers/Body、忽略 favicon 以及超大体 413 限流。
#[tokio::test]
async fn webhook_service_loopback_capture_and_limit() {
    let store = Arc::new(Mutex::new(WebhookStore::default()));
    let (tx, _rx) = watch::channel(0u64);
    let srv = RunningWebhook::start(
        WebhookConfig {
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 0,
            status_code: 201,
        },
        Arc::clone(&store),
        tx,
    )
    .await
    .unwrap();
    let addr = srv.bound;

    // 1. 正常 POST JSON 回调
    let payload = r#"{"event":"deploy","ok":true}"#;
    let (status, _, resp_body) = raw_http_request(
        addr,
        &format!(
            "POST /hook?env=prod HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nX-Custom-Sig: abc123\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        ),
    )
    .await;
    assert_eq!(status, 201);
    assert_eq!(resp_body, b"created\n");

    // 2. GET /favicon.ico 返回 204 且不写入捕获列表
    let (status, _, _) = raw_http_request(
        addr,
        &format!("GET /favicon.ico HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 204);

    // 3. 超过 1 MiB 的大请求体返回 413 且不崩溃、不污染列表
    let oversized_len = 1024 * 1024 + 128;
    let mut big_req = format!(
        "POST /huge HTTP/1.1\r\nHost: {addr}\r\nContent-Type: text/plain\r\nContent-Length: {oversized_len}\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    big_req.resize(big_req.len() + oversized_len, b'a');
    let (status, _, _) = raw_http_bytes(addr, &big_req).await;
    assert_eq!(status, 413);

    let captured = store.lock().unwrap().snapshot(20);
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].method, "POST");
    assert_eq!(captured[0].path_and_query, "/hook?env=prod");
    assert_eq!(captured[0].content_type, "application/json");
    assert!(captured[0].headers_text.contains("x-custom-sig: abc123"));
    assert_eq!(captured[0].body_preview, payload);
    assert!(!captured[0].truncated);
    assert_eq!(srv.stats().requests, 1);

    assert!(srv.stop(Duration::from_secs(2)).await);
}

/// 验证流式内网测速服务：`GET /` 说明页、`GET /down?mb=1` 精确 1 MiB、`PUT /up` 速率报告与超限拒绝。
#[tokio::test]
async fn speedtest_service_loopback_down_up_and_limits() {
    let logs = Arc::new(Mutex::new(ActivityLog::default()));
    let (tx, _rx) = watch::channel(0u64);
    let srv = RunningSpeedtest::start(
        SpeedtestConfig {
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 0,
        },
        Arc::clone(&logs),
        tx,
    )
    .await
    .unwrap();
    let addr = srv.bound;

    // 1. GET / 返回友好说明文本
    let (status, _, body) = raw_http_request(
        addr,
        &format!("GET / HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 200);
    assert!(String::from_utf8(body).unwrap().contains("/down?mb=64"));

    // 2. GET /down?mb=1 返回精确 1 MiB 零字节流并记录下行速率
    let (status, head, body) = raw_http_request(
        addr,
        &format!("GET /down?mb=1 HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 200);
    assert!(
        head.to_ascii_lowercase()
            .contains("content-length: 1048576")
    );
    assert_eq!(body.len(), 1024 * 1024);
    assert!(body.iter().all(|&b| b == 0));

    // 等待下行后台写任务完成 shutdown 并写入日志
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 3. 超出 512 MiB 下行参数 -> 400
    let (status, _, _) = raw_http_request(
        addr,
        &format!("GET /down?mb=999 HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 400);

    // 4. PUT /up 上传 1 MiB 返回包含 MiB 与 Mbps 的纯文本报告
    let up_len = 1024 * 1024;
    let mut up_req = format!(
        "PUT /up HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {up_len}\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    up_req.resize(up_req.len() + up_len, 0u8);
    let (status, _, body) = raw_http_bytes(addr, &up_req).await;
    assert_eq!(status, 200);
    let report = String::from_utf8(body).unwrap();
    assert!(
        report.contains("Uploaded 1.0 MiB"),
        "unexpected report: {report}"
    );
    assert!(report.contains("Mbps"), "unexpected report: {report}");

    // 5. 声明超过 512 MiB 上行 -> 立即 413 拒绝
    let over_limit = 513u64 * 1024 * 1024;
    let (status, _, _) = raw_http_request(
        addr,
        &format!(
            "PUT /up HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {over_limit}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 413);

    let items = logs.lock().unwrap().snapshot();
    assert!(
        items.len() >= 2,
        "expected DOWN and UP records, got: {items:?}"
    );
    assert!(
        items
            .iter()
            .any(|i| i.group == "DOWN" && i.summary.contains("Mbps"))
    );
    assert!(
        items
            .iter()
            .any(|i| i.group == "UP" && i.summary.contains("Mbps"))
    );
    assert_eq!(srv.stats().tests, 2);

    assert!(srv.stop(Duration::from_secs(2)).await);
}

struct FtpTestClient {
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: tokio::net::tcp::OwnedWriteHalf,
}

impl FtpTestClient {
    async fn connect(addr: SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).await.unwrap();
        let (r, w) = stream.into_split();
        let mut client = Self {
            reader: BufReader::new(r),
            writer: w,
        };
        let banner = client.read_reply().await;
        assert!(banner.starts_with("220 "), "unexpected banner: {banner}");
        client
    }

    async fn read_reply(&mut self) -> String {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(3), self.reader.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        line
    }

    async fn cmd(&mut self, command: &str) -> String {
        self.writer
            .write_all(format!("{command}\r\n").as_bytes())
            .await
            .unwrap();
        self.writer.flush().await.unwrap();
        self.read_reply().await
    }

    async fn enter_pasv(&mut self) -> SocketAddr {
        let resp = self.cmd("PASV").await;
        assert!(resp.starts_with("227 "), "PASV failed: {resp}");
        let start = resp.find('(').unwrap() + 1;
        let end = resp.find(')').unwrap();
        let nums: Vec<u16> = resp[start..end]
            .split(',')
            .map(|n| n.trim().parse().unwrap())
            .collect();
        assert_eq!(nums.len(), 6);
        let ip = Ipv4Addr::new(nums[0] as u8, nums[1] as u8, nums[2] as u8, nums[3] as u8);
        let port = (nums[4] << 8) | nums[5];
        SocketAddr::new(IpAddr::V4(ip), port)
    }

    async fn enter_epsv(&mut self, host: IpAddr) -> SocketAddr {
        let resp = self.cmd("EPSV").await;
        assert!(resp.starts_with("229 "), "EPSV failed: {resp}");
        let start = resp.find("(|||").unwrap() + 4;
        let end = resp[start..].find('|').unwrap() + start;
        let port: u16 = resp[start..end].parse().unwrap();
        SocketAddr::new(host, port)
    }
}

/// 验证纯 Rust RFC 959 FTP 被动模式：匿名只读、PWD/CWD/LIST/SIZE/RETR、路径穿越与隐藏文件拒绝、
/// 非匿名随机 8 位一次性口令鉴权、STOR 上传成功且禁止覆盖已有文件、无残留隐藏临时文件。
#[tokio::test]
async fn ftp_service_loopback_pasv_auth_write_and_security() {
    let dir = tempdir().unwrap();
    fs::create_dir(dir.path().join("sub")).unwrap();
    fs::write(dir.path().join("hello.txt"), b"root-file").unwrap();
    fs::write(dir.path().join(".secret"), b"do-not-expose").unwrap();
    fs::write(
        dir.path().join("sub").join("nested.bin"),
        b"nested-payload-123",
    )
    .unwrap();

    let logs = Arc::new(Mutex::new(ActivityLog::default()));
    let (tx, _rx) = watch::channel(0u64);

    // 1. 匿名只读模式
    let srv_ro = RunningFtp::start(
        FtpConfig {
            root_dir: dir.path().to_path_buf(),
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 0,
            allow_write: false,
            anonymous: true,
            username: "kerminal".to_owned(),
            password: String::new(),
        },
        Arc::clone(&logs),
        tx.clone(),
    )
    .await
    .unwrap();
    let ro_addr = srv_ro.bound;

    let mut client = FtpTestClient::connect(ro_addr).await;
    assert!(client.cmd("USER anonymous").await.starts_with("331 "));
    assert!(client.cmd("PASS guest@kerminal").await.starts_with("230 "));
    assert!(client.cmd("SYST").await.starts_with("215 "));
    assert!(client.cmd("OPTS UTF8 ON").await.starts_with("200 "));
    assert!(client.cmd("TYPE I").await.starts_with("200 "));
    assert!(client.cmd("PWD").await.contains("\"/\""));

    // PASV + LIST 必须列出 hello.txt 与 sub，且过滤 .secret
    let data_addr = client.enter_pasv().await;
    let data_task = tokio::spawn(async move {
        let mut s = TcpStream::connect(data_addr).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        String::from_utf8(out).unwrap()
    });
    assert!(client.cmd("LIST").await.starts_with("150 "));
    let list_text = data_task.await.unwrap();
    assert!(client.read_reply().await.starts_with("226 "));
    assert!(list_text.contains("hello.txt"));
    assert!(list_text.contains("sub"));
    assert!(!list_text.contains(".secret"));

    // CWD + PWD + SIZE + PASV RETR
    assert!(client.cmd("CWD sub").await.starts_with("250 "));
    assert!(client.cmd("PWD").await.contains("\"/sub\""));
    assert!(client.cmd("SIZE nested.bin").await.starts_with("213 18"));
    let retr_addr = client.enter_pasv().await;
    let retr_task = tokio::spawn(async move {
        let mut s = TcpStream::connect(retr_addr).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        out
    });
    assert!(client.cmd("RETR nested.bin").await.starts_with("150 "));
    let downloaded = retr_task.await.unwrap();
    assert!(client.read_reply().await.starts_with("226 "));
    assert_eq!(downloaded, b"nested-payload-123");

    // CDUP 返回根目录
    assert!(client.cmd("CDUP").await.starts_with("250 "));
    assert!(client.cmd("PWD").await.contains("\"/\""));

    // 路径穿越、隐藏文件与只读模式 STOR 均须拒绝
    assert!(client.cmd("CWD ../../").await.starts_with("550 "));
    assert!(client.cmd("RETR ../outside.txt").await.starts_with("550 "));
    assert!(client.cmd("RETR .secret").await.starts_with("550 "));
    assert!(client.cmd("STOR blocked.bin").await.starts_with("550 "));
    assert!(client.cmd("QUIT").await.starts_with("221 "));
    assert_eq!(srv_ro.stats().retr_count, 1);
    assert!(srv_ro.stop(Duration::from_secs(2)).await);

    // 2. 非匿名自动口令 + 允许上传模式
    let srv_rw = RunningFtp::start(
        FtpConfig {
            root_dir: dir.path().to_path_buf(),
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 0,
            allow_write: true,
            anonymous: false,
            username: "kerminal".to_owned(),
            password: String::new(),
        },
        logs,
        tx,
    )
    .await
    .unwrap();
    assert_eq!(srv_rw.password.len(), 8);
    assert!(srv_rw.password.bytes().all(|b| b.is_ascii_alphanumeric()));
    let rw_addr = srv_rw.bound;

    let mut auth_client = FtpTestClient::connect(rw_addr).await;
    assert!(auth_client.cmd("USER kerminal").await.starts_with("331 "));
    assert!(auth_client.cmd("PASS wrong-pwd").await.starts_with("530 "));
    assert!(auth_client.cmd("PWD").await.starts_with("530 "));

    assert!(auth_client.cmd("USER kerminal").await.starts_with("331 "));
    assert!(
        auth_client
            .cmd(&format!("PASS {}", srv_rw.password))
            .await
            .starts_with("230 ")
    );

    // EPSV + STOR 正常上传新文件
    let stor_addr = auth_client
        .enter_epsv(IpAddr::V4(Ipv4Addr::LOCALHOST))
        .await;
    let payload = b"ftp-uploaded-firmware-bytes".to_vec();
    let payload_send = payload.clone();
    let stor_task = tokio::spawn(async move {
        let mut s = TcpStream::connect(stor_addr).await.unwrap();
        s.write_all(&payload_send).await.unwrap();
        s.shutdown().await.unwrap();
    });
    assert!(
        auth_client
            .cmd("STOR uploaded.bin")
            .await
            .starts_with("150 ")
    );
    stor_task.await.unwrap();
    assert!(auth_client.read_reply().await.starts_with("226 "));
    assert_eq!(fs::read(dir.path().join("uploaded.bin")).unwrap(), payload);

    // 尝试覆盖已有 uploaded.bin 必须返回 553 且原内容不变
    let _ = auth_client
        .enter_epsv(IpAddr::V4(Ipv4Addr::LOCALHOST))
        .await;
    assert!(
        auth_client
            .cmd("STOR uploaded.bin")
            .await
            .starts_with("553 ")
    );
    assert_eq!(fs::read(dir.path().join("uploaded.bin")).unwrap(), payload);

    // 尝试路径穿越上传必须返回 550
    assert!(
        auth_client
            .cmd("STOR ../evil.bin")
            .await
            .starts_with("550 ")
    );
    assert!(auth_client.cmd("QUIT").await.starts_with("221 "));
    assert_eq!(srv_rw.stats().stor_count, 1);
    assert!(srv_rw.stop(Duration::from_secs(2)).await);

    for entry in fs::read_dir(dir.path()).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(SANDBOX_TEMP_PREFIX),
            "leftover temp file found: {name}"
        );
    }
}
