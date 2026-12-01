//! 真实回环网络测试：覆盖 HTTP GET/HEAD/Range/404/403/目录列表、TFTP RRQ/WRQ/blksize/防覆盖与 Echo/Sink TCP+UDP。
//! @author kongweiguang

use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use kerminal_plugin_net_services::{
    config::TFTP_TEMP_PREFIX,
    echo_service::{EchoConfig, EchoProtocol, RunningEcho},
    http_service::{HttpConfig, RunningHttp},
    logs::ActivityLog,
    tftp_service::{RunningTftp, TftpConfig},
};
use tempfile::tempdir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::watch,
};

/// 发送原始 HTTP/1.1 请求并返回完整响应字节，避免在测试里引入额外 HTTP 客户端依赖。
async fn raw_http_request(addr: SocketAddr, request: &str) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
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

/// 验证静态 HTTP 服务的 GET、HEAD、Range、416、404、403（隐藏/穿越）、405 与可选目录索引。
#[tokio::test]
async fn http_service_loopback_contract() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("hello.txt"), b"0123456789abcdef").unwrap();
    fs::write(dir.path().join(".secret"), b"hidden").unwrap();
    fs::write(dir.path().join("a&b'1.txt"), b"escaped").unwrap();

    let logs = Arc::new(Mutex::new(ActivityLog::default()));
    let (tx, _rx) = watch::channel(0u64);
    let srv = RunningHttp::start(
        HttpConfig {
            root_dir: dir.path().to_path_buf(),
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 0,
            directory_listing: false,
        },
        Arc::clone(&logs),
        tx.clone(),
    )
    .await
    .unwrap();
    let addr = srv.bound;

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

    // Range 正向区间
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

    // Range 后缀区间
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
    let (status, _head, _body) = raw_http_request(
        addr,
        &format!(
            "GET /hello.txt HTTP/1.1\r\nHost: {addr}\r\nRange: bytes=999-\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 416);

    // 不存在 -> 404
    let (status, _, _) = raw_http_request(
        addr,
        &format!("GET /nope.bin HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 404);

    // 隐藏文件与编码穿越 -> 403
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

    // 关闭目录列表时根目录 -> 403
    let (status, _, _) = raw_http_request(
        addr,
        &format!("GET / HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 403);

    // 非 GET/HEAD -> 405
    let (status, _, _) = raw_http_request(
        addr,
        &format!("POST /hello.txt HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 405);

    assert!(srv.stats().requests >= 9);
    assert!(srv.stop(Duration::from_secs(2)).await);

    // 开启目录列表：返回转义后的 HTML，且绝不列出 `.secret`。
    let srv_list = RunningHttp::start(
        HttpConfig {
            root_dir: dir.path().to_path_buf(),
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 0,
            directory_listing: true,
        },
        logs,
        tx,
    )
    .await
    .unwrap();
    let list_addr = srv_list.bound;
    let (status, head, body) = raw_http_request(
        list_addr,
        &format!("GET / HTTP/1.1\r\nHost: {list_addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 200);
    assert!(head.to_ascii_lowercase().contains("text/html"));
    let html = String::from_utf8(body).unwrap();
    assert!(html.contains("hello.txt"));
    assert!(html.contains("a&amp;b&#39;1.txt"));
    assert!(!html.contains(".secret"));
    assert!(srv_list.stop(Duration::from_secs(2)).await);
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

    // 1. 默认只读模式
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

    // 1a. RRQ 默认 512 字节块读取，并验证服务器使用独立临时 TID 端口回包。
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
        let op = u16::from_be_bytes([buf[0], buf[1]]);
        assert_eq!(op, 3, "expected DATA packet");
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

    // 1b. RRQ 携带 blksize=1024 与 tsize=0 选项协商。
    let client2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rrq_opt = build_tftp_req(1, "firmware.bin", &[("blksize", "1024"), ("tsize", "0")]);
    client2.send_to(&rrq_opt, server_addr).await.unwrap();
    let (len, tid) = tokio::time::timeout(Duration::from_secs(2), client2.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), 6, "expected OACK");
    let oack_text = String::from_utf8_lossy(&buf[2..len]);
    assert!(oack_text.contains("blksize\x001024\x00"));
    assert!(oack_text.contains("tsize\x002500\x00"));
    // ACK(0) 确认 OACK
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
    assert_eq!(blocks, 3); // 1024 + 1024 + 452
    assert_eq!(received_opt, sample);

    // 1c. 只读模式下 WRQ 必须返回 ERROR(2) Access violation。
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

    // 2. 开启写入模式（WRQ + blksize=1024，且禁止覆盖已有文件）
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

    // 尝试覆盖已有 uploaded.bin -> 必须返回 ERROR(6) File already exists 且不改原文件。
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

    // 发起半途中断的 WRQ 后立即停止服务，确认不会残留任何隐藏临时文件。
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

/// 验证真实回环 TCP 与 UDP 的 Echo（回显）与 Sink（静默丢弃）模式及优雅停止。
#[tokio::test]
async fn echo_service_loopback_tcp_and_udp_modes() {
    let logs = Arc::new(Mutex::new(ActivityLog::default()));
    let (tx, _rx) = watch::channel(0u64);

    // 1. TCP Echo
    let tcp_echo = RunningEcho::start(
        EchoConfig {
            protocol: EchoProtocol::Tcp,
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 0,
            echo_back: true,
        },
        Arc::clone(&logs),
        tx.clone(),
    )
    .await
    .unwrap();
    let mut stream = TcpStream::connect(tcp_echo.bound).await.unwrap();
    stream.write_all(b"ping-tcp").await.unwrap();
    let mut buf = [0u8; 32];
    let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"ping-tcp");
    drop(stream);
    assert!(tcp_echo.stats().bytes_rx >= 8);
    assert!(tcp_echo.stats().bytes_tx >= 8);
    assert!(tcp_echo.stop(Duration::from_secs(2)).await);

    // 2. TCP Sink
    let tcp_sink = RunningEcho::start(
        EchoConfig {
            protocol: EchoProtocol::Tcp,
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 0,
            echo_back: false,
        },
        Arc::clone(&logs),
        tx.clone(),
    )
    .await
    .unwrap();
    let mut sink_stream = TcpStream::connect(tcp_sink.bound).await.unwrap();
    sink_stream.write_all(b"drop-me").await.unwrap();
    let reply = tokio::time::timeout(Duration::from_millis(120), sink_stream.read(&mut buf)).await;
    assert!(reply.is_err(), "sink mode must not echo bytes back");
    drop(sink_stream);
    assert!(tcp_sink.stats().bytes_rx >= 7);
    assert_eq!(tcp_sink.stats().bytes_tx, 0);
    assert!(tcp_sink.stop(Duration::from_secs(2)).await);

    // 3. UDP Echo
    let udp_echo = RunningEcho::start(
        EchoConfig {
            protocol: EchoProtocol::Udp,
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 0,
            echo_back: true,
        },
        Arc::clone(&logs),
        tx.clone(),
    )
    .await
    .unwrap();
    let udp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp_client
        .send_to(b"hello-udp", udp_echo.bound)
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), udp_client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"hello-udp");
    assert!(udp_echo.stop(Duration::from_secs(2)).await);

    // 4. UDP Sink
    let udp_sink = RunningEcho::start(
        EchoConfig {
            protocol: EchoProtocol::Udp,
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 0,
            echo_back: false,
        },
        logs,
        tx,
    )
    .await
    .unwrap();
    udp_client
        .send_to(b"silent-udp", udp_sink.bound)
        .await
        .unwrap();
    let no_reply =
        tokio::time::timeout(Duration::from_millis(120), udp_client.recv_from(&mut buf)).await;
    assert!(no_reply.is_err(), "UDP sink must not reply");
    assert!(udp_sink.stats().bytes_rx >= 10);
    assert_eq!(udp_sink.stats().bytes_tx, 0);
    assert!(udp_sink.stop(Duration::from_secs(2)).await);
}
