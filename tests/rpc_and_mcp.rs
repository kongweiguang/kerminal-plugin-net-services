//! Sidecar JSON-RPC 协议握手、视图打开/关闭/重开状态同步、Webhook 详情交互与 MCP 工具契约测试。
//! @author kongweiguang

use std::{fs, net::SocketAddr, time::Duration};

use kerminal_plugin_net_services::{
    config::{PLUGIN_ID, PLUGIN_VERSION, VIEW_ID},
    entry::serve,
    manager::ServiceManager,
};
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream},
    net::TcpStream,
};

struct RpcClient {
    writer: tokio::io::WriteHalf<DuplexStream>,
    reader: BufReader<tokio::io::ReadHalf<DuplexStream>>,
}

impl RpcClient {
    fn new(stream: DuplexStream) -> Self {
        let (r, w) = tokio::io::split(stream);
        Self {
            writer: w,
            reader: BufReader::new(r),
        }
    }

    async fn send(&mut self, msg: Value) {
        let mut bytes = serde_json::to_vec(&msg).unwrap();
        bytes.push(b'\n');
        self.writer.write_all(&bytes).await.unwrap();
        self.writer.flush().await.unwrap();
    }

    /// 读取下一条匹配目标 id 的响应；期间遇到的 `view.update` 通知跳过，宿主反向请求则按回调应答。
    async fn recv_response_handling_host_calls<F>(
        &mut self,
        expected_id: &str,
        mut on_host_req: F,
    ) -> Value
    where
        F: FnMut(&str, &Value) -> Value,
    {
        let mut line = String::new();
        loop {
            line.clear();
            let n = tokio::time::timeout(Duration::from_secs(5), self.reader.read_line(&mut line))
                .await
                .expect("timed out waiting for RPC frame")
                .unwrap();
            assert!(n > 0, "unexpected EOF on RPC stream");
            let msg: Value = serde_json::from_str(&line).unwrap();
            if msg.get("method").is_some() {
                if let Some(req_id) = msg.get("id").and_then(Value::as_str) {
                    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
                    let params = msg.get("params").cloned().unwrap_or(Value::Null);
                    let result = on_host_req(method, &params);
                    self.send(json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": result
                    }))
                    .await;
                }
                continue;
            }
            if msg.get("id").and_then(Value::as_str) == Some(expected_id) {
                return msg;
            }
        }
    }

    async fn call(&mut self, id: &str, method: &str, params: Value) -> Value {
        self.send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        }))
        .await;
        self.recv_response_handling_host_calls(id, |_, _| json!({}))
            .await
    }
}

/// 端到端验证：握手 -> view.open(默认开启目录浏览) -> 启 HTTP & Webhook -> view.close(服务不中断) ->
/// 发送真实 Webhook POST -> view.open(实时同步) -> 选中详情与复制 Body -> MCP list/start/list_webhook_requests/stop -> shutdown 回收。
#[tokio::test]
async fn rpc_lifecycle_view_persistence_and_mcp_contract() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("probe.txt"), b"ok").unwrap();
    let root_str = dir.path().to_str().unwrap().to_owned();

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (server_read, server_write) = tokio::io::split(server_io);
    let manager = ServiceManager::new();
    let manager_clone = manager.clone();
    let server_task =
        tokio::spawn(async move { serve(&manager_clone, server_read, server_write).await });

    let mut rpc = RpcClient::new(client_io);

    // 1. 握手与心跳
    let init = rpc
        .call(
            "h:init",
            "initialize",
            json!({
                "protocol": 1,
                "host_api": "1.1.0",
                "plugin": { "id": PLUGIN_ID, "version": PLUGIN_VERSION },
                "locale": "zh-CN",
                "theme": "dark",
                "data_dir": dir.path(),
                "generation": 1
            }),
        )
        .await;
    assert_eq!(init["result"]["plugin"]["id"], PLUGIN_ID);
    rpc.send(json!({"jsonrpc": "2.0", "method": "initialized", "params": {}}))
        .await;
    let ping = rpc.call("h:ping", "$/ping", json!({})).await;
    assert_eq!(ping["result"], json!({}));

    // 2. 打开视图并验证默认值（目录自动预填、HTTP 默认开启目录浏览、QR 隐藏）
    let open1 = rpc
        .call(
            "h:open1",
            "view.open",
            json!({"instance": "win-1", "view": VIEW_ID}),
        )
        .await;
    assert_eq!(open1["result"]["data"]["http_running"], false);
    assert_eq!(open1["result"]["data"]["http_directory_listing"], true);
    assert_eq!(open1["result"]["data"]["http_has_qr"], false);
    assert_eq!(open1["result"]["data"]["none_running"], true);
    assert!(
        !open1["result"]["data"]["http_root_dir"]
            .as_str()
            .unwrap()
            .is_empty()
    );
    assert!(
        !open1["result"]["data"]["ftp_root_dir"]
            .as_str()
            .unwrap()
            .is_empty()
    );
    assert!(
        !open1["result"]["data"]["tftp_root_dir"]
            .as_str()
            .unwrap()
            .is_empty()
    );

    let start_http = rpc
        .call(
            "h:http-start",
            "view.action",
            json!({
                "instance": "win-1",
                "action": "http-start",
                "data": {
                    "http_root_dir": root_str,
                    "http_bind_ip": "127.0.0.1",
                    "http_port": "0",
                    "http_directory_listing": true
                }
            }),
        )
        .await;
    let patch = &start_http["result"]["patch"];
    assert_eq!(patch["http_running"], true);
    assert_eq!(patch["http_has_qr"], true);
    assert_eq!(patch["any_running"], true);
    let qr = patch["httpQr"].as_str().unwrap();
    assert!(!qr.is_empty());
    assert!(
        qr.lines()
            .all(|r| r.bytes().all(|b| b == b'0' || b == b'1'))
    );
    let http_url = patch["http_url_items"][0]["url"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(http_url.starts_with("http://127.0.0.1:"));

    let start_webhook = rpc
        .call(
            "h:wh-start",
            "view.action",
            json!({
                "instance": "win-1",
                "action": "webhook-start",
                "data": {
                    "webhook_bind_ip": "127.0.0.1",
                    "webhook_port": "0",
                    "webhook_status_code": "200"
                }
            }),
        )
        .await;
    assert_eq!(start_webhook["result"]["patch"]["webhook_running"], true);
    let webhook_url = start_webhook["result"]["patch"]["webhook_url_items"][0]["url"]
        .as_str()
        .unwrap()
        .to_owned();
    let webhook_addr: SocketAddr = webhook_url
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .parse()
        .unwrap();

    // 3. 关闭视图：服务必须保持运行，且能继续捕获真实 HTTP Webhook 请求！
    let close1 = rpc
        .call("h:close1", "view.close", json!({"instance": "win-1"}))
        .await;
    assert_eq!(close1["result"]["state_version"], 1);

    let body = r#"{"hello":"kerminal"}"#;
    let mut stream = TcpStream::connect(webhook_addr)
        .await
        .expect("closing view must NOT stop running webhook service");
    let raw_post = format!(
        "POST /hook HTTP/1.1\r\nHost: {webhook_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(raw_post.as_bytes()).await.unwrap();
    let mut resp_bytes = Vec::new();
    stream.read_to_end(&mut resp_bytes).await.unwrap();
    assert!(String::from_utf8_lossy(&resp_bytes).starts_with("HTTP/1.1 200"));

    // 4. 重新打开视图：立即同步运行状态与已捕获的 Webhook 请求
    let open2 = rpc
        .call(
            "h:open2",
            "view.open",
            json!({"instance": "win-2", "view": VIEW_ID}),
        )
        .await;
    assert_eq!(open2["result"]["data"]["http_running"], true);
    assert_eq!(open2["result"]["data"]["webhook_running"], true);
    assert_eq!(open2["result"]["data"]["webhook_has_requests"], true);
    let req_id = open2["result"]["data"]["webhook_requests"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 5. 点击选中该 Webhook 请求并复制 Body
    let sel = rpc
        .call(
            "h:wh-sel",
            "view.action",
            json!({
                "instance": "win-2",
                "action": "webhook-select-request",
                "item_key": req_id,
                "data": {}
            }),
        )
        .await;
    assert_eq!(sel["result"]["patch"]["webhook_has_selected"], true);
    assert_eq!(
        sel["result"]["patch"]["webhook_detail_target"],
        "POST /hook"
    );
    assert_eq!(sel["result"]["patch"]["webhook_detail_body"], body);

    rpc.send(json!({
        "jsonrpc": "2.0",
        "id": "h:wh-copy-body",
        "method": "view.action",
        "params": {
            "instance": "win-2",
            "action": "webhook-copy-body",
            "data": {}
        }
    }))
    .await;
    let mut copied_body = None;
    let copy_body_resp = rpc
        .recv_response_handling_host_calls("h:wh-copy-body", |method, params| {
            if method == "clipboard.write" {
                copied_body = params
                    .get("text")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
            }
            json!({})
        })
        .await;
    assert!(copy_body_resp.get("result").is_some());
    assert_eq!(copied_body.as_deref(), Some(body));

    // 6. 触发 HTTP 复制 URL 与打开浏览器
    rpc.send(json!({
        "jsonrpc": "2.0",
        "id": "h:open-ext",
        "method": "view.action",
        "params": {
            "instance": "win-2",
            "action": "http-open-browser",
            "data": {}
        }
    }))
    .await;
    let mut opened_url = None;
    let open_ext_resp = rpc
        .recv_response_handling_host_calls("h:open-ext", |method, params| {
            if method == "shell.openExternal" {
                opened_url = params.get("url").and_then(Value::as_str).map(str::to_owned);
            }
            json!({})
        })
        .await;
    assert!(open_ext_resp.get("result").is_some());
    assert_eq!(opened_url.as_deref(), Some(http_url.as_str()));

    // 7. MCP 工具：list_services / list_webhook_requests / start_service(tftp, speedtest) / stop_service(all)
    let mcp_list = rpc
        .call(
            "h:mcp1",
            "mcp.call",
            json!({"tool": "list_services", "arguments": {}}),
        )
        .await;
    assert_eq!(mcp_list["result"]["is_error"], false);
    assert_eq!(
        mcp_list["result"]["structured_content"]["http"]["running"],
        true
    );
    assert_eq!(
        mcp_list["result"]["structured_content"]["webhook"]["running"],
        true
    );
    assert_eq!(
        mcp_list["result"]["structured_content"]["speedtest"]["running"],
        false
    );

    let mcp_wh = rpc
        .call(
            "h:mcp-wh",
            "mcp.call",
            json!({"tool": "list_webhook_requests", "arguments": {"limit": 5}}),
        )
        .await;
    assert_eq!(mcp_wh["result"]["is_error"], false);
    assert_eq!(mcp_wh["result"]["structured_content"]["count"], 1);
    assert_eq!(
        mcp_wh["result"]["structured_content"]["requests"][0]["body_preview"],
        body
    );

    // 清空 Webhook 列表同步清空选中详情
    let cleared = rpc
        .call(
            "h:wh-clear",
            "view.action",
            json!({
                "instance": "win-2",
                "action": "webhook-clear-requests",
                "data": {}
            }),
        )
        .await;
    assert_eq!(cleared["result"]["patch"]["webhook_has_requests"], false);
    assert_eq!(cleared["result"]["patch"]["webhook_has_selected"], false);

    let mcp_start_ftp = rpc
        .call(
            "h:mcp-ftp",
            "mcp.call",
            json!({
                "tool": "start_service",
                "arguments": {
                    "service": "ftp",
                    "root_dir": root_str,
                    "bind_ip": "127.0.0.1",
                    "port": 0,
                    "anonymous": false,
                    "username": "kerminal",
                    "allow_write": false
                }
            }),
        )
        .await;
    assert_eq!(mcp_start_ftp["result"]["is_error"], false);
    assert_eq!(
        mcp_start_ftp["result"]["structured_content"]["ftp"]["running"],
        true
    );
    assert!(
        mcp_start_ftp["result"]["structured_content"]["ftp"]
            .get("password")
            .is_none(),
        "MCP list/start snapshot must not expose plaintext FTP password"
    );

    // 验证 view.snapshot 同样不包含 FTP 明文口令
    let snap = rpc.call("h:snap", "view.snapshot", json!({})).await;
    assert!(snap["result"]["state"].get("ftp_password").is_none());

    // 验证顶部「全部停止」按钮动作一次性停止全部运行中的服务
    let stop_all_ui = rpc
        .call(
            "h:stop-all",
            "view.action",
            json!({
                "instance": "win-2",
                "action": "stop-all",
                "data": {}
            }),
        )
        .await;
    assert_eq!(stop_all_ui["result"]["patch"]["any_running"], false);
    assert_eq!(stop_all_ui["result"]["patch"]["none_running"], true);
    assert_eq!(stop_all_ui["result"]["patch"]["http_running"], false);
    assert_eq!(stop_all_ui["result"]["patch"]["ftp_running"], false);
    assert_eq!(stop_all_ui["result"]["patch"]["webhook_running"], false);

    // 验证总览页一键启动（ftp-quick-start）后由 MCP stop_service(all) 回收
    let quick_ftp = rpc
        .call(
            "h:quick-ftp",
            "view.action",
            json!({
                "instance": "win-2",
                "action": "ftp-quick-start",
                "data": {}
            }),
        )
        .await;
    assert_eq!(quick_ftp["result"]["patch"]["ftp_running"], true);
    assert!(
        quick_ftp["result"]["patch"]["ftp_port_badge"]
            .as_str()
            .unwrap()
            .starts_with(':')
    );
    assert!(
        quick_ftp["result"]["patch"]["ftp_primary_entry"]
            .as_str()
            .unwrap()
            .starts_with("ftp://")
    );

    let mcp_start_tftp = rpc
        .call(
            "h:mcp2",
            "mcp.call",
            json!({
                "tool": "start_service",
                "arguments": {
                    "service": "tftp",
                    "root_dir": root_str,
                    "bind_ip": "127.0.0.1",
                    "port": 0,
                    "allow_write": false
                }
            }),
        )
        .await;
    assert_eq!(mcp_start_tftp["result"]["is_error"], false);
    assert_eq!(
        mcp_start_tftp["result"]["structured_content"]["tftp"]["running"],
        true
    );

    let mcp_start_speed = rpc
        .call(
            "h:mcp3",
            "mcp.call",
            json!({
                "tool": "start_service",
                "arguments": {
                    "service": "speedtest",
                    "bind_ip": "127.0.0.1",
                    "port": 0
                }
            }),
        )
        .await;
    assert_eq!(mcp_start_speed["result"]["is_error"], false);
    assert_eq!(
        mcp_start_speed["result"]["structured_content"]["speedtest"]["running"],
        true
    );

    let mcp_stop_all = rpc
        .call(
            "h:mcp4",
            "mcp.call",
            json!({"tool": "stop_service", "arguments": {"service": "all"}}),
        )
        .await;
    assert_eq!(mcp_stop_all["result"]["is_error"], false);
    assert_eq!(
        mcp_stop_all["result"]["structured_content"]["http"]["running"],
        false
    );
    assert_eq!(
        mcp_stop_all["result"]["structured_content"]["tftp"]["running"],
        false
    );
    assert_eq!(
        mcp_stop_all["result"]["structured_content"]["webhook"]["running"],
        false
    );
    assert_eq!(
        mcp_stop_all["result"]["structured_content"]["speedtest"]["running"],
        false
    );

    // 8. 重启 speedtest 后发 shutdown，验证退出自动关闭监听并回收端口
    let restart_speed = rpc
        .call(
            "h:mcp5",
            "mcp.call",
            json!({
                "tool": "start_service",
                "arguments": {
                    "service": "speedtest",
                    "bind_ip": "127.0.0.1",
                    "port": 0
                }
            }),
        )
        .await;
    let speed_addr: SocketAddr =
        restart_speed["result"]["structured_content"]["speedtest"]["bound"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();

    let shut = rpc.call("h:shut", "shutdown", json!({})).await;
    assert_eq!(shut["result"], json!({}));
    drop(rpc);

    let outcome = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server did not exit within deadline")
        .unwrap();
    assert!(outcome.is_ok(), "serve returned error: {outcome:?}");

    assert!(
        TcpStream::connect(speed_addr).await.is_err(),
        "speedtest listener must be closed after shutdown"
    );
}
