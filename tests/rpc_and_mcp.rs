//! Sidecar JSON-RPC 协议握手、视图打开/关闭/重开状态同步、宿主双向调用与 MCP 工具契约测试。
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
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream},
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

/// 端到端验证：握手 -> view.open -> 启服务 -> view.close(服务不中断) -> view.open(实时同步) ->
/// 剪贴板/浏览器宿主回调 -> MCP list/start/stop -> shutdown 完整回收端口。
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

    // 2. 打开视图并启动 HTTP + Echo
    let open1 = rpc
        .call(
            "h:open1",
            "view.open",
            json!({"instance": "win-1", "view": VIEW_ID}),
        )
        .await;
    assert_eq!(open1["result"]["data"]["http_running"], false);
    assert_eq!(open1["result"]["data"]["http_has_qr"], false);
    assert_eq!(open1["result"]["data"]["none_running"], true);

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
                    "http_directory_listing": false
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

    let start_echo = rpc
        .call(
            "h:echo-start",
            "view.action",
            json!({
                "instance": "win-1",
                "action": "echo-start",
                "data": {
                    "echo_protocol": "tcp",
                    "echo_bind_ip": "127.0.0.1",
                    "echo_port": "0",
                    "echo_back": true
                }
            }),
        )
        .await;
    assert_eq!(start_echo["result"]["patch"]["echo_running"], true);
    let echo_endpoint = start_echo["result"]["patch"]["echo_endpoint_items"][0]["endpoint"]
        .as_str()
        .unwrap()
        .to_owned();
    let echo_addr: SocketAddr = echo_endpoint.parse().unwrap();

    // 3. 关闭视图：服务必须保持运行！
    let close1 = rpc
        .call("h:close1", "view.close", json!({"instance": "win-1"}))
        .await;
    assert_eq!(close1["result"]["state_version"], 1);
    assert!(
        TcpStream::connect(echo_addr).await.is_ok(),
        "closing view must NOT stop running services"
    );

    // 4. 重新打开视图：立即同步运行中状态与直链
    let open2 = rpc
        .call(
            "h:open2",
            "view.open",
            json!({"instance": "win-2", "view": VIEW_ID}),
        )
        .await;
    assert_eq!(open2["result"]["data"]["http_running"], true);
    assert_eq!(open2["result"]["data"]["echo_running"], true);
    assert_eq!(
        open2["result"]["data"]["http_url_items"][0]["url"],
        http_url
    );

    // 5. 触发复制与打开浏览器，验证双向宿主能力请求
    rpc.send(json!({
        "jsonrpc": "2.0",
        "id": "h:copy",
        "method": "view.action",
        "params": {
            "instance": "win-2",
            "action": "http-copy-url",
            "item_key": "127.0.0.1",
            "data": {}
        }
    }))
    .await;
    let mut clipboard_written = None;
    let copy_resp = rpc
        .recv_response_handling_host_calls("h:copy", |method, params| {
            if method == "clipboard.write" {
                clipboard_written = params
                    .get("text")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
            }
            json!({})
        })
        .await;
    assert_eq!(clipboard_written.as_deref(), Some(http_url.as_str()));
    assert_eq!(copy_resp["result"]["patch"]["http_copied_ip"], "127.0.0.1");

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

    // 6. MCP 工具：list_services / start_service / stop_service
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
        mcp_list["result"]["structured_content"]["tftp"]["running"],
        false
    );
    assert_eq!(
        mcp_list["result"]["structured_content"]["echo"]["running"],
        true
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

    // 非法根目录应返回 is_error: true 而非崩溃
    let mcp_bad = rpc
        .call(
            "h:mcp3",
            "mcp.call",
            json!({
                "tool": "start_service",
                "arguments": {
                    "service": "http",
                    "root_dir": ""
                }
            }),
        )
        .await;
    assert_eq!(mcp_bad["result"]["is_error"], true);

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
        mcp_stop_all["result"]["structured_content"]["echo"]["running"],
        false
    );

    // 7. 启动 Echo 后直接发 shutdown，验证退出时自动关闭监听并回收端口。
    let restart_echo = rpc
        .call(
            "h:mcp5",
            "mcp.call",
            json!({
                "tool": "start_service",
                "arguments": {
                    "service": "echo",
                    "protocol": "tcp",
                    "bind_ip": "127.0.0.1",
                    "port": 0
                }
            }),
        )
        .await;
    let shutdown_echo_addr: SocketAddr =
        restart_echo["result"]["structured_content"]["echo"]["bound"]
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
        TcpStream::connect(shutdown_echo_addr).await.is_err(),
        "echo listener must be closed after shutdown"
    );
}
