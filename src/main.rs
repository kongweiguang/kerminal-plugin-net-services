//! Sidecar 进程入口：标准输入输出承载 JSON-RPC NDJSON 协议帧，诊断输出写入标准错误。
//! @author kongweiguang

use std::process::ExitCode;

use kerminal_plugin_net_services::{entry::serve, manager::ServiceManager};

/// 装配统一服务管理器并启动协议循环，退出时将回收结果映射为进程退出码。
#[tokio::main]
async fn main() -> ExitCode {
    let manager = ServiceManager::new();
    match serve(&manager, tokio::io::stdin(), tokio::io::stdout()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("net-services sidecar stopped: {error}");
            ExitCode::FAILURE
        }
    }
}
