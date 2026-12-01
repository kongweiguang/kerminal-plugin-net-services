//! Sidecar 路由装配与进程级优雅退出收尾。
//! @author kongweiguang
//!
//! 抽离为独立模块便于集成测试直接用内存双向流驱动真实 JSON-RPC 握手、视图交互、
//! MCP 调用与关闭回收流程；`main.rs` 仅绑定标准输入输出。

use std::{io, sync::Arc};

use kerminal_plugin_sdk::{Context, Error, Router};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{PLUGIN_ID, PLUGIN_VERSION},
    manager::ServiceManager,
    rpc::ViewRegistry,
};

struct Call {
    context: Context,
    params: Value,
}

/// 组装 Sidecar 协议路由，注册视图方法与 MCP 工具方法。
pub fn build_router(views: Arc<ViewRegistry>) -> io::Result<Router> {
    let mut router = Router::new(PLUGIN_ID, PLUGIN_VERSION);
    register(
        &mut router,
        Arc::clone(&views),
        "view.open",
        move |views, call, cancel| async move { views.open(&call.context, call.params, cancel).await },
    )?;
    register(
        &mut router,
        Arc::clone(&views),
        "view.action",
        move |views, call, cancel| async move { views.action(&call.context, call.params, cancel).await },
    )?;
    register(
        &mut router,
        Arc::clone(&views),
        "view.snapshot",
        move |views, _call, _cancel| async move { views.snapshot_state() },
    )?;
    register(
        &mut router,
        Arc::clone(&views),
        "view.close",
        move |views, call, _cancel| async move { views.close(call.params).await },
    )?;
    register(
        &mut router,
        views,
        "mcp.call",
        move |views, call, cancel| async move {
            views.mcp_call(&call.context, call.params, cancel).await
        },
    )?;
    Ok(router)
}

/// 在给定输入输出流上运行协议循环，并在循环结束后于有界截止时间内回收全部微服与临时文件。
pub async fn serve<R, W>(manager: &Arc<ServiceManager>, input: R, output: W) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let views = Arc::new(ViewRegistry::new(Arc::clone(manager)));
    let router = build_router(views)?;
    let loop_result = router.run_with_io(input, output).await;
    let reclaimed = manager.shutdown_all().await;
    combine_outcome(loop_result, reclaimed)
}

/// 合并协议循环结果与资源回收结果，超时未确认回收绝不伪装为成功退出。
pub fn combine_outcome(result: io::Result<()>, reclaimed: bool) -> io::Result<()> {
    match (result, reclaimed) {
        (Ok(()), true) => Ok(()),
        (Ok(()), false) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "shutdown timed out while draining active services",
        )),
        (Err(err), true) => Err(err),
        (Err(err), false) => Err(io::Error::new(
            err.kind(),
            format!("{err}; shutdown timed out while draining active services"),
        )),
    }
}

fn register<F, Fut>(
    router: &mut Router,
    views: Arc<ViewRegistry>,
    method: &'static str,
    handler: F,
) -> io::Result<()>
where
    F: Fn(Arc<ViewRegistry>, Call, CancellationToken) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<Value, Error>> + Send + 'static,
{
    router
        .method(method, move |context, params, cancel| {
            let views = Arc::clone(&views);
            handler(views, Call { context, params }, cancel)
        })
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.message))
}
