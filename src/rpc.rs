//! Sidecar 视图与 MCP 协议方法实现。
//! @author kongweiguang
//!
//! 负责 `view.open` / `view.action` / `view.snapshot` / `view.close` 以及 `mcp.call`
//! 的请求分派、跨窗口实时广播（带节流合并）、剪贴板与外部浏览器能力调用。

use std::sync::{Arc, Once};

use kerminal_plugin_sdk::{Context, Error, Result};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{BROADCAST_THROTTLE, MAX_WEBHOOK_REQUESTS, VIEW_ID, VIEW_STATE_VERSION},
    error::{AppError, ErrorKind},
    l10n::{Key, Locale},
    manager::{
        FtpStartInput, HttpStartInput, ServiceKind, ServiceManager, SpeedtestStartInput,
        TftpStartInput, WebhookStartInput, project_full_view_data, project_live_patch,
        project_mcp_services,
    },
    net::parse_port_str,
    webhook_service::{parse_webhook_status_code, validate_webhook_status_code},
};

/// 视图实例与后台节流推送协调器。
pub struct ViewRegistry {
    manager: Arc<ServiceManager>,
    instances: tokio::sync::Mutex<Vec<String>>,
    context: tokio::sync::Mutex<Option<Context>>,
    watcher_once: Once,
}

impl ViewRegistry {
    /// 创建视图注册表并绑定单一状态源 `ServiceManager`。
    pub fn new(manager: Arc<ServiceManager>) -> Self {
        Self {
            manager,
            instances: tokio::sync::Mutex::new(Vec::new()),
            context: tokio::sync::Mutex::new(None),
            watcher_once: Once::new(),
        }
    }

    /// 首次打开视图时启动唯一的后台节流广播任务，将请求/流量/日志更新推送给全部活跃面板。
    fn ensure_watcher_started(self: &Arc<Self>) {
        self.watcher_once.call_once(|| {
            let registry = Arc::clone(self);
            let mut rx = registry.manager.subscribe_changes();
            tokio::spawn(async move {
                loop {
                    if rx.changed().await.is_err() {
                        return;
                    }
                    tokio::time::sleep(BROADCAST_THROTTLE).await;
                    let _ = rx.borrow_and_update();

                    let instances = registry.instances.lock().await.clone();
                    if instances.is_empty() {
                        continue;
                    }
                    let Some(context) = registry.context.lock().await.clone() else {
                        continue;
                    };
                    let Ok(snap) = registry.manager.snapshot() else {
                        continue;
                    };
                    let patch = project_live_patch(&snap);
                    for instance in instances {
                        let _ = context
                            .notify(
                                "view.update",
                                json!({ "instance": instance, "patch": patch }),
                            )
                            .await;
                    }
                }
            });
        });
    }

    /// `view.open`：登记视图实例、刷新最新本机网卡与默认目录、恢复停机草稿并返回完整实时快照。
    pub async fn open(
        self: &Arc<Self>,
        context: &Context,
        params: Value,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let instance = instance_id(&params)?;
        let view = params
            .get("view")
            .and_then(Value::as_str)
            .unwrap_or(VIEW_ID);
        if view != VIEW_ID {
            return Err(Error::new(-32602, "unknown view"));
        }
        if cancel.is_cancelled() {
            return Err(Error::new(-32002, "cancelled"));
        }
        *self.context.lock().await = Some(context.clone());
        {
            let mut instances = self.instances.lock().await;
            if !instances.iter().any(|existing| existing == &instance) {
                instances.push(instance.clone());
            }
        }
        self.ensure_watcher_started();
        self.manager.refresh_addresses();

        if let Some(saved_state) = params.get("state") {
            self.manager.restore_drafts(saved_state);
        }
        let snap = self.manager.snapshot().map_err(map_app_error)?;
        if cancel.is_cancelled() {
            let mut instances = self.instances.lock().await;
            instances.retain(|existing| existing != &instance);
            return Err(Error::new(-32002, "cancelled"));
        }
        Ok(json!({ "data": project_full_view_data(&snap) }))
    }

    /// `view.action`：执行面板交互动作，按需调用宿主剪贴板/浏览器能力，并同步其他窗口。
    pub async fn action(
        self: &Arc<Self>,
        context: &Context,
        params: Value,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let action = params
            .get("action")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::new(-32602, "missing action"))?;
        let payload = params.get("data").cloned().unwrap_or(Value::Null);
        let item_key = params
            .get("item_key")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty());
        let caller = instance_id(&params).ok();

        if cancel.is_cancelled() {
            return Err(Error::new(-32002, "cancelled"));
        }
        *self.context.lock().await = Some(context.clone());

        match action {
            "http-copy-url" => {
                return self
                    .copy_endpoint(
                        context,
                        caller.as_deref(),
                        ServiceKind::Http,
                        item_key,
                        cancel,
                    )
                    .await;
            }
            "ftp-copy-url" => {
                return self
                    .copy_endpoint(
                        context,
                        caller.as_deref(),
                        ServiceKind::Ftp,
                        item_key,
                        cancel,
                    )
                    .await;
            }
            "tftp-copy-endpoint" => {
                return self
                    .copy_endpoint(
                        context,
                        caller.as_deref(),
                        ServiceKind::Tftp,
                        item_key,
                        cancel,
                    )
                    .await;
            }
            "webhook-copy-url" => {
                return self
                    .copy_endpoint(
                        context,
                        caller.as_deref(),
                        ServiceKind::Webhook,
                        item_key,
                        cancel,
                    )
                    .await;
            }
            "speedtest-copy-url" => {
                return self
                    .copy_endpoint(
                        context,
                        caller.as_deref(),
                        ServiceKind::Speedtest,
                        item_key,
                        cancel,
                    )
                    .await;
            }
            "http-copy-log" => {
                return self
                    .copy_log(
                        context,
                        caller.as_deref(),
                        ServiceKind::Http,
                        item_key,
                        cancel,
                    )
                    .await;
            }
            "ftp-copy-log" => {
                return self
                    .copy_log(
                        context,
                        caller.as_deref(),
                        ServiceKind::Ftp,
                        item_key,
                        cancel,
                    )
                    .await;
            }
            "tftp-copy-log" => {
                return self
                    .copy_log(
                        context,
                        caller.as_deref(),
                        ServiceKind::Tftp,
                        item_key,
                        cancel,
                    )
                    .await;
            }
            "webhook-copy-request" => {
                return self
                    .copy_log(
                        context,
                        caller.as_deref(),
                        ServiceKind::Webhook,
                        item_key,
                        cancel,
                    )
                    .await;
            }
            "webhook-copy-body" => {
                return self
                    .copy_webhook_body(context, caller.as_deref(), cancel)
                    .await;
            }
            "speedtest-copy-log" => {
                return self
                    .copy_log(
                        context,
                        caller.as_deref(),
                        ServiceKind::Speedtest,
                        item_key,
                        cancel,
                    )
                    .await;
            }
            "http-open-browser" => {
                return self
                    .open_http_browser(context, caller.as_deref(), cancel)
                    .await;
            }
            _ => {}
        }

        let outcome = self.dispatch_state_action(action, item_key, &payload).await;
        let snap = self.manager.snapshot().map_err(map_app_error)?;
        let mut patch = project_live_patch(&snap);
        if let Some(obj) = patch.as_object_mut() {
            obj.insert("error".into(), Value::Null);
            obj.insert("show_error".into(), Value::Bool(false));
            match action {
                "stop-all" => {
                    obj.insert("http_copied_ip".into(), json!(""));
                    obj.insert("ftp_copied_ip".into(), json!(""));
                    obj.insert("ftp_password".into(), json!(""));
                    obj.insert("tftp_copied_ip".into(), json!(""));
                    obj.insert("webhook_copied_ip".into(), json!(""));
                    obj.insert("speedtest_copied_ip".into(), json!(""));
                }
                "http-start" | "http-quick-start" | "http-stop" | "http-select-ip" => {
                    obj.insert("http_copied_ip".into(), json!(""));
                }
                "http-clear-logs" => {
                    obj.insert("http_copied_log".into(), json!(""));
                }
                "ftp-start" | "ftp-quick-start" | "ftp-stop" | "ftp-select-ip" => {
                    obj.insert("ftp_copied_ip".into(), json!(""));
                    if matches!(action, "ftp-start" | "ftp-quick-start" | "ftp-stop") {
                        // 启动/停止后清空密码输入框，避免明文长期滞留草稿。
                        obj.insert("ftp_password".into(), json!(""));
                    }
                }
                "ftp-clear-logs" => {
                    obj.insert("ftp_copied_log".into(), json!(""));
                }
                "tftp-start" | "tftp-quick-start" | "tftp-stop" | "tftp-select-ip" => {
                    obj.insert("tftp_copied_ip".into(), json!(""));
                }
                "tftp-clear-logs" => {
                    obj.insert("tftp_copied_log".into(), json!(""));
                }
                "webhook-start" | "webhook-quick-start" | "webhook-stop" | "webhook-select-ip" => {
                    obj.insert("webhook_copied_ip".into(), json!(""));
                }
                "webhook-select-request" | "webhook-clear-requests" => {
                    obj.insert("webhook_copied_req".into(), json!(""));
                    obj.insert(
                        "webhook_copy_body_label".into(),
                        json!(Locale::detect().text(Key::WebhookCopyBody)),
                    );
                }
                "speedtest-start"
                | "speedtest-quick-start"
                | "speedtest-stop"
                | "speedtest-select-ip" => {
                    obj.insert("speedtest_copied_ip".into(), json!(""));
                }
                "speedtest-clear-logs" => {
                    obj.insert("speedtest_copied_log".into(), json!(""));
                }
                _ => {}
            }
        }

        match outcome {
            Ok(()) => {
                self.broadcast(context, caller.as_deref(), patch.clone())
                    .await;
                Ok(json!({ "patch": patch }))
            }
            Err(err) => {
                let message = err.localized_message();
                if let Some(obj) = patch.as_object_mut() {
                    obj.insert("error".into(), Value::String(message.clone()));
                    obj.insert("show_error".into(), Value::Bool(true));
                }
                if let Some(caller) = caller.as_deref() {
                    let _ = context
                        .notify("view.update", json!({ "instance": caller, "patch": patch }))
                        .await;
                }
                Err(Error::new(err.rpc_code(), message))
            }
        }
    }

    /// `view.snapshot`：返回可恢复的非敏感草稿配置与状态版本号（绝不含口令）。
    pub fn snapshot_state(&self) -> Result<Value> {
        let snap = self.manager.snapshot().map_err(map_app_error)?;
        Ok(json!({
            "state_version": VIEW_STATE_VERSION,
            "state": snap.drafts,
        }))
    }

    /// `view.close`：仅注销视图实例，绝不停止正在运行的后台服务。
    pub async fn close(&self, params: Value) -> Result<Value> {
        let instance = instance_id(&params)?;
        let mut instances = self.instances.lock().await;
        instances.retain(|existing| existing != &instance);
        self.snapshot_state()
    }

    /// `mcp.call`：执行清单声明的 `list_services` / `start_service` / `stop_service` / `list_webhook_requests`。
    pub async fn mcp_call(
        self: &Arc<Self>,
        context: &Context,
        params: Value,
        cancel: CancellationToken,
    ) -> Result<Value> {
        if cancel.is_cancelled() {
            return Err(Error::new(-32002, "cancelled"));
        }
        let tool = params
            .get("tool")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::new(-32602, "missing tool"))?;
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        *self.context.lock().await = Some(context.clone());

        match tool {
            "list_services" => {
                let snap = self.manager.snapshot().map_err(map_app_error)?;
                let structured = project_mcp_services(&snap);
                let text = format!(
                    "http={}, ftp={}, tftp={}, webhook={}, speedtest={}",
                    if snap.http.running {
                        snap.http.active_url.as_str()
                    } else {
                        "stopped"
                    },
                    if snap.ftp.running {
                        snap.ftp.active_url.as_str()
                    } else {
                        "stopped"
                    },
                    if snap.tftp.running {
                        snap.tftp.active_endpoint.as_str()
                    } else {
                        "stopped"
                    },
                    if snap.webhook.running {
                        snap.webhook.active_url.as_str()
                    } else {
                        "stopped"
                    },
                    if snap.speedtest.running {
                        snap.speedtest.active_url.as_str()
                    } else {
                        "stopped"
                    },
                );
                Ok(mcp_ok(text, structured))
            }
            "start_service" => {
                let Some(service_str) = args.get("service").and_then(Value::as_str) else {
                    return Ok(mcp_err(AppError::new(
                        ErrorKind::Input,
                        Key::ErrorServiceInvalid,
                    )));
                };
                let kind = match ServiceKind::parse(service_str) {
                    Ok(k) => k,
                    Err(err) => return Ok(mcp_err(err)),
                };
                let port = match args.get("port") {
                    None | Some(Value::Null) => None,
                    Some(v) => match v.as_u64().and_then(|n| u16::try_from(n).ok()) {
                        Some(p) => Some(p),
                        None => {
                            return Ok(mcp_err(AppError::new(
                                ErrorKind::Input,
                                Key::ErrorPortInvalid,
                            )));
                        }
                    },
                };
                let bind_ip = args
                    .get("bind_ip")
                    .and_then(Value::as_str)
                    .map(str::to_owned);

                let start_res: crate::error::AppResult<()> = match kind {
                    ServiceKind::Http => {
                        let root_dir = args
                            .get("root_dir")
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        let directory_listing =
                            args.get("directory_listing").and_then(Value::as_bool);
                        self.manager
                            .start_http(HttpStartInput {
                                root_dir,
                                bind_ip,
                                port,
                                directory_listing,
                            })
                            .await
                            .map(|_| ())
                    }
                    ServiceKind::Ftp => {
                        let root_dir = args
                            .get("root_dir")
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        let allow_write = args.get("allow_write").and_then(Value::as_bool);
                        let anonymous = args.get("anonymous").and_then(Value::as_bool);
                        let username = args
                            .get("username")
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        let password = args
                            .get("password")
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        self.manager
                            .start_ftp(FtpStartInput {
                                root_dir,
                                bind_ip,
                                port,
                                allow_write,
                                anonymous,
                                username,
                                password,
                            })
                            .await
                            .map(|_| ())
                    }
                    ServiceKind::Tftp => {
                        let root_dir = args
                            .get("root_dir")
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        let allow_write = args.get("allow_write").and_then(Value::as_bool);
                        self.manager
                            .start_tftp(TftpStartInput {
                                root_dir,
                                bind_ip,
                                port,
                                allow_write,
                            })
                            .await
                            .map(|_| ())
                    }
                    ServiceKind::Webhook => {
                        let status_code = match args.get("status_code") {
                            None | Some(Value::Null) => None,
                            Some(v) => match v
                                .as_u64()
                                .and_then(|n| u16::try_from(n).ok())
                                .map(validate_webhook_status_code)
                            {
                                Some(Ok(code)) => Some(code),
                                _ => {
                                    return Ok(mcp_err(AppError::new(
                                        ErrorKind::Input,
                                        Key::ErrorStatusCodeInvalid,
                                    )));
                                }
                            },
                        };
                        self.manager
                            .start_webhook(WebhookStartInput {
                                bind_ip,
                                port,
                                status_code,
                            })
                            .await
                            .map(|_| ())
                    }
                    ServiceKind::Speedtest => self
                        .manager
                        .start_speedtest(SpeedtestStartInput { bind_ip, port })
                        .await
                        .map(|_| ()),
                };

                if let Err(err) = start_res {
                    return Ok(mcp_err(err));
                }

                let snap = self.manager.snapshot().map_err(map_app_error)?;
                self.broadcast(context, None, project_live_patch(&snap))
                    .await;
                let structured = project_mcp_services(&snap);
                let text = format!("Started {} service", kind.as_str());
                Ok(mcp_ok(text, structured))
            }
            "stop_service" => {
                let Some(target) = args.get("service").and_then(Value::as_str) else {
                    return Ok(mcp_err(AppError::new(
                        ErrorKind::Input,
                        Key::ErrorServiceInvalid,
                    )));
                };
                let stopped = match target.trim().to_ascii_lowercase().as_str() {
                    "http" => self.manager.stop_http().await,
                    "ftp" => self.manager.stop_ftp().await,
                    "tftp" => self.manager.stop_tftp().await,
                    "webhook" => self.manager.stop_webhook().await,
                    "speedtest" => self.manager.stop_speedtest().await,
                    "all" => self.manager.stop_all().await,
                    _ => Err(AppError::new(ErrorKind::Input, Key::ErrorServiceInvalid)),
                };
                if let Err(err) = stopped {
                    return Ok(mcp_err(err));
                }
                let snap = self.manager.snapshot().map_err(map_app_error)?;
                self.broadcast(context, None, project_live_patch(&snap))
                    .await;
                Ok(mcp_ok(
                    format!("Stopped {target}"),
                    project_mcp_services(&snap),
                ))
            }
            "list_webhook_requests" => {
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .map(|n| usize::try_from(n).unwrap_or(MAX_WEBHOOK_REQUESTS))
                    .unwrap_or(MAX_WEBHOOK_REQUESTS)
                    .clamp(1, MAX_WEBHOOK_REQUESTS);
                let requests = match self.manager.list_webhook_requests(limit) {
                    Ok(items) => items,
                    Err(err) => return Ok(mcp_err(err)),
                };
                let text = format!("Captured {} webhook request(s)", requests.len());
                Ok(mcp_ok(
                    text,
                    json!({
                        "count": requests.len(),
                        "requests": requests,
                    }),
                ))
            }
            other => Err(Error::new(-32602, format!("unknown mcp tool: {other}"))),
        }
    }

    async fn dispatch_state_action(
        &self,
        action: &str,
        item_key: Option<&str>,
        payload: &Value,
    ) -> crate::error::AppResult<()> {
        match action {
            "stop-all" => self.manager.stop_all().await.map(|_| ()),

            "http-start" | "http-quick-start" => {
                let root_dir = optional_non_empty_str(payload, "http_root_dir");
                let bind_ip = optional_non_empty_str(payload, "http_bind_ip");
                let port = match payload.get("http_port").and_then(Value::as_str) {
                    Some(raw) => Some(parse_port_str(raw)?),
                    None => None,
                };
                let directory_listing = payload
                    .get("http_directory_listing")
                    .and_then(Value::as_bool);
                self.manager
                    .start_http(HttpStartInput {
                        root_dir,
                        bind_ip,
                        port,
                        directory_listing,
                    })
                    .await
                    .map(|_| ())
            }
            "http-stop" => self.manager.stop_http().await.map(|_| ()),
            "http-select-ip" => {
                let ip = item_key
                    .ok_or_else(|| AppError::new(ErrorKind::Input, Key::ErrorAddressInvalid))?;
                self.manager.select_active_ip(ServiceKind::Http, ip)
            }
            "http-clear-logs" => {
                self.manager.clear_logs(ServiceKind::Http);
                Ok(())
            }

            "ftp-start" | "ftp-quick-start" => {
                let root_dir = optional_non_empty_str(payload, "ftp_root_dir");
                let bind_ip = optional_non_empty_str(payload, "ftp_bind_ip");
                let port = match payload.get("ftp_port").and_then(Value::as_str) {
                    Some(raw) => Some(parse_port_str(raw)?),
                    None => None,
                };
                let allow_write = payload.get("ftp_allow_write").and_then(Value::as_bool);
                let anonymous = payload.get("ftp_anonymous").and_then(Value::as_bool);
                let username = optional_non_empty_str(payload, "ftp_username");
                let password = payload
                    .get("ftp_password")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                self.manager
                    .start_ftp(FtpStartInput {
                        root_dir,
                        bind_ip,
                        port,
                        allow_write,
                        anonymous,
                        username,
                        password,
                    })
                    .await
                    .map(|_| ())
            }
            "ftp-stop" => self.manager.stop_ftp().await.map(|_| ()),
            "ftp-select-ip" => {
                let ip = item_key
                    .ok_or_else(|| AppError::new(ErrorKind::Input, Key::ErrorAddressInvalid))?;
                self.manager.select_active_ip(ServiceKind::Ftp, ip)
            }
            "ftp-clear-logs" => {
                self.manager.clear_logs(ServiceKind::Ftp);
                Ok(())
            }

            "tftp-start" | "tftp-quick-start" => {
                let root_dir = optional_non_empty_str(payload, "tftp_root_dir");
                let bind_ip = optional_non_empty_str(payload, "tftp_bind_ip");
                let port = match payload.get("tftp_port").and_then(Value::as_str) {
                    Some(raw) => Some(parse_port_str(raw)?),
                    None => None,
                };
                let allow_write = payload.get("tftp_allow_write").and_then(Value::as_bool);
                self.manager
                    .start_tftp(TftpStartInput {
                        root_dir,
                        bind_ip,
                        port,
                        allow_write,
                    })
                    .await
                    .map(|_| ())
            }
            "tftp-stop" => self.manager.stop_tftp().await.map(|_| ()),
            "tftp-select-ip" => {
                let ip = item_key
                    .ok_or_else(|| AppError::new(ErrorKind::Input, Key::ErrorAddressInvalid))?;
                self.manager.select_active_ip(ServiceKind::Tftp, ip)
            }
            "tftp-clear-logs" => {
                self.manager.clear_logs(ServiceKind::Tftp);
                Ok(())
            }

            "webhook-start" | "webhook-quick-start" => {
                let bind_ip = optional_non_empty_str(payload, "webhook_bind_ip");
                let port = match payload.get("webhook_port").and_then(Value::as_str) {
                    Some(raw) => Some(parse_port_str(raw)?),
                    None => None,
                };
                let status_code = match payload.get("webhook_status_code").and_then(Value::as_str) {
                    Some(raw) => Some(parse_webhook_status_code(raw)?),
                    None => None,
                };
                self.manager
                    .start_webhook(WebhookStartInput {
                        bind_ip,
                        port,
                        status_code,
                    })
                    .await
                    .map(|_| ())
            }
            "webhook-stop" => self.manager.stop_webhook().await.map(|_| ()),
            "webhook-select-ip" => {
                let ip = item_key
                    .ok_or_else(|| AppError::new(ErrorKind::Input, Key::ErrorAddressInvalid))?;
                self.manager.select_active_ip(ServiceKind::Webhook, ip)
            }
            "webhook-select-request" => {
                let id =
                    item_key.ok_or_else(|| AppError::new(ErrorKind::Input, Key::ErrorInternal))?;
                self.manager.select_webhook_request(id)
            }
            "webhook-clear-requests" => {
                self.manager.clear_logs(ServiceKind::Webhook);
                Ok(())
            }

            "speedtest-start" | "speedtest-quick-start" => {
                let bind_ip = optional_non_empty_str(payload, "speedtest_bind_ip");
                let port = match payload.get("speedtest_port").and_then(Value::as_str) {
                    Some(raw) => Some(parse_port_str(raw)?),
                    None => None,
                };
                self.manager
                    .start_speedtest(SpeedtestStartInput { bind_ip, port })
                    .await
                    .map(|_| ())
            }
            "speedtest-stop" => self.manager.stop_speedtest().await.map(|_| ()),
            "speedtest-select-ip" => {
                let ip = item_key
                    .ok_or_else(|| AppError::new(ErrorKind::Input, Key::ErrorAddressInvalid))?;
                self.manager.select_active_ip(ServiceKind::Speedtest, ip)
            }
            "speedtest-clear-logs" => {
                self.manager.clear_logs(ServiceKind::Speedtest);
                Ok(())
            }

            _ => Err(AppError::new(ErrorKind::Input, Key::ErrorServiceInvalid)),
        }
    }

    async fn copy_endpoint(
        &self,
        context: &Context,
        caller: Option<&str>,
        kind: ServiceKind,
        item_key: Option<&str>,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let (ip, text) = match self.manager.copyable_endpoint(kind, item_key) {
            Ok(pair) => pair,
            Err(err) => return self.inline_error(context, caller, err).await,
        };
        context
            .request("clipboard.write", json!({ "text": text }), cancel)
            .await?;

        let copied_field = match kind {
            ServiceKind::Http => "http_copied_ip",
            ServiceKind::Ftp => "ftp_copied_ip",
            ServiceKind::Tftp => "tftp_copied_ip",
            ServiceKind::Webhook => "webhook_copied_ip",
            ServiceKind::Speedtest => "speedtest_copied_ip",
        };
        Ok(json!({
            "patch": {
                copied_field: ip,
                "error": Value::Null,
                "show_error": false,
            }
        }))
    }

    async fn copy_log(
        &self,
        context: &Context,
        caller: Option<&str>,
        kind: ServiceKind,
        item_key: Option<&str>,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let Some(id) = item_key else {
            return Err(Error::new(-32602, "missing item_key"));
        };
        let Some(text) = self.manager.copyable_log(kind, id) else {
            return self
                .inline_error(
                    context,
                    caller,
                    AppError::new(ErrorKind::Input, Key::ErrorInternal),
                )
                .await;
        };
        context
            .request("clipboard.write", json!({ "text": text }), cancel)
            .await?;

        let copied_field = match kind {
            ServiceKind::Http => "http_copied_log",
            ServiceKind::Ftp => "ftp_copied_log",
            ServiceKind::Tftp => "tftp_copied_log",
            ServiceKind::Webhook => "webhook_copied_req",
            ServiceKind::Speedtest => "speedtest_copied_log",
        };
        Ok(json!({
            "patch": {
                copied_field: id,
                "error": Value::Null,
                "show_error": false,
            }
        }))
    }

    async fn copy_webhook_body(
        &self,
        context: &Context,
        caller: Option<&str>,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let body = match self.manager.selected_webhook_body() {
            Ok(body) => body,
            Err(err) => return self.inline_error(context, caller, err).await,
        };
        context
            .request("clipboard.write", json!({ "text": body }), cancel)
            .await?;
        Ok(json!({
            "patch": {
                "webhook_copy_body_label": Locale::detect().text(Key::WebhookCopiedBody),
                "error": Value::Null,
                "show_error": false,
            }
        }))
    }

    async fn open_http_browser(
        &self,
        context: &Context,
        caller: Option<&str>,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let (_ip, url) = match self.manager.copyable_endpoint(ServiceKind::Http, None) {
            Ok(pair) => pair,
            Err(err) => return self.inline_error(context, caller, err).await,
        };
        context
            .request("shell.openExternal", json!({ "url": url }), cancel)
            .await?;
        Ok(json!({
            "patch": {
                "error": Value::Null,
                "show_error": false,
            }
        }))
    }

    async fn inline_error(
        &self,
        context: &Context,
        caller: Option<&str>,
        err: AppError,
    ) -> Result<Value> {
        let message = err.localized_message();
        if let Some(caller) = caller {
            let _ = context
                .notify(
                    "view.update",
                    json!({
                        "instance": caller,
                        "patch": {
                            "error": message,
                            "show_error": true,
                        }
                    }),
                )
                .await;
        }
        Err(Error::new(err.rpc_code(), message))
    }

    async fn broadcast(&self, context: &Context, skip: Option<&str>, patch: Value) {
        let instances = self.instances.lock().await.clone();
        for instance in instances {
            if skip == Some(instance.as_str()) {
                continue;
            }
            let _ = context
                .notify(
                    "view.update",
                    json!({ "instance": instance, "patch": patch }),
                )
                .await;
        }
    }
}

/// 读取表单中的可选非空字符串；空白时返回 `None`，让管理器自然回落当前已预填草稿。
fn optional_non_empty_str(payload: &Value, key: &str) -> Option<String> {
    payload
        .get(key)
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

fn instance_id(params: &Value) -> Result<String> {
    params
        .get("instance")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty() && id.len() <= 256)
        .map(str::to_owned)
        .ok_or_else(|| Error::new(-32602, "missing instance"))
}

fn map_app_error(err: AppError) -> Error {
    Error::new(err.rpc_code(), err.localized_message())
}

fn mcp_ok(text: String, structured: Value) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "structured_content": structured,
        "is_error": false,
    })
}

fn mcp_err(err: AppError) -> Value {
    let message = err.localized_message();
    json!({
        "content": [{ "type": "text", "text": message }],
        "structured_content": {
            "error": message,
            "code": err.rpc_code(),
        },
        "is_error": true,
    })
}
