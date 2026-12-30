#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

const MAX_MULTICALL_DEPTH: usize = 1;
const MAX_BATCH_SIZE: usize = 64;
const MAX_WS_MESSAGE_BYTES: usize = 2 * 1024 * 1024;
const MAX_WS_FRAME_BYTES: usize = 1024 * 1024;

use axum::Router;
use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use futures::{SinkExt, StreamExt};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use stacy_core::{
    Checksum, GlobalStats, JobManager, JobSnapshot, JobSpec, JobStatus, Result, StacyError,
    TransferOptions, parse_speed_limit, sanitize_filename,
};
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use url::Url;

#[derive(Debug, Clone)]
pub struct RpcConfig {
    pub bind_addr: SocketAddr,
    pub secret: Option<String>,
    pub default_options: TransferOptions,
    pub allow_origin_all: bool,
}

#[derive(Clone)]
struct RpcState {
    manager: Arc<JobManager>,
    secret: Option<String>,
    default_options: Arc<RwLock<TransferOptions>>,
    allow_origin_all: bool,
    session_id: String,
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[serde(default)]
    jsonrpc: Option<String>,
    method: String,
    #[serde(default)]
    params: Option<Value>,
    #[serde(default)]
    id: Option<Value>,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
    id: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i32,
    message: String,
}

impl JsonRpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            result: Some(result),
            error: None,
            id,
        }
    }

    fn err(id: Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
            id,
        }
    }
}

pub fn build_rpc_router(manager: Arc<JobManager>, config: RpcConfig) -> Router {
    build_rpc_router_with_shared_options(
        manager,
        config.secret,
        Arc::new(RwLock::new(config.default_options)),
        config.allow_origin_all,
    )
}

fn generate_session_id() -> String {
    let mut rng = rand::rng();
    let hi: u64 = rng.random();
    let lo: u64 = rng.random();
    format!("stacy-{hi:016x}{lo:016x}")
}

pub fn build_rpc_router_with_shared_options(
    manager: Arc<JobManager>,
    secret: Option<String>,
    default_options: Arc<RwLock<TransferOptions>>,
    allow_origin_all: bool,
) -> Router {
    let state = RpcState {
        manager,
        secret,
        default_options,
        allow_origin_all,
        session_id: generate_session_id(),
    };
    Router::new()
        .route("/healthz", get(handle_healthz))
        .route(
            "/jsonrpc",
            post(handle_http_rpc)
                .get(handle_ws_rpc)
                .options(handle_options_cors),
        )
        .with_state(state)
}

async fn handle_healthz() -> impl IntoResponse {
    (StatusCode::OK, axum::Json(json!({ "status": "ok" })))
}

pub async fn serve_rpc(manager: Arc<JobManager>, config: RpcConfig) -> Result<()> {
    serve_rpc_with_shared_options(
        manager,
        config.bind_addr,
        config.secret,
        Arc::new(RwLock::new(config.default_options)),
        config.allow_origin_all,
    )
    .await
}

pub async fn serve_rpc_with_shared_options(
    manager: Arc<JobManager>,
    addr: SocketAddr,
    secret: Option<String>,
    default_options: Arc<RwLock<TransferOptions>>,
    allow_origin_all: bool,
) -> Result<()> {
    let shutdown = manager.shutdown_notifier();
    let app =
        build_rpc_router_with_shared_options(manager, secret, default_options, allow_origin_all);
    let listener = TcpListener::bind(addr).await?;
    tracing::info!("stacy JSON-RPC listening on {addr}");

    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown.notified().await;
        })
        .await
        .map_err(|e| StacyError::Io(std::io::Error::other(e)))
}

fn cors_headers(allow_origin_all: bool) -> HeaderMap {
    let mut hdrs = HeaderMap::new();
    if allow_origin_all {
        hdrs.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        );
        hdrs.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("POST, GET, OPTIONS"),
        );
        hdrs.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("Content-Type, Authorization"),
        );
    }
    hdrs
}

async fn handle_options_cors(State(state): State<RpcState>) -> impl IntoResponse {
    (StatusCode::NO_CONTENT, cors_headers(state.allow_origin_all))
}

async fn handle_http_rpc(
    State(state): State<RpcState>,
    headers: HeaderMap,
    axum::Json(payload): axum::Json<Value>,
) -> impl IntoResponse {
    let bearer_ok = check_bearer_header(&headers, state.secret.as_deref());
    let (body_val, _) = dispatch_json_payload(&state, payload, bearer_ok).await;
    (cors_headers(state.allow_origin_all), axum::Json(body_val))
}

fn is_ws_origin_allowed(headers: &HeaderMap, allow_origin_all: bool) -> bool {
    if allow_origin_all {
        return true;
    }
    let Some(origin_val) = headers.get(header::ORIGIN) else {
        // Non-browser clients (CLI, curl, native apps) typically omit Origin.
        return true;
    };
    let Ok(origin_str) = origin_val.to_str() else {
        return false;
    };
    let Ok(origin_url) = Url::parse(origin_str) else {
        return false;
    };
    if !matches!(
        origin_url.scheme().to_ascii_lowercase().as_str(),
        "http" | "https" | "ws" | "wss"
    ) || !origin_url.username().is_empty()
        || origin_url.password().is_some()
    {
        return false;
    }
    let Some(origin_host) = origin_url.host_str() else {
        return false;
    };
    let origin_auth = match origin_url.port() {
        Some(p) => format!("{origin_host}:{p}"),
        None => origin_host.to_string(),
    };
    let Some(host_auth) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    origin_auth.eq_ignore_ascii_case(host_auth)
}

async fn handle_ws_rpc(
    State(state): State<RpcState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    if !is_ws_origin_allowed(&headers, state.allow_origin_all) {
        return (StatusCode::FORBIDDEN, "WebSocket origin not allowed").into_response();
    }
    let bearer_ok = check_bearer_header(&headers, state.secret.as_deref());
    ws.max_message_size(MAX_WS_MESSAGE_BYTES)
        .max_frame_size(MAX_WS_FRAME_BYTES)
        .on_upgrade(move |socket| run_ws_session(socket, state, bearer_ok))
        .into_response()
}

async fn run_ws_session(socket: WebSocket, state: RpcState, bearer_ok: bool) {
    let (mut sender, mut receiver) = socket.split();
    let mut events = state.manager.subscribe_events();
    let mut ws_authed = bearer_ok || state.secret.is_none();

    loop {
        tokio::select! {
            ev = events.recv(), if ws_authed => {
                match ev {
                    Ok(event) => {
                        let note = json!({
                            "jsonrpc": "2.0",
                            "method": event.method,
                            "params": [{ "gid": event.gid }]
                        });
                        if sender.send(Message::Text(note.to_string().into())).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::debug!("RPC WS client lagged by {skipped} events");
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            msg = receiver.next() => {
                match msg {
                    Some(Ok(Message::Text(txt))) => {
                        let resp_val = match serde_json::from_str::<Value>(&txt) {
                            Ok(val) => {
                                let (out, authed) = dispatch_json_payload(&state, val, bearer_ok).await;
                                if authed {
                                    ws_authed = true;
                                }
                                out
                            }
                            Err(e) => json!(JsonRpcResponse::err(Value::Null, -32700, format!("Parse error: {e}"))),
                        };
                        if sender.send(Message::Text(resp_val.to_string().into())).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    _ => {}
                }
            }
        }
    }
}

async fn dispatch_json_payload(state: &RpcState, payload: Value, bearer_ok: bool) -> (Value, bool) {
    match payload {
        Value::Array(items) => {
            if items.len() > MAX_BATCH_SIZE {
                return (
                    json!(JsonRpcResponse::err(
                        Value::Null,
                        -32600,
                        format!("Batch size exceeds limit of {MAX_BATCH_SIZE}")
                    )),
                    false,
                );
            }
            let mut responses = Vec::with_capacity(items.len());
            let mut any_authed = false;
            for item in items {
                let (resp, authed) = dispatch_value_tracked(state, item, bearer_ok, 0).await;
                any_authed |= authed;
                responses.push(resp);
            }
            (json!(responses), any_authed)
        }
        other => {
            let (resp, authed) = dispatch_value_tracked(state, other, bearer_ok, 0).await;
            (json!(resp), authed)
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn check_bearer_header(headers: &HeaderMap, secret: Option<&str>) -> bool {
    let Some(expected) = secret else {
        return true;
    };
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .is_some_and(|tok| constant_time_eq(tok.as_bytes(), expected.as_bytes()))
}

async fn dispatch_value_tracked(
    state: &RpcState,
    raw: Value,
    bearer_ok: bool,
    depth: usize,
) -> (JsonRpcResponse, bool) {
    let req: JsonRpcRequest = match serde_json::from_value(raw) {
        Ok(r) => r,
        Err(e) => {
            return (
                JsonRpcResponse::err(Value::Null, -32600, format!("Invalid request: {e}")),
                false,
            );
        }
    };
    let id = req.id.clone().unwrap_or(Value::Null);
    if let Some(ref ver) = req.jsonrpc
        && ver != "2.0"
    {
        return (
            JsonRpcResponse::err(id, -32600, "Unsupported jsonrpc version"),
            false,
        );
    }

    let mut params = match req.params {
        Some(Value::Array(arr)) => arr,
        None => Vec::new(),
        Some(_) => {
            return (
                JsonRpcResponse::err(id, -32602, "params must be an array"),
                false,
            );
        }
    };

    let is_aria2 = req.method.starts_with("aria2.");

    if req.method == "system.multicall" {
        if depth >= MAX_MULTICALL_DEPTH {
            return (
                JsonRpcResponse::err(id, -32602, "system.multicall nesting depth exceeded"),
                false,
            );
        }
        let Some(calls) = params.first().and_then(|v| v.as_array()) else {
            return (
                JsonRpcResponse::err(id, -32602, "Expected calls array for system.multicall"),
                false,
            );
        };
        if calls.len() > MAX_BATCH_SIZE {
            return (
                JsonRpcResponse::err(
                    id,
                    -32602,
                    format!("system.multicall batch size exceeds limit of {MAX_BATCH_SIZE}"),
                ),
                false,
            );
        }
        let mut results = Vec::with_capacity(calls.len());
        let mut any_authed = false;
        for (idx, call) in calls.iter().enumerate() {
            let Some(obj) = call.as_object() else {
                return (
                    JsonRpcResponse::err(id, -32602, "system.multicall entry must be object"),
                    any_authed,
                );
            };
            let Some(method_name) = obj.get("methodName").and_then(|v| v.as_str()) else {
                return (
                    JsonRpcResponse::err(id, -32602, "multicall missing methodName"),
                    any_authed,
                );
            };
            let call_params = obj.get("params").cloned().unwrap_or_else(|| json!([]));
            let sub_req = json!({
                "jsonrpc": "2.0",
                "id": idx,
                "method": method_name,
                "params": call_params
            });
            let (sub_resp, authed) =
                Box::pin(dispatch_value_tracked(state, sub_req, bearer_ok, depth + 1)).await;
            any_authed |= authed;
            if let Some(err) = sub_resp.error {
                results.push(json!({"code": err.code, "message": err.message}));
            } else {
                results.push(json!([sub_resp.result.unwrap_or(Value::Null)]));
            }
        }
        return (JsonRpcResponse::ok(id, Value::Array(results)), any_authed);
    }

    if let Some(ref secret) = state.secret
        && !bearer_ok
    {
        let expected_tok = format!("token:{secret}");
        let valid = params
            .first()
            .and_then(|v| v.as_str())
            .is_some_and(|s| constant_time_eq(s.as_bytes(), expected_tok.as_bytes()));
        if !valid {
            return (JsonRpcResponse::err(id, 1, "Unauthorized"), false);
        }
        params.remove(0);
    } else if state.secret.is_some()
        && params
            .first()
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.starts_with("token:"))
    {
        params.remove(0);
    }

    let resp = dispatch_method(state, id, &req.method, is_aria2, params).await;
    (resp, true)
}

async fn dispatch_method(
    state: &RpcState,
    id: Value,
    raw_method: &str,
    is_aria2: bool,
    params: Vec<Value>,
) -> JsonRpcResponse {
    let method = raw_method
        .strip_prefix("stacy.")
        .or_else(|| raw_method.strip_prefix("aria2."))
        .unwrap_or(raw_method);

    match method {
        "addUri" => {
            let Some(uris_val) = params.first().and_then(|v| v.as_array()) else {
                return JsonRpcResponse::err(id, -32602, "Expected URIs array as first param");
            };
            let Some(uris) = uris_val
                .iter()
                .map(|v| v.as_str().map(ToString::to_string))
                .collect::<Option<Vec<String>>>()
            else {
                return JsonRpcResponse::err(id, -32602, "All URIs entries must be strings");
            };
            if uris.is_empty() {
                return JsonRpcResponse::err(id, -32602, "URIs array cannot be empty");
            }
            let base_opts = state
                .default_options
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let opts = match apply_rpc_options(base_opts, params.get(1)) {
                Ok(o) => o,
                Err(msg) => return JsonRpcResponse::err(id, -32602, msg),
            };
            let spec = if uris.len() == 1 && uris[0].starts_with("magnet:") {
                JobSpec::Magnet {
                    uri: uris[0].clone(),
                }
            } else {
                JobSpec::Uris { uris }
            };
            let gid = state.manager.enqueue(spec, opts);
            JsonRpcResponse::ok(id, Value::String(gid))
        }
        "addTorrent" => {
            let Some(b64) = params.first().and_then(|v| v.as_str()) else {
                return JsonRpcResponse::err(id, -32602, "Expected base64 torrent string");
            };
            let base_opts = state
                .default_options
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let opts = match apply_rpc_options(base_opts, params.get(2)) {
                Ok(o) => o,
                Err(msg) => return JsonRpcResponse::err(id, -32602, msg),
            };
            let gid = state.manager.enqueue(
                JobSpec::TorrentBytes {
                    data_base64: b64.to_string(),
                },
                opts,
            );
            JsonRpcResponse::ok(id, Value::String(gid))
        }
        "addMetalink" => {
            let Some(b64) = params.first().and_then(|v| v.as_str()) else {
                return JsonRpcResponse::err(id, -32602, "Expected base64 metalink string");
            };
            let base_opts = state
                .default_options
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let opts = match apply_rpc_options(base_opts, params.get(1)) {
                Ok(o) => o,
                Err(msg) => return JsonRpcResponse::err(id, -32602, msg),
            };
            let gid = state.manager.enqueue(
                JobSpec::MetalinkBytes {
                    data_base64: b64.to_string(),
                },
                opts,
            );
            JsonRpcResponse::ok(id, Value::String(gid))
        }
        "pause" | "forcePause" => {
            let Some(gid) = params.first().and_then(|v| v.as_str()) else {
                return JsonRpcResponse::err(id, -32602, "Expected gid");
            };
            match state.manager.pause(gid) {
                Ok(()) => JsonRpcResponse::ok(id, Value::String(gid.to_string())),
                Err(e) => JsonRpcResponse::err(id, 1, e.to_string()),
            }
        }
        "unpause" => {
            let Some(gid) = params.first().and_then(|v| v.as_str()) else {
                return JsonRpcResponse::err(id, -32602, "Expected gid");
            };
            match state.manager.unpause(gid) {
                Ok(()) => JsonRpcResponse::ok(id, Value::String(gid.to_string())),
                Err(e) => JsonRpcResponse::err(id, 1, e.to_string()),
            }
        }
        "remove" | "forceRemove" => {
            let Some(gid) = params.first().and_then(|v| v.as_str()) else {
                return JsonRpcResponse::err(id, -32602, "Expected gid");
            };
            match state.manager.remove(gid) {
                Ok(()) => JsonRpcResponse::ok(id, Value::String(gid.to_string())),
                Err(e) => JsonRpcResponse::err(id, 1, e.to_string()),
            }
        }
        "getVersion" => JsonRpcResponse::ok(
            id,
            json!({
                "version": env!("CARGO_PKG_VERSION"),
                "enabledFeatures": [
                    "Async DNS",
                    "BitTorrent",
                    "FTP",
                    "GZip",
                    "HTTPS",
                    "Metalink",
                    "SFTP"
                ]
            }),
        ),
        "getSessionInfo" => JsonRpcResponse::ok(id, json!({ "sessionId": state.session_id })),
        "pauseAll" | "forcePauseAll" => {
            state.manager.pause_all();
            JsonRpcResponse::ok(id, Value::String("OK".to_string()))
        }
        "unpauseAll" => {
            state.manager.unpause_all();
            JsonRpcResponse::ok(id, Value::String("OK".to_string()))
        }
        "removeDownloadResult" => {
            let Some(gid) = params.first().and_then(|v| v.as_str()) else {
                return JsonRpcResponse::err(id, -32602, "Expected gid");
            };
            match state.manager.remove_download_result(gid) {
                Ok(()) => JsonRpcResponse::ok(id, Value::String("OK".to_string())),
                Err(e) => JsonRpcResponse::err(id, 1, e.to_string()),
            }
        }
        "purgeDownloadResult" => {
            state.manager.purge_download_results();
            JsonRpcResponse::ok(id, Value::String("OK".to_string()))
        }
        "tellStatus" => {
            let Some(gid) = params.first().and_then(|v| v.as_str()) else {
                return JsonRpcResponse::err(id, -32602, "Expected gid");
            };
            let keys = parse_keys_filter(params.get(1));
            match state.manager.tell_status(gid) {
                Ok(snap) => {
                    let val = if is_aria2 {
                        format_aria2_status(&snap, state.manager.job_dir(gid), keys.as_deref())
                    } else {
                        serde_json::to_value(snap).unwrap_or(Value::Null)
                    };
                    JsonRpcResponse::ok(id, val)
                }
                Err(e) => JsonRpcResponse::err(id, 1, e.to_string()),
            }
        }
        "getFiles" => {
            let Some(gid) = params.first().and_then(|v| v.as_str()) else {
                return JsonRpcResponse::err(id, -32602, "Expected gid");
            };
            match state.manager.tell_status(gid) {
                Ok(snap) => JsonRpcResponse::ok(id, Value::Array(format_aria2_files(&snap))),
                Err(e) => JsonRpcResponse::err(id, 1, e.to_string()),
            }
        }
        "getOption" => {
            let Some(gid) = params.first().and_then(|v| v.as_str()) else {
                return JsonRpcResponse::err(id, -32602, "Expected gid");
            };
            match state.manager.job_options(gid) {
                Ok(opts) => JsonRpcResponse::ok(id, format_options_map(&opts)),
                Err(e) => JsonRpcResponse::err(id, 1, e.to_string()),
            }
        }
        "getGlobalOption" => {
            let opts = state
                .default_options
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            JsonRpcResponse::ok(id, format_options_map(&opts))
        }
        "tellActive" => {
            let keys = parse_keys_filter(params.first());
            let list = state.manager.list_by_status(Some(&[JobStatus::Active]));
            let val = if is_aria2 {
                Value::Array(
                    list.iter()
                        .map(|s| {
                            format_aria2_status(s, state.manager.job_dir(&s.gid), keys.as_deref())
                        })
                        .collect(),
                )
            } else {
                serde_json::to_value(list).unwrap_or(Value::Null)
            };
            JsonRpcResponse::ok(id, val)
        }
        "tellWaiting" => {
            let (offset, num) = parse_slice_args(&params);
            let keys = parse_keys_filter(params.get(2));
            let list = state.manager.list_by_status(Some(&[JobStatus::Waiting]));
            let sliced = slice_snapshots(&list, offset, num);
            let val = if is_aria2 {
                Value::Array(
                    sliced
                        .iter()
                        .map(|s| {
                            format_aria2_status(s, state.manager.job_dir(&s.gid), keys.as_deref())
                        })
                        .collect(),
                )
            } else {
                serde_json::to_value(sliced).unwrap_or(Value::Null)
            };
            JsonRpcResponse::ok(id, val)
        }
        "tellStopped" => {
            let (offset, num) = parse_slice_args(&params);
            let keys = parse_keys_filter(params.get(2));
            let list = state.manager.list_by_status(Some(&[
                JobStatus::Paused,
                JobStatus::Complete,
                JobStatus::Error,
                JobStatus::Removed,
            ]));
            let sliced = slice_snapshots(&list, offset, num);
            let val = if is_aria2 {
                Value::Array(
                    sliced
                        .iter()
                        .map(|s| {
                            format_aria2_status(s, state.manager.job_dir(&s.gid), keys.as_deref())
                        })
                        .collect(),
                )
            } else {
                serde_json::to_value(sliced).unwrap_or(Value::Null)
            };
            JsonRpcResponse::ok(id, val)
        }
        "getGlobalStat" => {
            let stats = state.manager.global_stats();
            let val = if is_aria2 {
                format_aria2_global_stat(&stats)
            } else {
                serde_json::to_value(stats).unwrap_or(Value::Null)
            };
            JsonRpcResponse::ok(id, val)
        }
        "changeOption" => {
            let Some(gid) = params.first().and_then(|v| v.as_str()) else {
                return JsonRpcResponse::err(id, -32602, "Expected gid");
            };
            let obj = params.get(1).and_then(|v| v.as_object());
            let dl = match obj.and_then(|m| m.get("max-download-limit")) {
                Some(v) => match parse_rpc_speed_value(v) {
                    Ok(limit) => Some(limit),
                    Err(msg) => return JsonRpcResponse::err(id, -32602, msg),
                },
                None => None,
            };
            let ul = match obj.and_then(|m| m.get("max-upload-limit")) {
                Some(v) => match parse_rpc_speed_value(v) {
                    Ok(limit) => Some(limit),
                    Err(msg) => return JsonRpcResponse::err(id, -32602, msg),
                },
                None => None,
            };
            match state.manager.update_options(gid, dl, ul) {
                Ok(()) => JsonRpcResponse::ok(id, Value::String("OK".to_string())),
                Err(e) => JsonRpcResponse::err(id, 1, e.to_string()),
            }
        }
        "changeGlobalOption" => {
            let new_opts = {
                let current = state
                    .default_options
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                match apply_rpc_options(current, params.first()) {
                    Ok(o) => o,
                    Err(msg) => return JsonRpcResponse::err(id, -32602, msg),
                }
            };
            state
                .manager
                .set_global_limits(new_opts.max_download_limit, new_opts.max_upload_limit);
            *state
                .default_options
                .write()
                .unwrap_or_else(|e| e.into_inner()) = new_opts;
            JsonRpcResponse::ok(id, Value::String("OK".to_string()))
        }
        "shutdown" | "forceShutdown" => {
            state.manager.trigger_shutdown();
            JsonRpcResponse::ok(id, Value::String("OK".to_string()))
        }
        _ => JsonRpcResponse::err(id, -32601, format!("Method not found: {raw_method}")),
    }
}

fn parse_rpc_speed_value(val: &Value) -> std::result::Result<u64, String> {
    if let Some(n) = val.as_u64() {
        return Ok(n);
    }
    if let Some(s) = val.as_str() {
        return parse_speed_limit(s).ok_or_else(|| format!("Invalid speed limit '{s}'"));
    }
    Err("Speed limit must be a string or non-negative integer".to_string())
}

fn parse_rpc_bool(val: &Value) -> Option<bool> {
    val.as_bool()
        .or_else(|| val.as_str().map(|s| s.eq_ignore_ascii_case("true")))
}

fn apply_rpc_options(
    mut opts: TransferOptions,
    val: Option<&Value>,
) -> std::result::Result<TransferOptions, String> {
    let Some(map) = val.and_then(|v| v.as_object()) else {
        return Ok(opts);
    };
    if let Some(dir) = map.get("dir").and_then(|v| v.as_str()) {
        if dir.contains('\0') {
            return Err("Invalid dir option".to_string());
        }
        opts.dir = dir.into();
    }
    if let Some(out) = map.get("out").and_then(|v| v.as_str()) {
        let clean = sanitize_filename(out).map_err(|e| e.to_string())?;
        opts.out = Some(clean);
    }
    if let Some(v) = map.get("max-download-limit") {
        opts.max_download_limit = parse_rpc_speed_value(v)?;
    }
    if let Some(v) = map.get("max-upload-limit") {
        opts.max_upload_limit = parse_rpc_speed_value(v)?;
    }
    if let Some(split) = map.get("split").and_then(|v| {
        v.as_str()
            .and_then(|s| s.parse::<usize>().ok())
            .or_else(|| v.as_u64().map(|n| usize::try_from(n).unwrap_or(64)))
    }) {
        opts.split = split.clamp(1, 64);
    }
    if let Some(conn) = map.get("max-connection-per-server").and_then(|v| {
        v.as_str()
            .and_then(|s| s.parse::<usize>().ok())
            .or_else(|| v.as_u64().map(|n| usize::try_from(n).unwrap_or(64)))
    }) {
        opts.max_connection_per_server = conn.clamp(1, 64);
    }
    if let Some(ua) = map.get("user-agent").and_then(|v| v.as_str()) {
        opts.user_agent = ua.to_string();
    }
    if let Some(proxy) = map.get("all-proxy").and_then(|v| v.as_str()) {
        opts.proxy = if proxy.is_empty() {
            None
        } else {
            Some(proxy.to_string())
        };
    }
    if let Some(allow_ow) = map.get("allow-overwrite").and_then(parse_rpc_bool) {
        opts.allow_overwrite = allow_ow;
    }
    if let Some(cont) = map.get("continue").and_then(parse_rpc_bool) {
        opts.auto_continue = cont;
    }
    if let Some(cs) = map.get("checksum").and_then(|v| v.as_str()) {
        opts.checksum = Some(Checksum::parse(cs).map_err(|e| e.to_string())?);
    }
    Ok(opts)
}

fn parse_keys_filter(val: Option<&Value>) -> Option<Vec<String>> {
    let arr = val?.as_array()?;
    let keys: Vec<String> = arr
        .iter()
        .filter_map(|v| v.as_str().map(ToString::to_string))
        .collect();
    if keys.is_empty() { None } else { Some(keys) }
}

fn parse_slice_args(params: &[Value]) -> (i64, usize) {
    let offset = params.first().and_then(|v| v.as_i64()).unwrap_or(0);
    let num = params
        .get(1)
        .and_then(|v| v.as_u64())
        .map(|n| usize::try_from(n).unwrap_or(usize::MAX))
        .unwrap_or(usize::MAX);
    (offset, num)
}

fn slice_snapshots(list: &[JobSnapshot], offset: i64, num: usize) -> Vec<JobSnapshot> {
    if list.is_empty() || num == 0 {
        return Vec::new();
    }
    let start = if offset < 0 {
        let abs = usize::try_from(offset.unsigned_abs()).unwrap_or(usize::MAX);
        list.len().saturating_sub(abs)
    } else {
        usize::try_from(offset as u64)
            .unwrap_or(usize::MAX)
            .min(list.len())
    };
    list.iter().skip(start).take(num).cloned().collect()
}

fn format_aria2_files(snap: &JobSnapshot) -> Vec<Value> {
    snap.files
        .iter()
        .enumerate()
        .map(|(i, path)| {
            json!({
                "index": (i + 1).to_string(),
                "path": path,
                "length": snap.total_length.to_string(),
                "completedLength": snap.completed_length.to_string(),
                "selected": "true",
                "uris": []
            })
        })
        .collect()
}

fn format_aria2_status(snap: &JobSnapshot, dir: Option<String>, keys: Option<&[String]>) -> Value {
    let status_str = match snap.status {
        JobStatus::Active => "active",
        JobStatus::Waiting => "waiting",
        JobStatus::Paused => "paused",
        JobStatus::Complete => "complete",
        JobStatus::Error => "error",
        JobStatus::Removed => "removed",
    };
    let mut map = serde_json::Map::new();
    map.insert("gid".to_string(), Value::String(snap.gid.clone()));
    map.insert("status".to_string(), Value::String(status_str.to_string()));
    map.insert(
        "totalLength".to_string(),
        Value::String(snap.total_length.to_string()),
    );
    map.insert(
        "completedLength".to_string(),
        Value::String(snap.completed_length.to_string()),
    );
    map.insert(
        "uploadLength".to_string(),
        Value::String(snap.upload_length.to_string()),
    );
    map.insert(
        "downloadSpeed".to_string(),
        Value::String(snap.download_speed.to_string()),
    );
    map.insert(
        "uploadSpeed".to_string(),
        Value::String(snap.upload_speed.to_string()),
    );
    map.insert(
        "connections".to_string(),
        Value::String(snap.connections.to_string()),
    );
    map.insert("dir".to_string(), Value::String(dir.unwrap_or_default()));
    map.insert("files".to_string(), Value::Array(format_aria2_files(snap)));
    if let Some(ref ih) = snap.info_hash {
        map.insert("infoHash".to_string(), Value::String(ih.clone()));
    }
    if let Some(ref err) = snap.error_message {
        map.insert("errorCode".to_string(), Value::String("1".to_string()));
        map.insert("errorMessage".to_string(), Value::String(err.clone()));
    }
    if let Some(allowed) = keys {
        map.retain(|k, _| allowed.iter().any(|ak| ak == k));
    }
    Value::Object(map)
}

fn format_aria2_global_stat(stats: &GlobalStats) -> Value {
    json!({
        "downloadSpeed": stats.download_speed.to_string(),
        "uploadSpeed": stats.upload_speed.to_string(),
        "numActive": stats.num_active.to_string(),
        "numWaiting": stats.num_waiting.to_string(),
        "numStopped": stats.num_stopped.to_string(),
        "numStoppedTotal": stats.num_stopped.to_string(),
    })
}

fn format_options_map(opts: &TransferOptions) -> Value {
    json!({
        "dir": opts.dir.to_string_lossy(),
        "split": opts.split.to_string(),
        "max-connection-per-server": opts.max_connection_per_server.to_string(),
        "min-split-size": opts.min_split_size.to_string(),
        "max-concurrent-downloads": opts.max_concurrent_downloads.to_string(),
        "max-download-limit": opts.max_download_limit.to_string(),
        "max-upload-limit": opts.max_upload_limit.to_string(),
        "allow-overwrite": opts.allow_overwrite.to_string(),
        "continue": opts.auto_continue.to_string(),
        "check-certificate": opts.check_certificate.to_string(),
        "user-agent": opts.user_agent,
        "enable-dht": opts.enable_dht.to_string(),
    })
}
