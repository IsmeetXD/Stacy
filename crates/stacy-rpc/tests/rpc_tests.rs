use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use stacy_core::{
    BoxFuture, JobManager, JobRunner, JobSpec, ProgressHandle, Result, TransferOptions,
};
use stacy_rpc::{RpcConfig, build_rpc_router};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct DummyRunner {
    block_first: AtomicBool,
}

impl JobRunner for DummyRunner {
    fn run_job(
        &self,
        _spec: JobSpec,
        _options: TransferOptions,
        progress: ProgressHandle,
    ) -> BoxFuture<'static, Result<()>> {
        let should_wait = self.block_first.swap(false, Ordering::SeqCst);
        Box::pin(async move {
            if should_wait {
                while !progress.is_cancelled() {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                return Err(stacy_core::StacyError::Cancelled);
            }
            progress.set_total_length(100);
            progress.set_completed_length(100);
            Ok(())
        })
    }
}

#[tokio::test]
async fn test_jsonrpc_auth_add_uri_and_status() {
    let manager = JobManager::new(
        Arc::new(DummyRunner {
            block_first: AtomicBool::new(false),
        }),
        2,
    );
    let app = build_rpc_router(
        manager,
        RpcConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            secret: Some("s3cr3t".to_string()),
            default_options: TransferOptions::default(),
            allow_origin_all: false,
        },
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // Unauthorized without token
    let client = reqwest_free_http_post(
        addr,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "stacy.getGlobalStat",
            "params": []
        }),
    )
    .await;
    assert!(client["error"].is_object());

    // Authorized addUri
    let add = reqwest_free_http_post(
        addr,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "stacy.addUri",
            "params": ["token:s3cr3t", ["https://example.com/file.bin"]]
        }),
    )
    .await;
    let gid = add["result"].as_str().unwrap().to_string();

    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let stat = reqwest_free_http_post(
        addr,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "stacy.tellStatus",
            "params": ["token:s3cr3t", gid]
        }),
    )
    .await;
    assert_eq!(stat["result"]["status"], "complete");

    // Healthcheck endpoint
    let mut hs = tokio::net::TcpStream::connect(addr).await.unwrap();
    hs.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut hresp = String::new();
    hs.read_to_string(&mut hresp).await.unwrap();
    assert!(hresp.starts_with("HTTP/1.1 200"));
    assert!(hresp.contains("\"status\":\"ok\""));
}

#[tokio::test]
async fn test_jsonrpc_lifecycle_batch_change_option_and_websocket() {
    let manager = JobManager::new(
        Arc::new(DummyRunner {
            block_first: AtomicBool::new(true),
        }),
        2,
    );
    let app = build_rpc_router(
        manager,
        RpcConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            secret: Some("wssecret".to_string()),
            default_options: TransferOptions::default(),
            allow_origin_all: true,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // Connect WebSocket client first so we also receive push notifications.
    let mut ws = tokio::net::TcpStream::connect(addr).await.unwrap();
    let ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
    let hs = format!(
        "GET /jsonrpc HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer wssecret\r\n\r\n"
    );
    ws.write_all(hs.as_bytes()).await.unwrap();
    let mut hs_buf = [0u8; 512];
    let n = ws.read(&mut hs_buf).await.unwrap();
    let hs_resp = String::from_utf8_lossy(&hs_buf[..n]);
    assert!(hs_resp.contains("101 Switching Protocols"));

    // Batch request: addUri + changeGlobalOption + getGlobalStat
    let batch = reqwest_free_http_post_any(
        addr,
        json!([
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "stacy.addUri",
                "params": ["token:wssecret", ["https://example.com/slow.bin"]]
            },
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "stacy.changeGlobalOption",
                "params": ["token:wssecret", {"max-download-limit": "1M"}]
            },
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "stacy.getGlobalStat",
                "params": ["token:wssecret"]
            }
        ]),
    )
    .await;
    let gid = batch[0]["result"].as_str().unwrap().to_string();
    assert_eq!(batch[1]["result"], "OK");

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let active = reqwest_free_http_post(
        addr,
        json!({"jsonrpc": "2.0", "id": 13, "method": "stacy.tellActive", "params": ["token:wssecret"]}),
    )
    .await;
    assert_eq!(active["result"].as_array().unwrap().len(), 1);

    let pause = reqwest_free_http_post(
        addr,
        json!({"jsonrpc": "2.0", "id": 14, "method": "stacy.pause", "params": ["token:wssecret", gid]}),
    )
    .await;
    assert_eq!(pause["result"], gid);

    let change_opt = reqwest_free_http_post(
        addr,
        json!({"jsonrpc": "2.0", "id": 15, "method": "stacy.changeOption", "params": ["token:wssecret", gid, {"max-download-limit": "500K"}]}),
    )
    .await;
    assert_eq!(change_opt["result"], "OK");

    let unpause = reqwest_free_http_post(
        addr,
        json!({"jsonrpc": "2.0", "id": 16, "method": "stacy.unpause", "params": ["token:wssecret", gid]}),
    )
    .await;
    assert_eq!(unpause["result"], gid);
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;

    let stopped = reqwest_free_http_post(
        addr,
        json!({"jsonrpc": "2.0", "id": 17, "method": "stacy.tellStopped", "params": ["token:wssecret"]}),
    )
    .await;
    assert_eq!(stopped["result"][0]["status"], "complete");

    // Verify WebSocket client receives at least one event frame.
    let frame_txt = read_ws_text_frame(&mut ws).await;
    assert!(frame_txt.contains("stacy.onDownload"));
}

#[tokio::test]
async fn test_aria2_frontend_compat_multicall_version_and_cors() {
    let manager = JobManager::new(
        Arc::new(DummyRunner {
            block_first: AtomicBool::new(false),
        }),
        2,
    );
    let app = build_rpc_router(
        manager,
        RpcConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            secret: Some("ariasecret".to_string()),
            default_options: TransferOptions::default(),
            allow_origin_all: true,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // 1. CORS OPTIONS preflight for browser UIs like AriaNg
    let mut opt_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let opt_req = format!(
        "OPTIONS /jsonrpc HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://localhost:8080\r\nConnection: close\r\n\r\n"
    );
    opt_stream.write_all(opt_req.as_bytes()).await.unwrap();
    let mut opt_resp = String::new();
    opt_stream.read_to_string(&mut opt_resp).await.unwrap();
    assert!(opt_resp.contains("204 No Content"));
    assert!(
        opt_resp
            .to_ascii_lowercase()
            .contains("access-control-allow-origin: *")
    );

    // 2. system.multicall calling aria2.getVersion + aria2.getGlobalOption + aria2.addUri
    let mc = reqwest_free_http_post(
        addr,
        json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "system.multicall",
            "params": [[
                { "methodName": "aria2.getVersion", "params": ["token:ariasecret"] },
                { "methodName": "aria2.getGlobalOption", "params": ["token:ariasecret"] },
                { "methodName": "aria2.addUri", "params": ["token:ariasecret", ["https://example.com/a.bin"]] }
            ]]
        }),
    )
    .await;
    let arr = mc["result"].as_array().unwrap();
    assert!(
        arr[0][0]["enabledFeatures"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "BitTorrent")
    );
    assert!(arr[1][0]["split"].is_string());
    let gid = arr[2][0].as_str().unwrap().to_string();

    tokio::time::sleep(std::time::Duration::from_millis(60)).await;

    // 3. aria2.tellStatus returns aria2-schema stringified numbers + structured files
    let st = reqwest_free_http_post(
        addr,
        json!({
            "jsonrpc": "2.0",
            "id": 100,
            "method": "aria2.tellStatus",
            "params": ["token:ariasecret", gid]
        }),
    )
    .await;
    assert_eq!(st["result"]["status"], "complete");
    assert_eq!(st["result"]["totalLength"], "100");
    assert_eq!(st["result"]["completedLength"], "100");
    assert!(st["result"]["files"].is_array());

    // 4. aria2.getGlobalStat + aria2.purgeDownloadResult
    let gs = reqwest_free_http_post(
        addr,
        json!({"jsonrpc": "2.0", "id": 101, "method": "aria2.getGlobalStat", "params": ["token:ariasecret"]}),
    )
    .await;
    assert_eq!(gs["result"]["numStopped"], "1");

    let purge = reqwest_free_http_post(
        addr,
        json!({"jsonrpc": "2.0", "id": 102, "method": "aria2.purgeDownloadResult", "params": ["token:ariasecret"]}),
    )
    .await;
    assert_eq!(purge["result"], "OK");
}

#[tokio::test]
async fn test_websocket_blocks_events_until_authenticated() {
    let manager = JobManager::new(
        Arc::new(DummyRunner {
            block_first: AtomicBool::new(false),
        }),
        2,
    );
    let app = build_rpc_router(
        manager,
        RpcConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            secret: Some("ws-gate-secret".to_string()),
            default_options: TransferOptions::default(),
            allow_origin_all: false,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // Connect WebSocket WITHOUT Bearer header.
    let mut ws = tokio::net::TcpStream::connect(addr).await.unwrap();
    let hs = format!(
        "GET /jsonrpc HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    ws.write_all(hs.as_bytes()).await.unwrap();
    let mut hs_buf = [0u8; 512];
    let n = ws.read(&mut hs_buf).await.unwrap();
    assert!(String::from_utf8_lossy(&hs_buf[..n]).contains("101 Switching Protocols"));

    // Trigger an HTTP job while WS is unauthenticated -> WS must NOT receive event push.
    let _ = reqwest_free_http_post(
        addr,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "stacy.addUri",
            "params": ["token:ws-gate-secret", ["https://example.com/unauthed-check.bin"]]
        }),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let unauthed_recv = tokio::time::timeout(
        std::time::Duration::from_millis(80),
        read_ws_text_frame(&mut ws),
    )
    .await;
    assert!(
        unauthed_recv.is_err(),
        "unauthenticated WS client should not receive event notifications"
    );

    // Authenticate over WebSocket via token param, then trigger another job -> WS receives push.
    let auth_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "stacy.getVersion",
        "params": ["token:ws-gate-secret"]
    })
    .to_string();
    write_ws_masked_text_frame(&mut ws, auth_req.as_bytes()).await;
    let auth_resp = read_ws_text_frame(&mut ws).await;
    assert!(auth_resp.contains("\"result\""));

    let _ = reqwest_free_http_post(
        addr,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "stacy.addUri",
            "params": ["token:ws-gate-secret", ["https://example.com/authed-check.bin"]]
        }),
    )
    .await;
    let evt_frame = read_ws_text_frame(&mut ws).await;
    assert!(evt_frame.contains("stacy.onDownload"));
}

async fn write_ws_masked_text_frame(stream: &mut tokio::net::TcpStream, payload: &[u8]) {
    let mut frame = Vec::with_capacity(payload.len() + 8);
    frame.push(0x81); // FIN + text opcode
    assert!(payload.len() < 126);
    frame.push(0x80 | (payload.len() as u8)); // MASK=1
    let mask = [0x12, 0x34, 0x56, 0x78];
    frame.extend_from_slice(&mask);
    for (i, b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i % 4]);
    }
    stream.write_all(&frame).await.unwrap();
}

async fn read_ws_text_frame(stream: &mut tokio::net::TcpStream) -> String {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await.unwrap();
    let len_byte = hdr[1] & 0x7f;
    let len = if len_byte == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext).await.unwrap();
        u16::from_be_bytes(ext) as usize
    } else {
        len_byte as usize
    };
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await.unwrap();
    String::from_utf8(payload).unwrap()
}

async fn reqwest_free_http_post_any(addr: SocketAddr, body: Value) -> Value {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let payload = body.to_string();
    let req = format!(
        "POST /jsonrpc HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.unwrap();
    let (_hdr, json_body) = resp.split_once("\r\n\r\n").unwrap();
    let trimmed = json_body.trim();
    if let (Some(start), Some(end)) = (trimmed.find('['), trimmed.rfind(']')) {
        serde_json::from_str(&trimmed[start..=end]).unwrap()
    } else {
        panic!("Unexpected batch HTTP response: {resp}");
    }
}

async fn reqwest_free_http_post(addr: SocketAddr, body: Value) -> Value {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let payload = body.to_string();
    let req = format!(
        "POST /jsonrpc HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.unwrap();
    let (_hdr, json_body) = resp.split_once("\r\n\r\n").unwrap();
    // Handle chunked or plain JSON
    let trimmed = json_body.trim();
    if let Some(start) = trimmed.find('{')
        && let Some(end) = trimmed.rfind('}')
    {
        serde_json::from_str(&trimmed[start..=end]).unwrap()
    } else {
        panic!("Unexpected HTTP response: {resp}");
    }
}

// Keep unused imports checked cleanly
#[allow(dead_code)]
fn _typecheck(_r: Request<Body>, _s: StatusCode) {}

#[tokio::test]
async fn test_ws_origin_validation_and_session_id_and_multicall_limits() {
    let runner = Arc::new(DummyRunner {
        block_first: AtomicBool::new(false),
    });
    let m1 = JobManager::new(runner.clone(), 2);
    let m2 = JobManager::new(runner, 2);

    let app1 = build_rpc_router(
        m1,
        RpcConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            secret: None,
            default_options: TransferOptions::default(),
            allow_origin_all: false,
        },
    );
    let app2 = build_rpc_router(
        m2,
        RpcConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            secret: None,
            default_options: TransferOptions::default(),
            allow_origin_all: true,
        },
    );

    let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr1 = l1.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(l1, app1).await.unwrap();
    });

    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = l2.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(l2, app2).await.unwrap();
    });

    // 1. WebSocket with foreign Origin rejected when allow_origin_all = false
    let mut evil_ws = tokio::net::TcpStream::connect(addr1).await.unwrap();
    let evil_req = format!(
        "GET /jsonrpc HTTP/1.1\r\nHost: {addr1}\r\nOrigin: http://evil.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    evil_ws.write_all(evil_req.as_bytes()).await.unwrap();
    let mut evil_buf = [0u8; 256];
    let n = evil_ws.read(&mut evil_buf).await.unwrap();
    let evil_resp = String::from_utf8_lossy(&evil_buf[..n]);
    assert!(evil_resp.starts_with("HTTP/1.1 403"));

    // 2. WebSocket with matching Origin allowed when allow_origin_all = false
    let mut same_ws = tokio::net::TcpStream::connect(addr1).await.unwrap();
    let same_req = format!(
        "GET /jsonrpc HTTP/1.1\r\nHost: {addr1}\r\nOrigin: http://{addr1}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    same_ws.write_all(same_req.as_bytes()).await.unwrap();
    let mut same_buf = [0u8; 256];
    let n = same_ws.read(&mut same_buf).await.unwrap();
    let same_resp = String::from_utf8_lossy(&same_buf[..n]);
    assert!(same_resp.starts_with("HTTP/1.1 101"));

    // 3. WebSocket with foreign Origin allowed when allow_origin_all = true
    let mut cors_ws = tokio::net::TcpStream::connect(addr2).await.unwrap();
    let cors_req = format!(
        "GET /jsonrpc HTTP/1.1\r\nHost: {addr2}\r\nOrigin: http://evil.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    cors_ws.write_all(cors_req.as_bytes()).await.unwrap();
    let mut cors_buf = [0u8; 256];
    let n = cors_ws.read(&mut cors_buf).await.unwrap();
    let cors_resp = String::from_utf8_lossy(&cors_buf[..n]);
    assert!(cors_resp.starts_with("HTTP/1.1 101"));

    // 4. Random per-router session_id
    let s1 = reqwest_free_http_post(
        addr1,
        json!({"jsonrpc": "2.0", "id": 1, "method": "stacy.getSessionInfo", "params": []}),
    )
    .await;
    let s2 = reqwest_free_http_post(
        addr2,
        json!({"jsonrpc": "2.0", "id": 2, "method": "stacy.getSessionInfo", "params": []}),
    )
    .await;
    let id1 = s1["result"]["sessionId"].as_str().unwrap();
    let id2 = s2["result"]["sessionId"].as_str().unwrap();
    assert!(id1.starts_with("stacy-"));
    assert_ne!(id1, "stacy-session-1");
    assert_ne!(id1, id2);

    // 5. Nested system.multicall is rejected
    let nested = reqwest_free_http_post(
        addr1,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "system.multicall",
            "params": [[
                {
                    "methodName": "system.multicall",
                    "params": [[{ "methodName": "stacy.getVersion", "params": [] }]]
                }
            ]]
        }),
    )
    .await;
    assert_eq!(nested["result"][0]["code"], -32602);

    // 6. Oversized system.multicall batch is rejected
    let big_calls: Vec<Value> = (0..65)
        .map(|_| json!({"methodName": "stacy.getVersion", "params": []}))
        .collect();
    let oversized_mc = reqwest_free_http_post(
        addr1,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "system.multicall",
            "params": [big_calls]
        }),
    )
    .await;
    assert_eq!(oversized_mc["error"]["code"], -32602);

    // 7. Oversized top-level batch array is rejected
    let big_batch: Vec<Value> = (0..65)
        .map(|i| json!({"jsonrpc": "2.0", "id": i, "method": "stacy.getVersion", "params": []}))
        .collect();
    let oversized_batch = reqwest_free_http_post(addr1, Value::Array(big_batch)).await;
    assert_eq!(oversized_batch["error"]["code"], -32600);

    // 8. Non-string URI entries and path traversal `out` option are rejected with -32602
    let bad_uri = reqwest_free_http_post(
        addr1,
        json!({"jsonrpc": "2.0", "id": 5, "method": "stacy.addUri", "params": [["https://example.com/a", 42]]}),
    )
    .await;
    assert_eq!(bad_uri["error"]["code"], -32602);

    let bad_out = reqwest_free_http_post(
        addr1,
        json!({"jsonrpc": "2.0", "id": 6, "method": "stacy.addUri", "params": [["https://example.com/a"], {"out": ".."}]}),
    )
    .await;
    assert_eq!(bad_out["error"]["code"], -32602);

    let bad_limit = reqwest_free_http_post(
        addr1,
        json!({"jsonrpc": "2.0", "id": 7, "method": "stacy.changeGlobalOption", "params": [{"max-download-limit": "not-a-rate"}]}),
    )
    .await;
    assert_eq!(bad_limit["error"]["code"], -32602);
}
