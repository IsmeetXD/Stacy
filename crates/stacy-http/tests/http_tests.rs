use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use base64::Engine as _;
use sha2::{Digest, Sha256};
use stacy_core::{Checksum, HashAlgorithm, ProgressHandle, TransferOptions, hash_bytes};
use stacy_http::{build_client, download_http, probe_url};
use tokio::net::TcpListener;
use tokio::sync::watch;
use url::Url;

#[derive(Clone)]
struct ServerState {
    payload: Arc<Vec<u8>>,
    digest_header: String,
}

async fn handle_file(State(state): State<ServerState>, headers: HeaderMap) -> impl IntoResponse {
    let total = state.payload.len();
    if let Some(range_val) = headers.get(header::RANGE).and_then(|v| v.to_str().ok())
        && let Some(spec) = range_val.strip_prefix("bytes=")
        && let Some((s, e)) = spec.split_once('-')
        && let (Ok(start), Ok(end)) = (s.parse::<usize>(), e.parse::<usize>())
        && start <= end
        && end < total
    {
        let slice = state.payload[start..=end].to_vec();
        let mut resp_headers = HeaderMap::new();
        resp_headers.insert(header::ACCEPT_RANGES, "bytes".parse().unwrap());
        resp_headers.insert(
            header::CONTENT_RANGE,
            format!("bytes {start}-{end}/{total}").parse().unwrap(),
        );
        resp_headers.insert("digest", state.digest_header.parse().unwrap());
        return (StatusCode::PARTIAL_CONTENT, resp_headers, Body::from(slice));
    }

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(header::ACCEPT_RANGES, "bytes".parse().unwrap());
    resp_headers.insert(header::CONTENT_LENGTH, total.to_string().parse().unwrap());
    resp_headers.insert(
        header::CONTENT_DISPOSITION,
        "attachment; filename=\"artifact.bin\"".parse().unwrap(),
    );
    resp_headers.insert("digest", state.digest_header.parse().unwrap());
    (
        StatusCode::OK,
        resp_headers,
        Body::from(state.payload.as_ref().clone()),
    )
}

#[tokio::test]
async fn test_segmented_http_download_and_digest_verification() {
    let payload: Vec<u8> = (0..(1500 * 1024)).map(|i| (i % 251) as u8).collect();
    let digest = Sha256::digest(&payload);
    let b64 = base64::engine::general_purpose::STANDARD.encode(digest);
    let state = ServerState {
        payload: Arc::new(payload.clone()),
        digest_header: format!("SHA-256={b64}"),
    };

    let app = Router::new()
        .route("/download", get(handle_file))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("stacy_http_test_{ns}"));
    std::fs::create_dir_all(&dir).unwrap();

    let options = TransferOptions {
        dir: dir.clone(),
        split: 4,
        min_split_size: 64 * 1024,
        ..Default::default()
    };

    let (_tx, rx) = watch::channel(false);
    let progress = ProgressHandle::new(rx);
    let url = Url::parse(&format!("http://{addr}/download")).unwrap();

    let outcome = download_http(&[url], &options, &progress, false)
        .await
        .unwrap();
    let out_path = outcome.output_path.unwrap();
    assert_eq!(out_path.file_name().unwrap(), "artifact.bin");
    assert_eq!(std::fs::read(&out_path).unwrap(), payload);

    let _ = std::fs::remove_dir_all(dir);
}

#[derive(Clone)]
struct FlakyState {
    payload: Arc<Vec<u8>>,
    fail_once: Arc<AtomicUsize>,
    mirror_url: String,
}

async fn handle_flaky(State(state): State<FlakyState>, headers: HeaderMap) -> impl IntoResponse {
    let total = state.payload.len();
    if let Some(range_val) = headers.get(header::RANGE).and_then(|v| v.to_str().ok())
        && let Some(spec) = range_val.strip_prefix("bytes=")
        && let Some((s, e)) = spec.split_once('-')
        && let (Ok(start), Ok(end)) = (s.parse::<usize>(), e.parse::<usize>())
    {
        if state.fail_once.fetch_add(1, Ordering::Relaxed) == 0 {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                HeaderMap::new(),
                Body::empty(),
            );
        }
        let slice = state.payload[start..=end].to_vec();
        let mut h = HeaderMap::new();
        h.insert(header::ACCEPT_RANGES, "bytes".parse().unwrap());
        h.insert(
            header::CONTENT_RANGE,
            format!("bytes {start}-{end}/{total}").parse().unwrap(),
        );
        return (StatusCode::PARTIAL_CONTENT, h, Body::from(slice));
    }

    let mut h = HeaderMap::new();
    h.insert(header::ACCEPT_RANGES, "bytes".parse().unwrap());
    h.insert(header::CONTENT_LENGTH, total.to_string().parse().unwrap());
    h.insert(
        header::CONTENT_DISPOSITION,
        "attachment; filename=\"../../evil/safe.bin\""
            .parse()
            .unwrap(),
    );
    h.insert(header::SET_COOKIE, "sid=xyz999; Path=/".parse().unwrap());
    h.insert(
        header::LINK,
        format!("<{}>; rel=duplicate", state.mirror_url)
            .parse()
            .unwrap(),
    );
    (
        StatusCode::OK,
        h,
        Body::from(state.payload.as_ref().clone()),
    )
}

#[tokio::test]
async fn test_http_retry_cookies_sanitization_and_metalink_link_probe() {
    let payload: Vec<u8> = (0..(512 * 1024)).map(|i| (i % 233) as u8).collect();
    let state = FlakyState {
        payload: Arc::new(payload.clone()),
        fail_once: Arc::new(AtomicUsize::new(0)),
        mirror_url: "https://mirror.example/safe.bin".to_string(),
    };
    let app = Router::new()
        .route("/file", get(handle_flaky))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("stacy_http_flaky_{ns}"));
    std::fs::create_dir_all(&dir).unwrap();
    let cookie_file = dir.join("cookies.txt");

    let options = TransferOptions {
        dir: dir.clone(),
        split: 2,
        min_split_size: 64 * 1024,
        retries: 2,
        save_cookies: Some(cookie_file.clone()),
        ..Default::default()
    };

    let url = Url::parse(&format!("http://{addr}/file")).unwrap();
    let client = build_client(&(&options).into()).unwrap();
    let probe = probe_url(&client, &url, &options).await.unwrap();
    assert_eq!(probe.suggested_filename.as_deref(), Some("safe.bin"));
    assert_eq!(
        probe.metalink_links,
        vec!["https://mirror.example/safe.bin".to_string()]
    );

    let (_tx, rx) = watch::channel(false);
    let progress = ProgressHandle::new(rx);
    let outcome = download_http(std::slice::from_ref(&url), &options, &progress, false)
        .await
        .unwrap();
    let out_path = outcome.output_path.unwrap();
    assert_eq!(out_path.file_name().unwrap(), "safe.bin");
    assert_eq!(std::fs::read(&out_path).unwrap(), payload);
    assert!(
        std::fs::read_to_string(&cookie_file)
            .unwrap()
            .contains("sid\txyz999")
    );

    // Verify checksum mismatch detection rejects bad digest cleanly.
    let mut bad_opts = options.clone();
    bad_opts.allow_overwrite = true;
    bad_opts.checksum = Some(Checksum::new(
        HashAlgorithm::Sha256,
        hash_bytes(HashAlgorithm::Sha256, b"wrong"),
    ));
    let (_tx2, rx2) = watch::channel(false);
    let err = download_http(&[url], &bad_opts, &ProgressHandle::new(rx2), false)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("Checksum mismatch"));

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_http_multi_mirror_failover_and_percent_decoded_filename() {
    let payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 193) as u8).collect();

    // Mirror 0: HEAD succeeds for probe, Range returns 503 Service Unavailable.
    async fn handle_broken_range(
        State(p): State<Arc<Vec<u8>>>,
        headers: HeaderMap,
    ) -> impl IntoResponse {
        if headers.contains_key(header::RANGE) {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                HeaderMap::new(),
                Body::empty(),
            );
        }
        let mut h = HeaderMap::new();
        h.insert(header::ACCEPT_RANGES, "bytes".parse().unwrap());
        h.insert(header::CONTENT_LENGTH, p.len().to_string().parse().unwrap());
        (StatusCode::OK, h, Body::empty())
    }

    async fn handle_healthy(
        State(p): State<Arc<Vec<u8>>>,
        headers: HeaderMap,
    ) -> impl IntoResponse {
        let total = p.len();
        if let Some(range_val) = headers.get(header::RANGE).and_then(|v| v.to_str().ok())
            && let Some(spec) = range_val.strip_prefix("bytes=")
            && let Some((s, e)) = spec.split_once('-')
            && let (Ok(start), Ok(end)) = (s.parse::<usize>(), e.parse::<usize>())
        {
            let slice = p[start..=end].to_vec();
            let mut h = HeaderMap::new();
            h.insert(
                header::CONTENT_RANGE,
                format!("bytes {start}-{end}/{total}").parse().unwrap(),
            );
            return (StatusCode::PARTIAL_CONTENT, h, Body::from(slice));
        }
        (
            StatusCode::OK,
            HeaderMap::new(),
            Body::from(p.as_ref().clone()),
        )
    }

    let l0 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a0 = l0.local_addr().unwrap();
    let app0 = Router::new()
        .route("/My%20File.bin", get(handle_broken_range))
        .with_state(Arc::new(payload.clone()));
    tokio::spawn(async move { axum::serve(l0, app0).await.unwrap() });

    let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a1 = l1.local_addr().unwrap();
    let app1 = Router::new()
        .route("/My%20File.bin", get(handle_healthy))
        .with_state(Arc::new(payload.clone()));
    tokio::spawn(async move { axum::serve(l1, app1).await.unwrap() });

    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("stacy_http_mirror_{ns}"));
    std::fs::create_dir_all(&dir).unwrap();

    let options = TransferOptions {
        dir: dir.clone(),
        split: 2,
        min_split_size: 64 * 1024,
        retries: 2,
        ..Default::default()
    };

    let u0 = Url::parse(&format!("http://{a0}/My%20File.bin")).unwrap();
    let u1 = Url::parse(&format!("http://{a1}/My%20File.bin")).unwrap();
    let (_tx, rx) = watch::channel(false);
    let outcome = download_http(&[u0, u1], &options, &ProgressHandle::new(rx), false)
        .await
        .unwrap();
    let out_path = outcome.output_path.unwrap();
    assert_eq!(out_path.file_name().unwrap(), "My File.bin");
    assert_eq!(std::fs::read(&out_path).unwrap(), payload);

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_cookies_are_scoped_by_domain_path_and_scheme() {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("stacy_cookie_scope_{ns}"));
    std::fs::create_dir_all(&dir).unwrap();
    let cookie_file = dir.join("cookies.txt");
    std::fs::write(
        &cookie_file,
        "127.0.0.1\tFALSE\t/allowed\tFALSE\t0\tpub\t1\n\
         127.0.0.1\tFALSE\t/allowed\tTRUE\t0\tsec\t2\n\
         evil.example\tFALSE\t/\tFALSE\t0\tleak\tsecret\n",
    )
    .unwrap();

    async fn echo_cookies(headers: HeaderMap) -> impl IntoResponse {
        let cookie = headers
            .get(header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        (StatusCode::OK, cookie)
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/allowed/file.txt", get(echo_cookies))
        .route("/other/file.txt", get(echo_cookies));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let options = TransferOptions {
        load_cookies: Some(cookie_file),
        ..Default::default()
    };

    let u_allowed = Url::parse(&format!("http://{addr}/allowed/file.txt")).unwrap();
    let (body_allowed, _) = stacy_http::download_to_memory(&u_allowed, &options)
        .await
        .unwrap();
    assert_eq!(String::from_utf8(body_allowed).unwrap(), "pub=1");

    let u_other = Url::parse(&format!("http://{addr}/other/file.txt")).unwrap();
    let (body_other, _) = stacy_http::download_to_memory(&u_other, &options)
        .await
        .unwrap();
    assert_eq!(String::from_utf8(body_other).unwrap(), "");

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_download_http_with_probe_skips_duplicate_head() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let head_count = Arc::new(AtomicUsize::new(0));
    let hc_clone = Arc::clone(&head_count);
    let payload = b"hello-reused-probe".to_vec();
    let payload_clone = payload.clone();

    let app = Router::new().route(
        "/file.bin",
        get(move || {
            let p = payload_clone.clone();
            async move { (StatusCode::OK, p) }
        })
        .head(move || {
            hc_clone.fetch_add(1, Ordering::SeqCst);
            async move {
                (
                    StatusCode::OK,
                    [
                        (header::CONTENT_LENGTH, "18"),
                        (header::ACCEPT_RANGES, "none"),
                    ],
                )
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("stacy_reuse_probe_{ns}"));
    let options = TransferOptions {
        dir: dir.clone(),
        ..Default::default()
    };
    let url = Url::parse(&format!("http://{addr}/file.bin")).unwrap();
    let client = build_client(&(&options).into()).unwrap();
    let probe = probe_url(&client, &url, &options).await.unwrap();
    assert_eq!(head_count.load(Ordering::SeqCst), 1);

    let (_tx, rx) = tokio::sync::watch::channel(false);
    let progress = ProgressHandle::new(rx);
    let outcome = stacy_http::download_http_with_probe(
        &[url],
        &options,
        &progress,
        false,
        Some(client),
        Some(probe),
    )
    .await
    .unwrap();

    // Still 1 HEAD request total: download_http_with_probe reused the provided probe.
    assert_eq!(head_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        std::fs::read(outcome.output_path.unwrap()).unwrap(),
        payload
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_set_cookie_attributes_and_dedup() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let req_num = Arc::new(AtomicUsize::new(0));
    let req_clone = Arc::clone(&req_num);

    let app = Router::new().route(
        "/sub/item",
        get(move || {
            let n = req_clone.fetch_add(1, Ordering::SeqCst);
            async move {
                let mut hdrs = HeaderMap::new();
                if n == 0 {
                    hdrs.append(
                        header::SET_COOKIE,
                        "sid=v1; Path=/sub; Max-Age=3600; HttpOnly".parse().unwrap(),
                    );
                    hdrs.append(
                        header::SET_COOKIE,
                        "exp=ok; Expires=Wed, 21 Oct 2037 07:28:00 GMT; Secure"
                            .parse()
                            .unwrap(),
                    );
                    hdrs.append(
                        header::SET_COOKIE,
                        "bad=nope; Domain=evil.example; Path=/".parse().unwrap(),
                    );
                } else {
                    hdrs.append(
                        header::SET_COOKIE,
                        "sid=v2; Path=/sub; Max-Age=7200; HttpOnly".parse().unwrap(),
                    );
                }
                (StatusCode::OK, hdrs, "ok")
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("stacy_set_cookie_attr_{ns}"));
    std::fs::create_dir_all(&dir).unwrap();
    let cookie_file = dir.join("cookies.txt");

    let options = TransferOptions {
        save_cookies: Some(cookie_file.clone()),
        ..Default::default()
    };
    let url = Url::parse(&format!("http://{addr}/sub/item")).unwrap();

    // First response saves sid=v1 and exp=ok, rejecting evil.example.
    let _ = stacy_http::download_to_memory(&url, &options)
        .await
        .unwrap();
    // Second response updates sid=v2 in place rather than duplicating.
    let _ = stacy_http::download_to_memory(&url, &options)
        .await
        .unwrap();

    let saved = std::fs::read_to_string(&cookie_file).unwrap();
    assert!(!saved.contains("evil.example"));
    assert!(!saved.contains("sid\tv1"));
    assert!(saved.contains("#HttpOnly_127.0.0.1\tFALSE\t/sub\tFALSE\t"));
    assert!(saved.contains("sid\tv2"));
    // exp=ok had Expires=2037-10-21T07:28:00Z (epoch 2139722880) and Secure=TRUE
    assert!(saved.contains("127.0.0.1\tFALSE\t/sub\tTRUE\t2139722880\texp\tok"));
    assert_eq!(saved.matches("\tsid\t").count(), 1);

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_rfc5987_content_disposition_cookie_path_boundary_and_empty_416() {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("stacy_http_edge_{ns}"));
    std::fs::create_dir_all(&dir).unwrap();
    let cookie_file = dir.join("cookies.txt");
    std::fs::write(&cookie_file, "127.0.0.1\tFALSE\t/app\tFALSE\t0\ttok\tv1\n").unwrap();

    let app = Router::new()
        .route(
            "/empty",
            get(|| async { (StatusCode::OK, Vec::<u8>::new()) }).head(|| async {
                StatusCode::METHOD_NOT_ALLOWED
            }),
        )
        .route(
            "/empty-range",
            get(|headers: HeaderMap| async move {
                if headers.contains_key(header::RANGE) {
                    return (
                        StatusCode::RANGE_NOT_SATISFIABLE,
                        [(header::CONTENT_RANGE, "bytes */0")],
                        Vec::<u8>::new(),
                    )
                        .into_response();
                }
                (StatusCode::OK, Vec::<u8>::new()).into_response()
            })
            .head(|| async { StatusCode::FORBIDDEN }),
        )
        .route(
            "/rfc5987",
            get(|| async {
                (
                    StatusCode::OK,
                    [(
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=\"fallback.bin\"; filename*=UTF-8''Preferred%20Name.bin",
                    )],
                    b"hello".to_vec(),
                )
            })
            .head(|| async {
                (
                    StatusCode::OK,
                    [
                        (header::CONTENT_LENGTH, "5"),
                        (
                            header::CONTENT_DISPOSITION,
                            "attachment; filename=\"fallback.bin\"; filename*=UTF-8''Preferred%20Name.bin",
                        ),
                    ],
                )
            }),
        )
        .route(
            "/apple/check",
            get(|headers: HeaderMap| async move {
                let c = headers
                    .get(header::COOKIE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                (StatusCode::OK, c)
            }),
        )
        .route(
            "/app/check",
            get(|headers: HeaderMap| async move {
                let c = headers
                    .get(header::COOKIE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                (StatusCode::OK, c)
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let options = TransferOptions {
        dir: dir.clone(),
        load_cookies: Some(cookie_file),
        ..Default::default()
    };

    // Cookie path `/app` must NOT match `/apple/check`, MUST match `/app/check`.
    let (apple_body, _) = stacy_http::download_to_memory(
        &Url::parse(&format!("http://{addr}/apple/check")).unwrap(),
        &options,
    )
    .await
    .unwrap();
    assert_eq!(String::from_utf8(apple_body).unwrap(), "");

    let (app_body, _) = stacy_http::download_to_memory(
        &Url::parse(&format!("http://{addr}/app/check")).unwrap(),
        &options,
    )
    .await
    .unwrap();
    assert_eq!(String::from_utf8(app_body).unwrap(), "tok=v1");

    // 0-byte file with HEAD=403 + Range 0-0 -> 416 bytes */0
    let (_tx, rx) = watch::channel(false);
    let out = download_http(
        &[Url::parse(&format!("http://{addr}/empty-range")).unwrap()],
        &options,
        &ProgressHandle::new(rx),
        false,
    )
    .await
    .unwrap();
    let out_path = out.output_path.unwrap();
    assert_eq!(out_path.file_name().unwrap(), "empty-range");
    assert_eq!(std::fs::read(&out_path).unwrap().len(), 0);

    // RFC 5987 filename*= takes precedence over filename= and decodes percent-encoding
    let (_tx2, rx2) = watch::channel(false);
    let out2 = download_http(
        &[Url::parse(&format!("http://{addr}/rfc5987")).unwrap()],
        &options,
        &ProgressHandle::new(rx2),
        false,
    )
    .await
    .unwrap();
    let out_path2 = out2.output_path.unwrap();
    assert_eq!(out_path2.file_name().unwrap(), "Preferred Name.bin");
    assert_eq!(std::fs::read(&out_path2).unwrap(), b"hello");

    let _ = std::fs::remove_dir_all(dir);
}
