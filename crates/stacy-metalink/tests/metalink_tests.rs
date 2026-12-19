use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use stacy_core::{HashAlgorithm, ProgressHandle, TransferOptions, hash_bytes};
use stacy_metalink::{download_metalink, parse_metalink};
use tokio::net::TcpListener;
use tokio::sync::watch;

#[test]
fn test_parse_metalink_v4_with_pieces() {
    let h0 = hash_bytes(HashAlgorithm::Sha256, b"hello ");
    let h1 = hash_bytes(HashAlgorithm::Sha256, b"world!");
    let whole = hash_bytes(HashAlgorithm::Sha256, b"hello world!");

    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<metalink xmlns="urn:ietf:params:xml:ns:metalink">
  <file name="greeting.txt">
    <size>12</size>
    <hash type="sha-256">{whole}</hash>
    <pieces length="6" type="sha-256">
      <hash>{h0}</hash>
      <hash>{h1}</hash>
    </pieces>
    <url location="us" priority="1">https://mirror1.example/greeting.txt</url>
    <url location="de" priority="2">http://mirror2.example/greeting.txt</url>
    <metaurl mediatype="torrent">https://mirror1.example/greeting.torrent</metaurl>
  </file>
</metalink>"#
    );

    let doc = parse_metalink(&xml).unwrap();
    assert_eq!(doc.files.len(), 1);
    let f = &doc.files[0];
    assert_eq!(f.name, "greeting.txt");
    assert_eq!(f.size, Some(12));
    assert_eq!(f.hashes[0].hex, whole);
    assert_eq!(f.pieces.as_ref().unwrap().hashes.len(), 2);
    assert_eq!(f.urls.len(), 2);
    assert_eq!(f.metaurls.len(), 1);
}

#[test]
fn test_reject_metalink_path_traversal() {
    let xml = r#"<metalink xmlns="urn:ietf:params:xml:ns:metalink">
  <file name="../../evil.sh"><url>https://example.com/evil.sh</url></file>
</metalink>"#;
    assert!(parse_metalink(xml).is_err());
}

#[derive(Clone)]
struct MirrorState {
    payload: Arc<Vec<u8>>,
    corrupt_first_piece: bool,
    hits: Arc<AtomicUsize>,
}

async fn handle_mirror(State(st): State<MirrorState>, headers: HeaderMap) -> impl IntoResponse {
    st.hits.fetch_add(1, Ordering::Relaxed);
    let total = st.payload.len();
    if let Some(range_val) = headers.get(header::RANGE).and_then(|v| v.to_str().ok())
        && let Some(spec) = range_val.strip_prefix("bytes=")
        && let Some((s, e)) = spec.split_once('-')
        && let (Ok(start), Ok(end)) = (s.parse::<usize>(), e.parse::<usize>())
    {
        let mut slice = st.payload[start..=end].to_vec();
        if st.corrupt_first_piece && start == 0 {
            slice[0] ^= 0xFF;
        }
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
        Body::from(st.payload.as_ref().clone()),
    )
}

#[tokio::test]
async fn test_metalink_corrupted_chunk_failover_and_os_language_ranking() {
    let payload: Vec<u8> = (0..16384).map(|i| (i % 251) as u8).collect();
    let p0 = hash_bytes(HashAlgorithm::Sha256, &payload[..8192]);
    let p1 = hash_bytes(HashAlgorithm::Sha256, &payload[8192..]);
    let whole = hash_bytes(HashAlgorithm::Sha256, &payload);

    let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a1 = l1.local_addr().unwrap();
    let hits1 = Arc::new(AtomicUsize::new(0));
    let app1 = Router::new()
        .route("/blob.bin", get(handle_mirror))
        .with_state(MirrorState {
            payload: Arc::new(payload.clone()),
            corrupt_first_piece: true,
            hits: Arc::clone(&hits1),
        });
    tokio::spawn(async move { axum::serve(l1, app1).await.unwrap() });

    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a2 = l2.local_addr().unwrap();
    let hits2 = Arc::new(AtomicUsize::new(0));
    let app2 = Router::new()
        .route("/blob.bin", get(handle_mirror))
        .with_state(MirrorState {
            payload: Arc::new(payload.clone()),
            corrupt_first_piece: false,
            hits: Arc::clone(&hits2),
        });
    tokio::spawn(async move { axum::serve(l2, app2).await.unwrap() });

    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<metalink xmlns="urn:ietf:params:xml:ns:metalink">
  <file name="blob.bin">
    <size>16384</size>
    <hash type="sha-256">{whole}</hash>
    <pieces length="8192" type="sha-256">
      <hash>{p0}</hash>
      <hash>{p1}</hash>
    </pieces>
    <url location="us" os="linux" language="en" priority="1">http://{a1}/blob.bin</url>
    <url location="de" os="macos" language="en" priority="2">http://{a2}/blob.bin</url>
  </file>
</metalink>"#
    );

    let doc = parse_metalink(&xml).unwrap();
    assert_eq!(doc.files[0].urls[0].os.as_deref(), Some("linux"));
    assert_eq!(doc.files[0].urls[0].language.as_deref(), Some("en"));

    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("stacy_ml_test_{ns}"));
    std::fs::create_dir_all(&dir).unwrap();

    let opts = TransferOptions {
        dir: dir.clone(),
        split: 1,
        metalink_os: Some("linux".to_string()),
        metalink_language: Some("en".to_string()),
        ..Default::default()
    };

    let (_tx, rx) = watch::channel(false);
    let progress = ProgressHandle::new(rx);
    download_metalink(&doc, &opts, &progress).await.unwrap();

    assert_eq!(std::fs::read(dir.join("blob.bin")).unwrap(), payload);
    assert!(hits1.load(Ordering::Relaxed) >= 1);
    assert!(hits2.load(Ordering::Relaxed) >= 1);

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_metalink_xml_entities_piece_order_and_nested_fallback() {
    let payload = b"metalink-entity-nested-payload".to_vec();
    let expected_sha = hash_bytes(HashAlgorithm::Sha256, &payload);

    let payload_c = payload.clone();
    let app = Router::new().route(
        "/dl",
        get(move || {
            let body = payload_c.clone();
            async move { (StatusCode::OK, body) }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<metalink version="3.0" xmlns="http://www.metalinker.org/">
  <files>
    <file name="nested/dir/item.bin">
      <verification>
        <hash type="sha256">{expected_sha}</hash>
        <pieces length="15" type="sha256">
          <hash piece="1">bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb</hash>
          <hash piece="0">aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</hash>
        </pieces>
      </verification>
      <resources>
        <url type="http" preference="90">http://{addr}/dl?a=1&amp;b=2</url>
      </resources>
    </file>
  </files>
</metalink>"#
    );

    let doc = parse_metalink(&xml).unwrap();
    assert_eq!(
        doc.files[0].urls[0].url,
        format!("http://{addr}/dl?a=1&b=2")
    );
    assert_eq!(
        doc.files[0].pieces.as_ref().unwrap().hashes[0].hex,
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );

    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("stacy_ml_nested_{ns}"));
    std::fs::create_dir_all(&dir).unwrap();
    let opts = TransferOptions {
        dir: dir.clone(),
        ..Default::default()
    };
    let (_tx, rx) = watch::channel(false);
    download_metalink(&doc, &opts, &ProgressHandle::new(rx))
        .await
        .unwrap();

    assert_eq!(
        std::fs::read(dir.join("nested/dir/item.bin")).unwrap(),
        payload
    );
    let _ = std::fs::remove_dir_all(dir);
}
