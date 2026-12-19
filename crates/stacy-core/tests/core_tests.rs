use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Notify;

use stacy_core::{
    AllocationMode, BoxFuture, Checksum, DiskBackend, FileSpan, HashAlgorithm, JobManager,
    JobRunner, JobSpec, JobStatus, PieceLayout, PieceStore, ProgressHandle, RateLimiter, Result,
    TransferOptions, hash_bytes, lookup_netrc_file, parse_digest_header, parse_netrc,
    parse_speed_limit, sanitize_filename, sanitize_path_segment, sanitize_relative_path,
};

fn temp_dir(name: &str) -> PathBuf {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("stacy_test_{name}_{ns}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_path_traversal_rejection() {
    assert!(sanitize_relative_path("../etc/passwd").is_err());
    assert!(sanitize_relative_path("foo/../../bar").is_err());
    assert!(sanitize_relative_path("/etc/passwd").is_err());
    assert!(sanitize_relative_path("C:\\Windows\\System32").is_err());
    assert!(sanitize_relative_path("a\0b").is_err());
    assert_eq!(
        sanitize_relative_path("folder/sub/file.bin").unwrap(),
        PathBuf::from("folder/sub/file.bin")
    );
    assert_eq!(sanitize_filename("../evil.exe").unwrap(), "evil.exe");
    assert!(sanitize_filename("evil\r\nname").is_err());
    assert!(sanitize_filename("C:evil.exe").is_err());
}

#[test]
fn test_checksum_and_digest_header() {
    let data = b"stacy-download-engine";
    let sha = hash_bytes(HashAlgorithm::Sha256, data);
    let cs = Checksum::parse(&format!("sha-256={sha}")).unwrap();
    cs.verify_bytes(data).unwrap();
    assert!(cs.verify_bytes(b"tampered").is_err());

    use base64::Engine as _;
    let raw_sha256 = hex::decode(&sha).unwrap();
    let b64 = base64::engine::general_purpose::STANDARD.encode(raw_sha256);
    let parsed = parse_digest_header(&format!("SHA-256={b64}"));
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].hex, sha);
}

#[test]
fn test_netrc_parsing() {
    let dir = temp_dir("netrc");
    let netrc = dir.join(".netrc");
    std::fs::write(
        &netrc,
        "# comment\nmachine example.com login alice password \"secret pass\"\ndefault login guest password anon\n",
    )
    .unwrap();
    let entries = parse_netrc(&std::fs::read_to_string(&netrc).unwrap());
    assert_eq!(entries.len(), 2);
    assert_eq!(
        lookup_netrc_file(&netrc, "example.com"),
        Some(("alice".to_string(), "secret pass".to_string()))
    );
    assert_eq!(
        lookup_netrc_file(&netrc, "other.org"),
        Some(("guest".to_string(), "anon".to_string()))
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn test_piece_store_disk_and_resume() {
    let dir = temp_dir("disk_resume");
    let spans = vec![
        FileSpan {
            relative_path: PathBuf::from("a.bin"),
            length: 6,
            offset: 0,
            selected: true,
        },
        FileSpan {
            relative_path: PathBuf::from("sub/b.bin"),
            length: 6,
            offset: 6,
            selected: true,
        },
    ];
    let layout = PieceLayout {
        total_length: 12,
        piece_length: 4,
        piece_hashes: vec![
            Checksum::new(
                HashAlgorithm::Sha1,
                hash_bytes(HashAlgorithm::Sha1, b"0123"),
            ),
            Checksum::new(
                HashAlgorithm::Sha1,
                hash_bytes(HashAlgorithm::Sha1, b"4567"),
            ),
            Checksum::new(
                HashAlgorithm::Sha1,
                hash_bytes(HashAlgorithm::Sha1, b"89ab"),
            ),
        ],
        files: spans.clone(),
    };

    let backend = DiskBackend::new(&dir, &spans, 4, false).unwrap();
    backend.prepare(AllocationMode::Trunc, true, false).unwrap();

    let mut store = PieceStore::new(layout.clone());
    assert_eq!(store.num_pieces(), 3);

    let (idx0, off0, len0) = store.claim_next_missing().unwrap();
    assert_eq!((idx0, off0, len0), (0, 0, 4));
    store.verify_piece_data(idx0, b"0123").unwrap();
    backend.write_at(off0, b"0123").unwrap();
    store.mark_verified(idx0);

    let (idx1, off1, len1) = store.claim_next_missing().unwrap();
    assert_eq!((idx1, off1, len1), (1, 4, 4));
    store.verify_piece_data(idx1, b"4567").unwrap();
    backend.write_at(off1, b"4567").unwrap();
    store.mark_verified(idx1);

    let state_path = dir.join("job.stacy");
    store.save_state(&state_path).unwrap();

    let mut resumed = PieceStore::new(layout);
    assert!(resumed.load_state(&state_path).unwrap());
    assert_eq!(resumed.completed_bytes(), 8);
    let (idx2, off2, len2) = resumed.claim_next_missing().unwrap();
    assert_eq!((idx2, off2, len2), (2, 8, 4));
    backend.write_at(off2, b"89ab").unwrap();
    resumed.mark_verified(idx2);
    assert!(resumed.is_complete());

    assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), b"012345");
    assert_eq!(std::fs::read(dir.join("sub/b.bin")).unwrap(), b"6789ab");
    assert_eq!(backend.read_at(4, 5).unwrap(), b"45678");

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_speed_limit_and_rate_limiter() {
    assert_eq!(parse_speed_limit("500K"), Some(500 * 1024));
    assert_eq!(parse_speed_limit("2M"), Some(2 * 1024 * 1024));
    assert_eq!(parse_speed_limit("0"), Some(0));

    let limiter = RateLimiter::unlimited();
    limiter.acquire(1024 * 1024).await;
    limiter.set_rate(64 * 1024);
    assert_eq!(limiter.bytes_per_sec(), 64 * 1024);
}

#[test]
fn test_disk_write_cache_coalescing_and_prealloc() {
    let dir = temp_dir("disk_cache");
    let spans = vec![FileSpan {
        relative_path: PathBuf::from("cached.bin"),
        length: 64,
        offset: 0,
        selected: true,
    }];
    let disk = DiskBackend::new_with_cache(&dir, &spans, 4, false, 1024).unwrap();
    disk.prepare(AllocationMode::Prealloc, true, false).unwrap();
    assert_eq!(std::fs::metadata(dir.join("cached.bin")).unwrap().len(), 64);

    // Adjacent 16-byte writes stay buffered and coalesce before flush.
    disk.write_at(0, b"0123456789abcdef").unwrap();
    disk.write_at(16, b"ghijklmnopqrstuv").unwrap();
    assert_eq!(disk.cached_bytes(), 32);

    // Reads must overlay dirty cached bytes transparently.
    assert_eq!(disk.read_at(8, 16).unwrap(), b"89abcdefghijklmn");

    disk.flush().unwrap();
    assert_eq!(disk.cached_bytes(), 0);
    assert_eq!(
        &std::fs::read(dir.join("cached.bin")).unwrap()[..32],
        b"0123456789abcdefghijklmnopqrstuv"
    );
    let _ = std::fs::remove_dir_all(dir);
}

struct TestBtRunner;
impl JobRunner for TestBtRunner {
    fn run_job(
        &self,
        _spec: JobSpec,
        _options: TransferOptions,
        progress: ProgressHandle,
    ) -> BoxFuture<'static, Result<()>> {
        Box::pin(async move {
            progress.set_info_hash("deadbeef".to_string());
            progress.set_total_length(10);
            progress.set_completed_length(10);
            Ok(())
        })
    }
}

#[tokio::test]
async fn test_job_manager_lifecycle_and_bt_event() {
    let mgr = JobManager::new(Arc::new(TestBtRunner), 2);
    let mut rx = mgr.subscribe_events();
    let gid = mgr.enqueue(
        JobSpec::Magnet {
            uri: "magnet:?xt=urn:btih:248D0A1CD08284299DE78D5C1ED359BB46717D8C".to_string(),
        },
        TransferOptions::default(),
    );
    let snaps = mgr.wait_all().await;
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].gid, gid);
    assert_eq!(snaps[0].status, JobStatus::Complete);

    let mut methods = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        methods.push(ev.method);
    }
    assert!(methods.contains(&"stacy.onDownloadStart".to_string()));
    assert!(methods.contains(&"stacy.onDownloadComplete".to_string()));
    assert!(methods.contains(&"stacy.onBtDownloadComplete".to_string()));
}

#[tokio::test]
async fn test_piece_store_validator_invalidation_and_global_rate_limit() {
    let ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("stacy_val_test_{ns}"));
    std::fs::create_dir_all(&dir).unwrap();
    let ctrl = dir.join("file.bin.stacy");

    let layout = PieceLayout::single_file(PathBuf::from("file.bin"), 4096, 1024);
    let mut store = PieceStore::new(layout.clone());
    store.set_validators(Some("\"v1\"".to_string()), None);
    store.mark_verified(0);
    store.save_state(&ctrl).unwrap();

    // Matching ETag resumes cleanly
    let mut same = PieceStore::new(layout.clone());
    same.set_validators(Some("\"v1\"".to_string()), None);
    assert!(same.load_state_async(&ctrl).await.unwrap());
    assert_eq!(same.completed_bytes(), 1024);

    // Mismatched ETag invalidates resume state even when length matches
    let mut changed = PieceStore::new(layout);
    changed.set_validators(Some("\"v2\"".to_string()), None);
    assert!(!changed.load_state_async(&ctrl).await.unwrap());
    assert_eq!(changed.completed_bytes(), 0);

    // Parent global limiter throttles child limiter
    let global = RateLimiter::new(16_384);
    let child = RateLimiter::with_parent(0, global.clone());
    child.acquire(16_384).await;
    let start = std::time::Instant::now();
    child.acquire(8_192).await;
    assert!(start.elapsed() >= std::time::Duration::from_millis(350));

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn test_write_cache_overlapping_out_of_order_and_none_alloc() {
    let dir = temp_dir("cache_overlap");
    let spans = vec![FileSpan {
        relative_path: PathBuf::from("overlap.bin"),
        length: 256,
        offset: 0,
        selected: true,
    }];
    let disk = DiskBackend::new_with_cache(&dir, &spans, 4, false, 4096).unwrap();
    disk.prepare(AllocationMode::None, true, false).unwrap();

    // Write 150..170 first, then overwrite 100..200. Stale bytes at 150..170 MUST NOT resurface.
    disk.write_at(150, &[0x11u8; 20]).unwrap();
    disk.write_at(100, &[0x22u8; 100]).unwrap();
    // Overwrite inner range 120..140, and straddling edges 90..110 and 190..210.
    disk.write_at(120, &[0x33u8; 20]).unwrap();
    disk.write_at(90, &[0x44u8; 20]).unwrap();
    disk.write_at(190, &[0x55u8; 20]).unwrap();

    assert_eq!(disk.cached_bytes(), 120); // [90..210) == 120 bytes exact

    // Read directly from cache before flush (file on disk is still 0 bytes under AllocationMode::None)
    let got_cached = disk.read_at(90, 120).unwrap();
    let mut expected = Vec::new();
    expected.extend_from_slice(&[0x44u8; 20]); // 90..110
    expected.extend_from_slice(&[0x22u8; 10]); // 110..120
    expected.extend_from_slice(&[0x33u8; 20]); // 120..140
    expected.extend_from_slice(&[0x22u8; 50]); // 140..190
    expected.extend_from_slice(&[0x55u8; 20]); // 190..210
    assert_eq!(got_cached, expected);

    disk.flush().unwrap();
    assert_eq!(disk.cached_bytes(), 0);
    assert_eq!(disk.read_at(90, 120).unwrap(), expected);

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn test_piece_store_truncated_hashes_and_endgame_exclusion() {
    let layout = PieceLayout {
        total_length: 12,
        piece_length: 4,
        piece_hashes: vec![Checksum::new(
            HashAlgorithm::Sha1,
            hash_bytes(HashAlgorithm::Sha1, b"0123"),
        )],
        files: vec![FileSpan {
            relative_path: PathBuf::from("x.bin"),
            length: 12,
            offset: 0,
            selected: true,
        }],
    };
    let mut store = PieceStore::new(layout);
    // Piece 1 lacks a hash even though piece_hashes is non-empty -> must fail!
    assert!(store.verify_piece_data(1, b"4567").is_err());

    // Endgame exclusion skips already-in-flight pieces on this peer.
    let rarity = vec![1, 1, 1];
    let peer_have = vec![true, true, true];
    store.mark_in_flight(0);
    store.mark_in_flight(1);
    store.mark_verified(2);
    let claimed = store.claim_for_peer_excluding(&peer_have, &rarity, true, &[0]);
    assert_eq!(claimed.map(|(i, _, _)| i), Some(1));

    // Strict segment & checksum validation
    assert!(sanitize_path_segment("../evil").is_err());
    assert!(sanitize_path_segment("a/b").is_err());
    assert!(sanitize_relative_path("bad\nname").is_err());
    assert!(Checksum::parse("sha-256=deadbeef").is_err());
}

#[tokio::test]
async fn test_job_manager_unpause_keeps_global_rate_limiter() {
    struct CountingRunner {
        attempts: Arc<AtomicUsize>,
        first_started: Arc<Notify>,
    }
    impl JobRunner for CountingRunner {
        fn run_job(
            &self,
            _spec: JobSpec,
            _options: TransferOptions,
            progress: ProgressHandle,
        ) -> BoxFuture<'static, Result<()>> {
            let attempt = self.attempts.fetch_add(1, Ordering::SeqCst);
            let first_started = Arc::clone(&self.first_started);
            Box::pin(async move {
                let mut rx = progress.cancel_receiver();
                if attempt == 0 {
                    first_started.notify_one();
                    if !*rx.borrow() {
                        let _ = rx.changed().await;
                    }
                    return Err(stacy_core::StacyError::Cancelled);
                }

                let lim = progress.dl_limiter();
                lim.acquire(16_384).await;
                let start = std::time::Instant::now();
                lim.acquire(8_192).await;
                assert!(
                    start.elapsed() >= std::time::Duration::from_millis(350),
                    "global rate limiter must persist across unpause"
                );
                Ok(())
            })
        }
    }

    let attempts = Arc::new(AtomicUsize::new(0));
    let first_started = Arc::new(Notify::new());
    let mgr = JobManager::new(
        Arc::new(CountingRunner {
            attempts: Arc::clone(&attempts),
            first_started: Arc::clone(&first_started),
        }),
        2,
    );
    let gid = mgr.enqueue(
        JobSpec::Uris {
            uris: vec!["https://example.com/test.bin".to_string()],
        },
        TransferOptions::default(),
    );
    first_started.notified().await;
    mgr.pause(&gid).unwrap();
    mgr.set_global_limits(16_384, 0);
    mgr.unpause(&gid).unwrap();
    let snaps = mgr.wait_all().await;
    assert_eq!(snaps[0].status, JobStatus::Complete);
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
}
