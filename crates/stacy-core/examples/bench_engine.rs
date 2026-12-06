use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use stacy_core::{
    AllocationMode, Checksum, DiskBackend, FileSpan, HashAlgorithm, PieceLayout, PieceStore,
    hash_bytes,
};

fn main() {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("stacy_bench_{ns}"));
    std::fs::create_dir_all(&dir).unwrap();

    let total_bytes: u64 = 16 * 1024 * 1024;
    let piece_len: u64 = 16 * 1024; // 16 KiB BitTorrent blocks
    let spans = vec![FileSpan {
        relative_path: PathBuf::from("bench.bin"),
        length: total_bytes,
        offset: 0,
        selected: true,
    }];
    let block = vec![0xA5u8; piece_len as usize];

    // 1. DiskBackend uncached vs 4 MiB coalescing write cache
    let uncached = DiskBackend::new(&dir, &spans, 4, false).unwrap();
    uncached
        .prepare(AllocationMode::Trunc, true, false)
        .unwrap();
    let t0 = Instant::now();
    for i in 0..(total_bytes / piece_len) {
        uncached.write_at(i * piece_len, &block).unwrap();
    }
    uncached.flush().unwrap();
    let uncached_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let spans_cached = vec![FileSpan {
        relative_path: PathBuf::from("bench_cached.bin"),
        length: total_bytes,
        offset: 0,
        selected: true,
    }];
    let cached =
        DiskBackend::new_with_cache(&dir, &spans_cached, 4, false, 4 * 1024 * 1024).unwrap();
    cached.prepare(AllocationMode::Trunc, true, false).unwrap();
    let t1 = Instant::now();
    for i in 0..(total_bytes / piece_len) {
        cached.write_at(i * piece_len, &block).unwrap();
    }
    cached.flush().unwrap();
    let cached_ms = t1.elapsed().as_secs_f64() * 1000.0;

    // 2. SHA-256 verification throughput
    let big_buf = vec![0x5Au8; total_bytes as usize];
    let t2 = Instant::now();
    let digest = hash_bytes(HashAlgorithm::Sha256, &big_buf);
    Checksum::new(HashAlgorithm::Sha256, digest)
        .verify_bytes(&big_buf)
        .unwrap();
    let hash_ms = t2.elapsed().as_secs_f64() * 1000.0;

    // 3. PieceStore claim + save_state throughput
    let layout = PieceLayout::single_file(PathBuf::from("p.bin"), total_bytes, piece_len);
    let mut store = PieceStore::new(layout);
    let t3 = Instant::now();
    while let Some((idx, _, _)) = store.claim_next_missing() {
        store.mark_verified(idx);
    }
    store.save_state(&dir.join("p.stacy")).unwrap();
    let store_ms = t3.elapsed().as_secs_f64() * 1000.0;

    println!(
        "stacy-core bench (16 MiB @ 16 KiB blocks): uncached={uncached_ms:.1}ms, cached(4M)={cached_ms:.1}ms, sha256={hash_ms:.1}ms, piece_store={store_ms:.1}ms"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
