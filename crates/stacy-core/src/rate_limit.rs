use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Notify};

/// Asynchronous token-bucket rate limiter (`bytes_per_sec == 0` means unlimited).
/// Supports lock-free dynamic rate updates via `set_rate` and optional parent global limiters.
#[derive(Debug, Clone)]
pub struct RateLimiter {
    inner: Arc<Mutex<BucketState>>,
    bytes_per_sec: Arc<AtomicU64>,
    rate_changed: Arc<Notify>,
    parent: Option<Arc<RateLimiter>>,
}

#[derive(Debug)]
struct BucketState {
    tokens: f64,
    capacity: f64,
    last_refill: Instant,
}

impl RateLimiter {
    pub fn unlimited() -> Self {
        Self::new(0)
    }

    pub fn new(bytes_per_sec: u64) -> Self {
        Self::new_inner(bytes_per_sec, None)
    }

    pub fn with_parent(bytes_per_sec: u64, parent: RateLimiter) -> Self {
        Self::new_inner(bytes_per_sec, Some(Arc::new(parent)))
    }

    fn new_inner(bytes_per_sec: u64, parent: Option<Arc<RateLimiter>>) -> Self {
        let cap = if bytes_per_sec == 0 {
            0.0
        } else {
            (bytes_per_sec as f64).max(16384.0)
        };
        Self {
            inner: Arc::new(Mutex::new(BucketState {
                tokens: cap,
                capacity: cap,
                last_refill: Instant::now(),
            })),
            bytes_per_sec: Arc::new(AtomicU64::new(bytes_per_sec)),
            rate_changed: Arc::new(Notify::new()),
            parent,
        }
    }

    pub fn bytes_per_sec(&self) -> u64 {
        self.bytes_per_sec.load(Ordering::Relaxed)
    }

    pub fn set_rate(&self, bytes_per_sec: u64) {
        self.bytes_per_sec.store(bytes_per_sec, Ordering::Relaxed);
        if let Ok(mut guard) = self.inner.try_lock() {
            let cap = if bytes_per_sec == 0 {
                0.0
            } else {
                (bytes_per_sec as f64).max(16384.0)
            };
            guard.capacity = cap;
            guard.tokens = guard.tokens.min(cap);
        }
        self.rate_changed.notify_waiters();
    }

    pub async fn acquire(&self, bytes: usize) {
        self.acquire_local(bytes).await;
        if let Some(ref parent) = self.parent {
            parent.acquire_local(bytes).await;
        }
    }

    async fn acquire_local(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut remaining = bytes as f64;

        loop {
            let current_bps = self.bytes_per_sec.load(Ordering::Relaxed);
            if current_bps == 0 {
                return;
            }
            let rate = current_bps as f64;
            let cap = rate.max(16384.0);

            let wait = {
                let mut guard = self.inner.lock().await;
                guard.capacity = cap;
                guard.tokens = guard.tokens.min(cap);
                let now = Instant::now();
                let elapsed = now.duration_since(guard.last_refill).as_secs_f64();
                guard.tokens = (guard.tokens + elapsed * rate).min(guard.capacity);
                guard.last_refill = now;

                if guard.tokens >= remaining {
                    guard.tokens -= remaining;
                    return;
                }
                if guard.tokens > 0.0 {
                    remaining -= guard.tokens;
                    guard.tokens = 0.0;
                }
                let needed = remaining.min(guard.capacity);
                Duration::from_secs_f64((needed / rate).clamp(0.001, 0.25))
            };
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = self.rate_changed.notified() => {}
            }
        }
    }
}

/// Parses human-readable speed limits such as `500K`, `2M`, `1G`, `1024`.
pub fn parse_speed_limit(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() || s == "0" {
        return Some(0);
    }
    let lower = s.to_ascii_lowercase();
    let (num_part, mul) = if let Some(v) = lower.strip_suffix("kib") {
        (v, 1024u64)
    } else if let Some(v) = lower.strip_suffix("mib") {
        (v, 1024u64 * 1024)
    } else if let Some(v) = lower.strip_suffix("gib") {
        (v, 1024u64 * 1024 * 1024)
    } else if let Some(v) = lower.strip_suffix("kb") {
        (v, 1024u64)
    } else if let Some(v) = lower.strip_suffix("mb") {
        (v, 1024u64 * 1024)
    } else if let Some(v) = lower.strip_suffix("gb") {
        (v, 1024u64 * 1024 * 1024)
    } else if let Some(v) = lower.strip_suffix('k') {
        (v, 1024u64)
    } else if let Some(v) = lower.strip_suffix('m') {
        (v, 1024u64 * 1024)
    } else if let Some(v) = lower.strip_suffix('g') {
        (v, 1024u64 * 1024 * 1024)
    } else {
        (lower.as_str(), 1u64)
    };
    num_part
        .trim()
        .parse::<u64>()
        .ok()
        .map(|n| n.saturating_mul(mul))
}
