use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

/// Asynchronous token-bucket rate limiter (`bytes_per_sec == 0` means unlimited).
#[derive(Debug, Clone)]
pub struct RateLimiter {
    inner: Arc<Mutex<BucketState>>,
    bytes_per_sec: u64,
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
            bytes_per_sec,
        }
    }

    pub fn bytes_per_sec(&self) -> u64 {
        self.bytes_per_sec
    }

    pub async fn acquire(&self, bytes: usize) {
        if self.bytes_per_sec == 0 || bytes == 0 {
            return;
        }
        let mut remaining = bytes as f64;
        let rate = self.bytes_per_sec as f64;

        loop {
            let wait = {
                let mut guard = self.inner.lock().await;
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
                Duration::from_secs_f64((needed / rate).max(0.001))
            };
            tokio::time::sleep(wait).await;
        }
    }
}

/// Parses human-readable speed limits such as `500K`, `2M`, `1024`.
pub fn parse_speed_limit(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() || s == "0" {
        return Some(0);
    }
    let lower = s.to_ascii_lowercase();
    let (num_part, mul) = if let Some(v) = lower.strip_suffix("k") {
        (v, 1024u64)
    } else if let Some(v) = lower.strip_suffix("kb") {
        (v, 1024u64)
    } else if let Some(v) = lower.strip_suffix("m") {
        (v, 1024u64 * 1024)
    } else if let Some(v) = lower.strip_suffix("mb") {
        (v, 1024u64 * 1024)
    } else if let Some(v) = lower.strip_suffix("g") {
        (v, 1024u64 * 1024 * 1024)
    } else {
        (lower.as_str(), 1u64)
    };
    num_part.trim().parse::<u64>().ok().map(|n| n.saturating_mul(mul))
}
