#![forbid(unsafe_code)]

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::StreamExt;
use reqwest::header::{
    ACCEPT_RANGES, AUTHORIZATION, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE,
    COOKIE, ETAG, HeaderMap, HeaderName, HeaderValue, LAST_MODIFIED, LINK, RANGE, RETRY_AFTER,
};
use reqwest::{Client, Proxy, StatusCode};
use stacy_core::{
    Checksum, DiskBackend, PieceLayout, PieceStore, ProgressHandle, RateLimiter, Result,
    StacyError, filename_from_url, lookup_default_netrc, lookup_netrc_file, parse_digest_header,
    percent_decode, sanitize_filename,
};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;
use url::Url;

static COOKIE_SAVE_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));
static COOKIE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct HttpProbe {
    pub final_url: Url,
    pub total_length: Option<u64>,
    pub accept_ranges: bool,
    pub suggested_filename: Option<String>,
    pub content_type: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub digest_checksums: Vec<Checksum>,
    pub metalink_links: Vec<String>,
}

#[derive(Debug)]
pub struct HttpDownloadOutcome {
    pub output_path: Option<PathBuf>,
    pub in_memory: Option<Vec<u8>>,
    pub probe: HttpProbe,
}

#[derive(Clone, Default)]
struct PreparedTls {
    ca_cert: Option<reqwest::Certificate>,
    identity: Option<reqwest::Identity>,
}

impl PreparedTls {
    async fn load(ca_path: Option<&Path>, cert_path: Option<&Path>) -> Result<Self> {
        let ca_cert = if let Some(p) = ca_path {
            let pem = tokio::fs::read(p).await?;
            Some(
                reqwest::Certificate::from_pem(&pem)
                    .map_err(|e| StacyError::Config(format!("Invalid CA certificate: {e}")))?,
            )
        } else {
            None
        };
        let identity =
            if let Some(p) = cert_path {
                let pem = tokio::fs::read(p).await?;
                Some(reqwest::Identity::from_pem(&pem).map_err(|e| {
                    StacyError::Config(format!("Invalid client certificate PEM: {e}"))
                })?)
            } else {
                None
            };
        Ok(Self { ca_cert, identity })
    }
}

fn build_client_with_mode(
    options: &TransferOptionsProxyRef<'_>,
    http1_only: bool,
    preloaded_tls: Option<&PreparedTls>,
) -> Result<Client> {
    let mut headers = HeaderMap::new();
    for raw in options.headers {
        let Some((k, v)) = raw.split_once(':') else {
            return Err(StacyError::Config(format!(
                "Invalid HTTP header '{raw}', expected 'Name: Value'"
            )));
        };
        let name = HeaderName::from_bytes(k.trim().as_bytes())
            .map_err(|e| StacyError::Config(format!("Invalid HTTP header name '{k}': {e}")))?;
        let val = HeaderValue::from_str(v.trim())
            .map_err(|e| StacyError::Config(format!("Invalid HTTP header value for '{k}': {e}")))?;
        headers.append(name, val);
    }

    let io_timeout = Duration::from_secs(options.timeout_secs.max(1));
    let mut builder = Client::builder()
        .user_agent(options.user_agent)
        .default_headers(headers)
        .connect_timeout(io_timeout)
        .read_timeout(io_timeout)
        .danger_accept_invalid_certs(!options.check_certificate);

    if http1_only {
        builder = builder.http1_only();
    }

    if let Some(tls) = preloaded_tls {
        if let Some(ref cert) = tls.ca_cert {
            builder = builder.add_root_certificate(cert.clone());
        }
        if let Some(ref ident) = tls.identity {
            builder = builder.identity(ident.clone());
        }
    } else {
        if let Some(ca_path) = options.ca_certificate {
            let pem = std::fs::read(ca_path)?;
            let cert = reqwest::Certificate::from_pem(&pem)
                .map_err(|e| StacyError::Config(format!("Invalid CA certificate: {e}")))?;
            builder = builder.add_root_certificate(cert);
        }

        if let Some(cert_path) = options.client_cert {
            let pem = std::fs::read(cert_path)?;
            let identity = reqwest::Identity::from_pem(&pem)
                .map_err(|e| StacyError::Config(format!("Invalid client certificate PEM: {e}")))?;
            builder = builder.identity(identity);
        }
    }

    if let Some(proxy_url) = options.proxy {
        let p = Proxy::all(proxy_url)
            .map_err(|e| StacyError::Config(format!("Invalid proxy '{proxy_url}': {e}")))?;
        builder = builder.proxy(p);
    }

    builder
        .build()
        .map_err(|e| StacyError::Protocol(format!("Failed to build HTTP client: {e}")))
}

const MAX_IN_MEMORY_BYTES: usize = 64 * 1024 * 1024;

pub fn build_client(options: &TransferOptionsProxyRef<'_>) -> Result<Client> {
    build_client_with_mode(options, false, None)
}

pub fn build_http1_client(options: &TransferOptionsProxyRef<'_>) -> Result<Client> {
    build_client_with_mode(options, true, None)
}

pub async fn build_client_async(options: &TransferOptionsProxyRef<'_>) -> Result<Client> {
    let preloaded = PreparedTls::load(options.ca_certificate, options.client_cert).await?;
    build_client_with_mode(options, false, Some(&preloaded))
}

async fn build_http1_client_async(options: &TransferOptionsProxyRef<'_>) -> Result<Client> {
    let preloaded = PreparedTls::load(options.ca_certificate, options.client_cert).await?;
    build_client_with_mode(options, true, Some(&preloaded))
}

pub struct TransferOptionsProxyRef<'a> {
    pub headers: &'a [String],
    pub user_agent: &'a str,
    pub timeout_secs: u64,
    pub check_certificate: bool,
    pub ca_certificate: Option<&'a Path>,
    pub client_cert: Option<&'a Path>,
    pub proxy: Option<&'a str>,
    pub load_cookies: Option<&'a Path>,
}

impl<'a> From<&'a stacy_core::TransferOptions> for TransferOptionsProxyRef<'a> {
    fn from(o: &'a stacy_core::TransferOptions) -> Self {
        Self {
            headers: &o.headers,
            user_agent: &o.user_agent,
            timeout_secs: o.timeout_secs,
            check_certificate: o.check_certificate,
            ca_certificate: o.ca_certificate.as_deref(),
            client_cert: o.client_cert.as_deref(),
            proxy: o.proxy.as_deref(),
            load_cookies: o.load_cookies.as_deref(),
        }
    }
}

fn parse_retry_after(headers: &HeaderMap) -> Option<Duration> {
    let raw = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(Duration::from_secs(secs.min(30)));
    }
    None
}

fn compute_retry_delay(attempt: usize, retry_after: Option<Duration>) -> Duration {
    if let Some(ra) = retry_after {
        return ra;
    }
    let exp = (attempt.saturating_sub(1)).min(6) as u32;
    let base_ms = (300u64.saturating_mul(1u64 << exp)).min(10_000);
    // Add 0..25% jitter to prevent lockstep retries across `-x N` workers.
    let jitter_pct = RandomState::new().hash_one(attempt) % 26;
    let total_ms = base_ms + (base_ms * jitter_pct) / 100;
    Duration::from_millis(total_ms)
}

pub async fn probe_url(
    client: &Client,
    url: &Url,
    options: &stacy_core::TransferOptions,
) -> Result<HttpProbe> {
    let auth_header = resolve_basic_auth(url, options);
    let max_attempts = options.retries;
    let mut active_client = client.clone();

    for attempt in 0..=max_attempts {
        match probe_once(
            &active_client,
            url,
            auth_header.as_deref(),
            options.load_cookies.as_deref(),
            options.save_cookies.as_deref(),
        )
        .await
        {
            Ok(probe) => return Ok(probe),
            Err(ProbeFailure::HttpStatus { status, .. })
                if status.is_client_error()
                    && status != StatusCode::REQUEST_TIMEOUT
                    && status != StatusCode::TOO_MANY_REQUESTS =>
            {
                return Err(StacyError::Protocol(format!(
                    "HTTP server returned {status} for {url}"
                )));
            }
            Err(err) => {
                if attempt >= max_attempts {
                    return Err(err.into_error(url));
                }
                let retry_after = match &err {
                    ProbeFailure::HttpStatus { retry_after, .. } => *retry_after,
                    ProbeFailure::Transport(_) => None,
                };
                tokio::time::sleep(compute_retry_delay(attempt + 1, retry_after)).await;
                // Switch to a fresh HTTP/1.1 client on retry to bypass stalled HTTP/2 or pooled sockets.
                active_client = build_http1_client_async(&options.into())
                    .await
                    .unwrap_or_else(|_| client.clone());
            }
        }
    }
    unreachable!("loop always returns on attempt >= max_attempts")
}

enum ProbeFailure {
    Transport(String),
    HttpStatus {
        status: StatusCode,
        retry_after: Option<Duration>,
    },
}

impl ProbeFailure {
    fn into_error(self, url: &Url) -> StacyError {
        match self {
            Self::Transport(msg) => StacyError::Protocol(msg),
            Self::HttpStatus { status, .. } => {
                StacyError::Protocol(format!("HTTP server returned {status} for {url}"))
            }
        }
    }
}

async fn probe_once(
    client: &Client,
    url: &Url,
    auth_header: Option<&str>,
    load_cookies: Option<&Path>,
    save_cookies: Option<&Path>,
) -> std::result::Result<HttpProbe, ProbeFailure> {
    let cookie_hdr = match load_cookies {
        Some(p) => cookies_for_url_async(p, url).await,
        None => None,
    };
    let mut req = client
        .head(url.clone())
        .header(reqwest::header::ACCEPT_ENCODING, "identity");
    if let Some(auth) = auth_header {
        req = req.header(AUTHORIZATION, auth);
    }
    if let Some(ref c) = cookie_hdr {
        req = req.header(COOKIE, c);
    }
    let head_err = match req.send().await {
        Ok(resp) if resp.status().is_success() => {
            save_response_cookies_async(&resp, save_cookies).await;
            return Ok(extract_probe(&resp));
        }
        Ok(_) => None,
        Err(e) => Some(format!("HTTP HEAD failed for {url}: {e}")),
    };

    // Fallback: GET bytes=0-0 if HEAD was rejected or failed at transport level.
    let mut get_req = client
        .get(url.clone())
        .header(RANGE, "bytes=0-0")
        .header(reqwest::header::ACCEPT_ENCODING, "identity");
    if let Some(auth) = auth_header {
        get_req = get_req.header(AUTHORIZATION, auth);
    }
    if let Some(ref c) = cookie_hdr {
        get_req = get_req.header(COOKIE, c);
    }
    let get_resp = get_req.send().await.map_err(|e| {
        let msg = match head_err {
            Some(ref h) => format!("{h}; HTTP GET fallback failed for {url}: {e}"),
            None => format!("HTTP probe failed for {url}: {e}"),
        };
        ProbeFailure::Transport(msg)
    })?;

    if get_resp.status() == StatusCode::RANGE_NOT_SATISFIABLE {
        let mut probe = extract_probe(&get_resp);
        if let Some(cr) = get_resp
            .headers()
            .get(CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
        {
            probe.total_length = parse_content_range_total(cr);
        }
        probe.accept_ranges = false;
        return Ok(probe);
    }

    if !get_resp.status().is_success() && get_resp.status() != StatusCode::PARTIAL_CONTENT {
        return Err(ProbeFailure::HttpStatus {
            status: get_resp.status(),
            retry_after: parse_retry_after(get_resp.headers()),
        });
    }
    save_response_cookies_async(&get_resp, save_cookies).await;
    Ok(extract_probe(&get_resp))
}

fn extract_probe(resp: &reqwest::Response) -> HttpProbe {
    let headers = resp.headers();
    let total_length = if resp.status() == StatusCode::PARTIAL_CONTENT {
        headers
            .get(CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_content_range_total)
    } else {
        headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
    };

    let accept_ranges = resp.status() == StatusCode::PARTIAL_CONTENT
        || headers
            .get(ACCEPT_RANGES)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.to_ascii_lowercase().contains("bytes"));

    let suggested_filename = headers
        .get(CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_content_disposition_filename);

    let content_type = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or(s).trim().to_ascii_lowercase());

    let mut digest_checksums = Vec::new();
    for val in headers.get_all("digest") {
        if let Ok(s) = val.to_str() {
            digest_checksums.extend(parse_digest_header(s));
        }
    }

    let mut metalink_links = Vec::new();
    for val in headers.get_all(LINK) {
        if let Ok(s) = val.to_str() {
            metalink_links.extend(parse_duplicate_links(s));
        }
    }

    let etag = headers
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let last_modified = headers
        .get(LAST_MODIFIED)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    HttpProbe {
        final_url: resp.url().clone(),
        total_length,
        accept_ranges,
        suggested_filename,
        content_type,
        etag,
        last_modified,
        digest_checksums,
        metalink_links,
    }
}

enum RangeError {
    HttpStatus {
        err: StacyError,
        retry_after: Option<Duration>,
    },
    Transport(StacyError),
}

impl From<RangeError> for StacyError {
    fn from(e: RangeError) -> Self {
        match e {
            RangeError::HttpStatus { err, .. } | RangeError::Transport(err) => err,
        }
    }
}

pub async fn download_range(
    client: &Client,
    url: &Url,
    start: u64,
    len: u64,
    options: &stacy_core::TransferOptions,
) -> Result<Bytes> {
    download_range_classified(client, url, start, len, options)
        .await
        .map_err(Into::into)
}

async fn send_range_request(
    client: &Client,
    url: &Url,
    start: u64,
    len: u64,
    options: &stacy_core::TransferOptions,
) -> std::result::Result<reqwest::Response, RangeError> {
    let end = start
        .checked_add(len - 1)
        .ok_or_else(|| RangeError::HttpStatus {
            err: StacyError::Protocol("HTTP range offset overflow".to_string()),
            retry_after: None,
        })?;
    let range_hdr = format!("bytes={start}-{end}");
    let mut req = client
        .get(url.clone())
        .header(RANGE, &range_hdr)
        .header(reqwest::header::ACCEPT_ENCODING, "identity");
    if let Some(auth) = resolve_basic_auth(url, options) {
        req = req.header(AUTHORIZATION, auth);
    }
    if let Some(cookie_path) = options.load_cookies.as_deref()
        && let Some(cookie_hdr) = cookies_for_url_async(cookie_path, url).await
    {
        req = req.header(COOKIE, cookie_hdr);
    }
    let resp = req.send().await.map_err(|e| {
        RangeError::Transport(StacyError::Protocol(format!(
            "HTTP range request failed: {e}"
        )))
    })?;

    let is_valid_full_200 = start == 0
        && resp.status().is_success()
        && resp.content_length().is_none_or(|cl| cl == len);
    if resp.status() != StatusCode::PARTIAL_CONTENT && !is_valid_full_200 {
        return Err(RangeError::HttpStatus {
            retry_after: parse_retry_after(resp.headers()),
            err: StacyError::Protocol(format!(
                "Expected 206 Partial Content for {range_hdr}, got {}",
                resp.status()
            )),
        });
    }
    Ok(resp)
}

async fn download_range_classified(
    client: &Client,
    url: &Url,
    start: u64,
    len: u64,
    options: &stacy_core::TransferOptions,
) -> std::result::Result<Bytes, RangeError> {
    if len == 0 {
        return Ok(Bytes::new());
    }
    let resp = send_range_request(client, url, start, len, options).await?;
    let expected_len = usize::try_from(len).map_err(|_| RangeError::HttpStatus {
        err: StacyError::Protocol("HTTP range length exceeds memory capacity".to_string()),
        retry_after: None,
    })?;
    let io_timeout = Duration::from_secs(options.timeout_secs.max(1));
    let mut out = Vec::with_capacity(expected_len.min(1024 * 1024));
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = tokio::time::timeout(io_timeout, stream.next())
        .await
        .map_err(|_| {
            RangeError::Transport(StacyError::Protocol(
                "HTTP range stream stalled".to_string(),
            ))
        })?
    {
        let part = chunk.map_err(|e| {
            RangeError::Transport(StacyError::Protocol(format!(
                "Failed reading HTTP body: {e}"
            )))
        })?;
        if out.len().saturating_add(part.len()) > expected_len {
            return Err(RangeError::Transport(StacyError::Protocol(format!(
                "HTTP range body exceeded requested {len} bytes"
            ))));
        }
        out.extend_from_slice(&part);
    }
    if out.len() as u64 != len {
        return Err(RangeError::Transport(StacyError::Protocol(format!(
            "Short HTTP range read: expected {len} bytes, got {}",
            out.len()
        ))));
    }
    Ok(Bytes::from(out))
}

#[allow(clippy::too_many_arguments)]
async fn stream_range_to_disk(
    client: &Client,
    url: &Url,
    piece_offset: u64,
    piece_len: u64,
    written_so_far: &mut u64,
    reported_so_far: &mut u64,
    options: &stacy_core::TransferOptions,
    disk: &DiskBackend,
    progress: &ProgressHandle,
    limiter: &RateLimiter,
) -> std::result::Result<(), RangeError> {
    let remaining = piece_len.saturating_sub(*written_so_far);
    if remaining == 0 {
        return Ok(());
    }
    let req_offset = piece_offset + *written_so_far;
    let resp = send_range_request(client, url, req_offset, remaining, options).await?;
    let io_timeout = Duration::from_secs(options.timeout_secs.max(1));

    const WRITE_FLUSH_THRESHOLD: usize = 256 * 1024;
    let mut write_buf: Vec<u8> = Vec::with_capacity(WRITE_FLUSH_THRESHOLD);
    let mut stream = resp.bytes_stream();
    let mut received_this_attempt = 0u64;

    while let Some(chunk) = tokio::time::timeout(io_timeout, stream.next())
        .await
        .map_err(|_| {
            RangeError::Transport(StacyError::Protocol(
                "HTTP range stream stalled".to_string(),
            ))
        })?
    {
        let part = chunk.map_err(|e| {
            RangeError::Transport(StacyError::Protocol(format!(
                "Failed reading HTTP body: {e}"
            )))
        })?;
        if received_this_attempt.saturating_add(part.len() as u64) > remaining {
            return Err(RangeError::Transport(StacyError::Protocol(format!(
                "HTTP range body exceeded requested {remaining} bytes"
            ))));
        }
        limiter.acquire(part.len()).await;
        received_this_attempt += part.len() as u64;
        let total_piece_pos = *written_so_far + received_this_attempt;
        if total_piece_pos > *reported_so_far {
            let delta = total_piece_pos - *reported_so_far;
            *reported_so_far = total_piece_pos;
            progress.add_completed_bytes(delta);
        }
        write_buf.extend_from_slice(&part);

        if write_buf.len() >= WRITE_FLUSH_THRESHOLD {
            let flush_offset = piece_offset + *written_so_far;
            let flush_len = write_buf.len() as u64;
            let to_write =
                std::mem::replace(&mut write_buf, Vec::with_capacity(WRITE_FLUSH_THRESHOLD));
            disk.write_at_async(flush_offset, to_write)
                .await
                .map_err(RangeError::Transport)?;
            *written_so_far += flush_len;
        }
    }

    if !write_buf.is_empty() {
        let flush_offset = piece_offset + *written_so_far;
        let flush_len = write_buf.len() as u64;
        disk.write_at_async(flush_offset, write_buf)
            .await
            .map_err(RangeError::Transport)?;
        *written_so_far += flush_len;
    }

    if *written_so_far != piece_len {
        return Err(RangeError::Transport(StacyError::Protocol(format!(
            "Short HTTP range read: expected {piece_len} bytes, got {}",
            *written_so_far
        ))));
    }
    Ok(())
}

async fn send_get_with_retries(
    initial_client: &Client,
    url: &Url,
    options: &stacy_core::TransferOptions,
    force_identity: bool,
    mut cancel_rx: Option<&mut tokio::sync::watch::Receiver<bool>>,
) -> Result<reqwest::Response> {
    let auth_header = resolve_basic_auth(url, options);
    let max_attempts = options.retries;
    let mut active_client = initial_client.clone();

    for attempt in 0..=max_attempts {
        if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            return Err(StacyError::Cancelled);
        }
        let mut req = active_client.get(url.clone());
        if force_identity {
            req = req.header(reqwest::header::ACCEPT_ENCODING, "identity");
        }
        if let Some(ref auth) = auth_header {
            req = req.header(AUTHORIZATION, auth);
        }
        if let Some(cookie_path) = options.load_cookies.as_deref()
            && let Some(cookie_hdr) = cookies_for_url_async(cookie_path, url).await
        {
            req = req.header(COOKIE, cookie_hdr);
        }

        let send_res = if let Some(rx) = cancel_rx.as_deref_mut() {
            tokio::select! {
                _ = rx.changed() => return Err(StacyError::Cancelled),
                res = req.send() => res,
            }
        } else {
            req.send().await
        };

        let (failure, retry_after) = match send_res {
            Ok(resp) if resp.status().is_success() => return Ok(resp),
            Ok(resp) => {
                let status = resp.status();
                let ra = parse_retry_after(resp.headers());
                if status.is_client_error()
                    && status != StatusCode::REQUEST_TIMEOUT
                    && status != StatusCode::TOO_MANY_REQUESTS
                {
                    return Err(StacyError::Protocol(format!(
                        "HTTP server returned {status} for {url}"
                    )));
                }
                (
                    StacyError::Protocol(format!("HTTP server returned {status} for {url}")),
                    ra,
                )
            }
            Err(e) => (
                StacyError::Protocol(format!("HTTP GET failed for {url}: {e}")),
                None,
            ),
        };

        if attempt >= max_attempts {
            return Err(failure);
        }
        let delay = compute_retry_delay(attempt + 1, retry_after);
        if let Some(rx) = cancel_rx.as_deref_mut() {
            tokio::select! {
                _ = rx.changed() => return Err(StacyError::Cancelled),
                _ = tokio::time::sleep(delay) => {}
            }
        } else {
            tokio::time::sleep(delay).await;
        }
        active_client = build_http1_client_async(&options.into())
            .await
            .unwrap_or_else(|_| initial_client.clone());
    }
    unreachable!("loop always returns on attempt >= max_attempts")
}

pub async fn download_to_memory(
    url: &Url,
    options: &stacy_core::TransferOptions,
) -> Result<(Vec<u8>, HttpProbe)> {
    let client = build_client_async(&options.into()).await?;
    download_to_memory_with_client(&client, url, options).await
}

pub async fn download_to_memory_with_client(
    client: &Client,
    url: &Url,
    options: &stacy_core::TransferOptions,
) -> Result<(Vec<u8>, HttpProbe)> {
    let resp = send_get_with_retries(client, url, options, false, None).await?;
    save_response_cookies_async(&resp, options.save_cookies.as_deref()).await;
    let probe = extract_probe(&resp);
    if let Some(cl) = probe.total_length
        && cl > MAX_IN_MEMORY_BYTES as u64
    {
        return Err(StacyError::Protocol(format!(
            "In-memory download size ({cl} bytes) exceeds limit ({MAX_IN_MEMORY_BYTES} bytes)"
        )));
    }
    let io_timeout = Duration::from_secs(options.timeout_secs.max(1));
    let mut data = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = tokio::time::timeout(io_timeout, stream.next())
        .await
        .map_err(|_| StacyError::Protocol("HTTP in-memory read timed out".to_string()))?
    {
        let part =
            chunk.map_err(|e| StacyError::Protocol(format!("Failed reading HTTP body: {e}")))?;
        if data.len().saturating_add(part.len()) > MAX_IN_MEMORY_BYTES {
            return Err(StacyError::Protocol(format!(
                "In-memory download exceeded limit ({MAX_IN_MEMORY_BYTES} bytes)"
            )));
        }
        data.extend_from_slice(&part);
    }
    Ok((data, probe))
}

pub async fn download_http(
    urls: &[Url],
    options: &stacy_core::TransferOptions,
    progress: &ProgressHandle,
    in_memory_only: bool,
) -> Result<HttpDownloadOutcome> {
    download_http_with_probe(urls, options, progress, in_memory_only, None, None).await
}

pub async fn download_http_with_probe(
    urls: &[Url],
    options: &stacy_core::TransferOptions,
    progress: &ProgressHandle,
    in_memory_only: bool,
    client: Option<Client>,
    initial_probe: Option<HttpProbe>,
) -> Result<HttpDownloadOutcome> {
    if urls.is_empty() {
        return Err(StacyError::Config("No HTTP URLs provided".to_string()));
    }
    let client = match client {
        Some(c) => c,
        None => build_client_async(&options.into()).await?,
    };

    let mut cancel_rx = progress.cancel_receiver();
    if progress.is_cancelled() {
        return Err(StacyError::Cancelled);
    }

    if in_memory_only {
        let (bytes, probe) = tokio::select! {
            _ = cancel_rx.changed() => return Err(StacyError::Cancelled),
            res = download_to_memory_with_client(&client, &urls[0], options) => res?,
        };
        progress.set_total_length(bytes.len() as u64);
        progress.set_completed_length(bytes.len() as u64);
        return Ok(HttpDownloadOutcome {
            output_path: None,
            in_memory: Some(bytes),
            probe,
        });
    }

    let probe = match initial_probe {
        Some(p) => p,
        None => tokio::select! {
            _ = cancel_rx.changed() => return Err(StacyError::Cancelled),
            res = probe_url(&client, &urls[0], options) => res?,
        },
    };
    let filename = if let Some(ref custom) = options.out {
        sanitize_filename(custom)?
    } else if let Some(ref cd_name) = probe.suggested_filename {
        cd_name.clone()
    } else {
        filename_from_url(&probe.final_url)
    };

    tokio::fs::create_dir_all(&options.dir).await?;
    let out_path = options.dir.join(&filename);
    let control_path = PathBuf::from(format!("{}.stacy", out_path.display()));
    let part_path = PathBuf::from(format!("{}.part", out_path.display()));
    let legacy_resume =
        options.auto_continue && out_path.exists() && control_path.exists() && !part_path.exists();
    if out_path.exists() && !options.allow_overwrite && !legacy_resume {
        return Err(StacyError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("File already exists: {}", out_path.display()),
        )));
    }
    let stage_path = if legacy_resume {
        out_path.clone()
    } else {
        part_path
    };
    let stage_filename = stage_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| format!("{filename}.part"));

    progress.set_files(vec![out_path.to_string_lossy().to_string()]);
    if let Some(total) = probe.total_length {
        progress.set_total_length(total);
    }

    let limiter = progress.dl_limiter();
    if options.max_download_limit > 0 && limiter.bytes_per_sec() == 0 {
        limiter.set_rate(options.max_download_limit);
    }

    let can_segment = probe.total_length.is_some_and(|t| {
        t > 0
            && probe.accept_ranges
            && (options.auto_continue || (options.split > 1 && t >= options.min_split_size))
    });

    if can_segment {
        let total = probe.total_length.expect("checked");
        let seg_urls: Vec<Url> = if urls.len() == 1 && probe.final_url != urls[0] {
            vec![probe.final_url.clone(), urls[0].clone()]
        } else {
            urls.to_vec()
        };
        segmented_download(
            &client,
            &seg_urls,
            &stage_filename,
            &control_path,
            total,
            probe.etag.clone(),
            probe.last_modified.clone(),
            options,
            progress,
            &limiter,
        )
        .await?;
    } else {
        stream_download(
            &client,
            &probe.final_url,
            &stage_path,
            options,
            progress,
            &limiter,
        )
        .await?;
    }

    // Verify expected checksum (explicit user checksum takes priority, then HTTP Digest header).
    if let Some(ref cs) = options.checksum {
        cs.verify_file(&stage_path).await?;
    } else if let Some(cs) = probe.digest_checksums.first() {
        cs.verify_file(&stage_path).await?;
    }

    if stage_path != out_path {
        tokio::fs::rename(&stage_path, &out_path).await?;
    }

    Ok(HttpDownloadOutcome {
        output_path: Some(out_path),
        in_memory: None,
        probe,
    })
}

#[derive(Clone, Default)]
struct MirrorStats {
    failures: u32,
    cooldown_until: Option<Instant>,
    ema_bps: f64,
}

struct MirrorTracker {
    stats: std::sync::Mutex<Vec<MirrorStats>>,
}

impl MirrorTracker {
    fn new(len: usize) -> Self {
        Self {
            stats: std::sync::Mutex::new(vec![MirrorStats::default(); len.max(1)]),
        }
    }

    fn pick(&self, worker_id: usize, attempt: usize) -> usize {
        let guard = self.stats.lock().unwrap_or_else(|e| e.into_inner());
        let len = guard.len();
        let now = Instant::now();
        let mut best_idx = (worker_id + attempt) % len;
        let mut best_score = f64::NEG_INFINITY;
        for step in 0..len {
            let idx = (worker_id + attempt + step) % len;
            let st = &guard[idx];
            let in_cooldown = st.cooldown_until.is_some_and(|t| t > now);
            let score = if in_cooldown {
                -1_000_000.0 - (st.failures as f64)
            } else if st.ema_bps > 0.0 {
                st.ema_bps - (st.failures as f64) * 50_000.0
            } else {
                // Untried or healthy mirror: slight tie-breaker for rotation.
                1_000_000.0 - (step as f64)
            };
            if score > best_score {
                best_score = score;
                best_idx = idx;
            }
        }
        best_idx
    }

    fn record_success(&self, idx: usize, bytes: u64, elapsed: Duration) {
        let mut guard = self.stats.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(st) = guard.get_mut(idx) {
            st.failures = 0;
            st.cooldown_until = None;
            let bps = (bytes as f64) / elapsed.as_secs_f64().max(0.001);
            st.ema_bps = if st.ema_bps == 0.0 {
                bps
            } else {
                0.7 * st.ema_bps + 0.3 * bps
            };
        }
    }

    fn record_failure(&self, idx: usize) {
        let mut guard = self.stats.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(st) = guard.get_mut(idx) {
            st.failures = st.failures.saturating_add(1);
            let shift = (st.failures - 1).min(5);
            let cd_ms = (500u64.saturating_mul(1u64 << shift)).min(15_000);
            st.cooldown_until = Some(Instant::now() + Duration::from_millis(cd_ms));
            st.ema_bps *= 0.5;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn segmented_download(
    client: &Client,
    urls: &[Url],
    stage_filename: &str,
    control_path: &Path,
    total_length: u64,
    etag: Option<String>,
    last_modified: Option<String>,
    options: &stacy_core::TransferOptions,
    progress: &ProgressHandle,
    limiter: &RateLimiter,
) -> Result<()> {
    let workers = if options.split > 1 && total_length >= options.min_split_size {
        options
            .split
            .min(options.max_connection_per_server.max(1) * urls.len())
            .clamp(1, 64)
    } else {
        1
    };
    let chunk_size = (total_length / (workers as u64 * 4))
        .clamp(512 * 1024, 8 * 1024 * 1024)
        .min(total_length)
        .max(1);

    let layout = PieceLayout::single_file(PathBuf::from(stage_filename), total_length, chunk_size);
    let mut store = PieceStore::new(layout);
    store.set_validators(etag, last_modified);
    let control_path = control_path.to_path_buf();
    let resumed = if options.auto_continue {
        store.load_state_async(&control_path).await.unwrap_or(false)
    } else {
        false
    };
    progress.set_initial_completed_length(store.completed_bytes());

    let disk = DiskBackend::new_with_cache(
        &options.dir,
        store.layout().files.as_slice(),
        options.max_open_files,
        false,
        options.disk_cache_bytes,
    )?;
    // Always allow overwriting the `.part` staging file when resuming or after upfront out_path guard passed.
    let allow_part_overwrite = options.allow_overwrite || stage_filename.ends_with(".part");
    disk.prepare_async(options.allocation_mode, allow_part_overwrite, resumed)
        .await?;

    if store.is_complete() {
        PieceStore::remove_state_async(&control_path).await;
        return Ok(());
    }

    let store = Arc::new(Mutex::new(store));
    let last_save = Arc::new(Mutex::new(Instant::now()));
    let mirror_tracker = Arc::new(MirrorTracker::new(urls.len()));
    progress.set_connections(workers);

    let preloaded_tls = PreparedTls::load(
        options.ca_certificate.as_deref(),
        options.client_cert.as_deref(),
    )
    .await?;

    let mut handles = Vec::with_capacity(workers);
    for worker_id in 0..workers {
        // Give each worker its own HTTP/1.1 connection pool when splitting >1 so `-x N` opens N independent TCP streams.
        let mut worker_client = if workers > 1 {
            build_client_with_mode(&options.into(), true, Some(&preloaded_tls))?
        } else {
            client.clone()
        };
        let preloaded_tls = preloaded_tls.clone();
        let urls = urls.to_vec();
        let options = options.clone();
        let progress = progress.clone();
        let limiter = limiter.clone();
        let store = Arc::clone(&store);
        let disk = disk.clone();
        let control_path = control_path.clone();
        let last_save = Arc::clone(&last_save);
        let mirror_tracker = Arc::clone(&mirror_tracker);

        handles.push(tokio::spawn(async move {
            let mut cancel_rx = progress.cancel_receiver();

            loop {
                if progress.is_cancelled() {
                    return Err(StacyError::Cancelled);
                }
                let next = {
                    let mut guard = store.lock().await;
                    guard.claim_next_missing()
                };
                let Some((idx, offset, len)) = next else {
                    return Ok(());
                };

                let mut attempt = 0usize;
                let max_attempts = options.retries.max(urls.len().saturating_sub(1));
                let mut written_so_far = 0u64;
                let mut reported_so_far = 0u64;
                loop {
                    if progress.is_cancelled() {
                        let mut guard = store.lock().await;
                        guard.mark_missing(idx);
                        return Err(StacyError::Cancelled);
                    }
                    let mirror_idx = mirror_tracker.pick(worker_id, attempt);
                    let target_url = &urls[mirror_idx];
                    let started_at = Instant::now();
                    let dl_res = tokio::select! {
                        _ = cancel_rx.changed() => {
                            let mut guard = store.lock().await;
                            guard.mark_missing(idx);
                            return Err(StacyError::Cancelled);
                        }
                        res = stream_range_to_disk(
                            &worker_client,
                            target_url,
                            offset,
                            len,
                            &mut written_so_far,
                            &mut reported_so_far,
                            &options,
                            &disk,
                            &progress,
                            &limiter,
                        ) => res,
                    };
                    match dl_res {
                        Ok(()) => {
                            mirror_tracker.record_success(mirror_idx, len, started_at.elapsed());
                            break;
                        }
                        Err(range_err) => {
                            mirror_tracker.record_failure(mirror_idx);
                            attempt += 1;
                            if attempt > max_attempts {
                                let mut guard = store.lock().await;
                                guard.mark_missing(idx);
                                return Err(range_err.into());
                            }
                            let retry_after = match &range_err {
                                RangeError::HttpStatus { retry_after, .. } => *retry_after,
                                RangeError::Transport(_) => {
                                    worker_client = build_client_with_mode(
                                        &(&options).into(),
                                        workers > 1,
                                        Some(&preloaded_tls),
                                    )?;
                                    None
                                }
                            };
                            let delay = compute_retry_delay(attempt, retry_after);
                            tokio::select! {
                                _ = cancel_rx.changed() => {
                                    let mut guard = store.lock().await;
                                    guard.mark_missing(idx);
                                    return Err(StacyError::Cancelled);
                                }
                                _ = tokio::time::sleep(delay) => {}
                            }
                        }
                    }
                }

                let maybe_state_json = {
                    let mut guard = store.lock().await;
                    guard.mark_verified(idx);

                    let mut save_guard = last_save.lock().await;
                    if save_guard.elapsed() >= Duration::from_secs(2) {
                        *save_guard = Instant::now();
                        guard.encode_state().ok()
                    } else {
                        None
                    }
                };
                if let Some(json) = maybe_state_json {
                    let _ = PieceStore::write_state_async(&control_path, json).await;
                }
            }
        }));
    }

    let mut first_err: Option<StacyError> = None;
    for h in handles {
        match h.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(StacyError::Io(std::io::Error::other(e)));
                }
            }
        }
    }

    progress.set_connections(0);
    disk.flush_async().await?;

    let (err_or_done, maybe_json) = {
        let guard = store.lock().await;
        if let Some(err) = first_err {
            (Err(err), guard.encode_state().ok())
        } else if guard.is_complete() {
            (Ok(true), None)
        } else {
            (Ok(false), guard.encode_state().ok())
        }
    };
    if let Some(json) = maybe_json {
        let _ = PieceStore::write_state_async(&control_path, json).await;
    }
    match err_or_done {
        Err(err) => return Err(err),
        Ok(true) => PieceStore::remove_state_async(&control_path).await,
        Ok(false) => {}
    }
    Ok(())
}

async fn stream_download(
    client: &Client,
    url: &Url,
    out_path: &Path,
    options: &stacy_core::TransferOptions,
    progress: &ProgressHandle,
    limiter: &RateLimiter,
) -> Result<()> {
    let is_part = out_path.extension().is_some_and(|e| e == "part");
    if out_path.exists() && !options.allow_overwrite && !is_part {
        return Err(StacyError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("File already exists: {}", out_path.display()),
        )));
    }
    let mut cancel_rx = progress.cancel_receiver();
    let io_timeout = Duration::from_secs(options.timeout_secs.max(1));
    let mut active_client = client.clone();
    let mut max_reported = 0u64;

    for attempt in 0..=options.retries {
        let resp =
            send_get_with_retries(&active_client, url, options, true, Some(&mut cancel_rx)).await?;
        let expected_len = resp.content_length();
        if let Some(len) = expected_len {
            progress.set_total_length(len);
        }
        save_response_cookies_async(&resp, options.save_cookies.as_deref()).await;

        let mut file = tokio::fs::File::create(out_path).await?;
        progress.set_connections(1);
        let mut stream = resp.bytes_stream();
        let mut received = 0u64;
        let stream_res: Result<()> = loop {
            let next_chunk = tokio::select! {
                _ = cancel_rx.changed() => {
                    progress.set_connections(0);
                    return Err(StacyError::Cancelled);
                }
                c = tokio::time::timeout(io_timeout, stream.next()) => {
                    match c {
                        Ok(inner) => inner,
                        Err(_) => break Err(StacyError::Protocol("HTTP stream stalled".to_string())),
                    }
                }
            };
            let Some(chunk) = next_chunk else {
                break Ok(());
            };
            if progress.is_cancelled() {
                progress.set_connections(0);
                return Err(StacyError::Cancelled);
            }
            let bytes = match chunk {
                Ok(b) => b,
                Err(e) => {
                    break Err(StacyError::Protocol(format!(
                        "Error streaming HTTP body: {e}"
                    )));
                }
            };
            limiter.acquire(bytes.len()).await;
            file.write_all(&bytes).await?;
            received += bytes.len() as u64;
            if received > max_reported {
                let delta = received - max_reported;
                max_reported = received;
                progress.add_completed_bytes(delta);
            }
        };

        progress.set_connections(0);
        match stream_res {
            Ok(()) => {
                if let Some(exp) = expected_len
                    && received != exp
                {
                    let err = StacyError::Protocol(format!(
                        "Short HTTP body read: expected {exp} bytes, got {received}"
                    ));
                    if attempt >= options.retries {
                        return Err(err);
                    }
                } else {
                    file.flush().await?;
                    file.sync_data().await?;
                    return Ok(());
                }
            }
            Err(StacyError::Cancelled) => return Err(StacyError::Cancelled),
            Err(e) => {
                if attempt >= options.retries {
                    return Err(e);
                }
            }
        }

        let delay = compute_retry_delay(attempt + 1, None);
        tokio::select! {
            _ = cancel_rx.changed() => return Err(StacyError::Cancelled),
            _ = tokio::time::sleep(delay) => {}
        }
        active_client = build_http1_client_async(&options.into())
            .await
            .unwrap_or_else(|_| client.clone());
    }
    unreachable!("loop always returns when attempt >= options.retries")
}

fn resolve_basic_auth(url: &Url, options: &stacy_core::TransferOptions) -> Option<String> {
    use base64::Engine as _;
    let (user, pass) = if !url.username().is_empty() {
        (
            percent_decode(url.username()),
            percent_decode(url.password().unwrap_or("")),
        )
    } else if options.use_netrc
        && let Some(host) = url.host_str()
    {
        if let Some(ref p) = options.netrc_path {
            lookup_netrc_file(p, host)?
        } else {
            lookup_default_netrc(host)?
        }
    } else {
        return None;
    };
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    Some(format!("Basic {encoded}"))
}

fn parse_content_range_total(val: &str) -> Option<u64> {
    let (_, total) = val.split_once('/')?;
    let t = total.trim();
    if t == "*" {
        return None;
    }
    t.parse::<u64>().ok()
}

fn parse_content_disposition_filename(val: &str) -> Option<String> {
    let mut fallback: Option<String> = None;
    for part in val.split(';') {
        let p = part.trim();
        let Some((k_raw, v_raw)) = p.split_once('=') else {
            continue;
        };
        let key = k_raw.trim();
        let raw = v_raw.trim();
        if key.eq_ignore_ascii_case("filename*") {
            let cleaned = raw
                .rsplit_once("''")
                .map_or(raw, |(_, v)| v)
                .trim_matches('"');
            let decoded = percent_decode(cleaned);
            if let Ok(name) = sanitize_filename(&decoded) {
                return Some(name);
            }
        } else if key.eq_ignore_ascii_case("filename")
            && fallback.is_none()
            && let Ok(name) = sanitize_filename(raw)
        {
            fallback = Some(name);
        }
    }
    fallback
}

fn parse_duplicate_links(val: &str) -> Vec<String> {
    let mut out = Vec::new();
    for entry in val.split(',') {
        let parts: Vec<&str> = entry.split(';').map(str::trim).collect();
        let Some(uri_part) = parts.first() else {
            continue;
        };
        let is_dup = parts
            .iter()
            .skip(1)
            .any(|p| p.eq_ignore_ascii_case("rel=duplicate") || p.contains("\"duplicate\""));
        if is_dup && uri_part.starts_with('<') && uri_part.ends_with('>') {
            out.push(uri_part[1..uri_part.len() - 1].to_string());
        }
    }
    out
}

fn cookie_domain_matches(host: &str, domain: &str, include_subdomains: bool) -> bool {
    let host_l = host.trim_end_matches('.').to_ascii_lowercase();
    let dom_l = domain
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host_l.is_empty() || dom_l.is_empty() {
        return false;
    }
    if host_l == dom_l {
        return true;
    }
    include_subdomains
        && host_l.ends_with(&dom_l)
        && host_l
            .len()
            .checked_sub(dom_l.len() + 1)
            .and_then(|idx| host_l.as_bytes().get(idx))
            == Some(&b'.')
}

fn cookie_path_matches(req_path: &str, cookie_path: &str) -> bool {
    if cookie_path.is_empty() {
        return true;
    }
    if req_path == cookie_path {
        return true;
    }
    if cookie_path.ends_with('/') {
        return req_path.starts_with(cookie_path);
    }
    req_path
        .strip_prefix(cookie_path)
        .is_some_and(|rest| rest.starts_with('/'))
}

async fn cookies_for_url_async(path: &Path, url: &Url) -> Option<String> {
    let host = url.host_str()?;
    let req_path = url.path();
    let is_https = url.scheme().eq_ignore_ascii_case("https");
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let content = tokio::fs::read_to_string(path).await.ok()?;
    let mut pairs = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        let effective = trimmed.strip_prefix("#HttpOnly_").unwrap_or(trimmed);
        if effective.is_empty() || effective.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = effective.split('\t').collect();
        if cols.len() < 7 {
            continue;
        }
        let domain = cols[0];
        let include_subdomains = cols[1].eq_ignore_ascii_case("TRUE") || domain.starts_with('.');
        let cookie_path = cols[2];
        let secure_only = cols[3].eq_ignore_ascii_case("TRUE");
        let expires = cols[4].trim().parse::<u64>().unwrap_or(0);

        if secure_only && !is_https {
            continue;
        }
        if expires > 0 && expires <= now_secs {
            continue;
        }
        if !cookie_domain_matches(host, domain, include_subdomains) {
            continue;
        }
        if !cookie_path_matches(req_path, cookie_path) {
            continue;
        }
        let name = cols[5].trim();
        let val = cols[6].trim();
        if !name.is_empty() {
            pairs.push(format!("{name}={val}"));
        }
    }
    if pairs.is_empty() {
        None
    } else {
        Some(pairs.join("; "))
    }
}

fn sanitize_cookie_field(raw: &str) -> String {
    raw.chars()
        .filter(|&c| !c.is_control() && c != '\t')
        .collect()
}

struct ParsedSetCookie {
    domain: String,
    include_subdomains: bool,
    path: String,
    secure: bool,
    http_only: bool,
    expires: u64,
    name: String,
    value: String,
}

impl ParsedSetCookie {
    fn to_netscape_line(&self) -> String {
        let prefix = if self.http_only { "#HttpOnly_" } else { "" };
        let sub = if self.include_subdomains {
            "TRUE"
        } else {
            "FALSE"
        };
        let sec = if self.secure { "TRUE" } else { "FALSE" };
        format!(
            "{prefix}{}\t{sub}\t{}\t{sec}\t{}\t{}\t{}",
            self.domain, self.path, self.expires, self.name, self.value
        )
    }
}

fn default_cookie_path(req_path: &str) -> String {
    if !req_path.starts_with('/') {
        return "/".to_string();
    }
    match req_path.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(idx) => req_path[..idx].to_string(),
    }
}

/// Converts a UTC civil date/time (year >= 1970) to Unix epoch seconds.
fn utc_to_epoch(year: i64, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> Option<u64> {
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || min > 59
        || sec > 59
    {
        return None;
    }
    // Howard Hinnant's days_from_civil algorithm.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = month as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    if days < 0 {
        return Some(1);
    }
    Some((days as u64) * 86_400 + (hour as u64) * 3_600 + (min as u64) * 60 + (sec as u64))
}

fn parse_month_abbrev(s: &str) -> Option<u32> {
    match s.to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

/// Parses IMF-fixdate / RFC 1123 (`Wed, 21 Oct 2015 07:28:00 GMT`) or RFC 850 (`21-Oct-2015 07:28:00 GMT`).
fn parse_http_date_epoch(raw: &str) -> Option<u64> {
    let s = raw.trim();
    let after_day = s.split_once(',').map_or(s, |(_, rest)| rest.trim());
    let parts: Vec<&str> = after_day.split_whitespace().collect();
    if parts.len() < 4 {
        return None;
    }
    let (day, month, year, time_str) = if parts[0].contains('-') {
        // DD-Mon-YYYY HH:MM:SS GMT
        let dmy: Vec<&str> = parts[0].split('-').collect();
        if dmy.len() != 3 {
            return None;
        }
        (
            dmy[0].parse::<u32>().ok()?,
            parse_month_abbrev(dmy[1])?,
            dmy[2].parse::<i64>().ok()?,
            parts[1],
        )
    } else {
        // DD Mon YYYY HH:MM:SS GMT
        if parts.len() < 5 {
            return None;
        }
        (
            parts[0].parse::<u32>().ok()?,
            parse_month_abbrev(parts[1])?,
            parts[2].parse::<i64>().ok()?,
            parts[3],
        )
    };
    let hms: Vec<&str> = time_str.split(':').collect();
    if hms.len() != 3 {
        return None;
    }
    let hour = hms[0].parse::<u32>().ok()?;
    let min = hms[1].parse::<u32>().ok()?;
    let sec = hms[2].parse::<u32>().ok()?;
    utc_to_epoch(year, month, day, hour, min, sec)
}

fn parse_set_cookie(
    raw: &str,
    req_host: &str,
    req_path: &str,
    now_secs: u64,
) -> Option<ParsedSetCookie> {
    let mut parts = raw.split(';');
    let name_val = parts.next()?;
    let (name_raw, val_raw) = name_val.split_once('=')?;
    let name = sanitize_cookie_field(name_raw.trim());
    if name.is_empty() {
        return None;
    }
    let value = sanitize_cookie_field(val_raw.trim());

    let mut domain = sanitize_cookie_field(&req_host.to_ascii_lowercase());
    let mut include_subdomains = false;
    let mut path = default_cookie_path(req_path);
    let mut secure = false;
    let mut http_only = false;
    let mut max_age_expires: Option<u64> = None;
    let mut expires_attr: Option<u64> = None;

    for attr in parts {
        let trimmed = attr.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("Domain") {
                let clean = sanitize_cookie_field(val.trim_start_matches('.')).to_ascii_lowercase();
                if clean.is_empty() || !cookie_domain_matches(req_host, &clean, true) {
                    return None;
                }
                domain = format!(".{clean}");
                include_subdomains = true;
            } else if key.eq_ignore_ascii_case("Path") {
                if val.starts_with('/') {
                    path = sanitize_cookie_field(val);
                }
            } else if key.eq_ignore_ascii_case("Max-Age") {
                if let Ok(secs) = val.parse::<i64>() {
                    max_age_expires = Some(if secs <= 0 {
                        1
                    } else {
                        now_secs.saturating_add(secs as u64)
                    });
                }
            } else if key.eq_ignore_ascii_case("Expires")
                && let Some(ts) = parse_http_date_epoch(val)
            {
                expires_attr = Some(ts.max(1));
            }
        } else if trimmed.eq_ignore_ascii_case("Secure") {
            secure = true;
        } else if trimmed.eq_ignore_ascii_case("HttpOnly") {
            http_only = true;
        }
    }

    // RFC 6265: Max-Age takes precedence over Expires.
    let expires = max_age_expires.or(expires_attr).unwrap_or(0);

    Some(ParsedSetCookie {
        domain,
        include_subdomains,
        path,
        secure,
        http_only,
        expires,
        name,
        value,
    })
}

async fn save_response_cookies_async(resp: &reqwest::Response, save_path: Option<&Path>) {
    let Some(path) = save_path else {
        return;
    };
    let req_host = resp.url().host_str().unwrap_or("localhost");
    let req_path = resp.url().path();
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut new_cookies: Vec<ParsedSetCookie> = Vec::new();
    for val in resp.headers().get_all(reqwest::header::SET_COOKIE) {
        let Ok(raw) = val.to_str() else { continue };
        let Some(parsed) = parse_set_cookie(raw, req_host, req_path, now_secs) else {
            continue;
        };
        if let Some(existing) = new_cookies.iter_mut().find(|c| {
            c.domain.eq_ignore_ascii_case(&parsed.domain)
                && c.path == parsed.path
                && c.name == parsed.name
        }) {
            *existing = parsed;
        } else {
            new_cookies.push(parsed);
        }
    }
    if new_cookies.is_empty() {
        return;
    }
    if let Some(parent) = path.parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    let _guard = COOKIE_SAVE_LOCK.lock().await;
    let existing = tokio::fs::read_to_string(path)
        .await
        .unwrap_or_else(|_| "# Netscape HTTP Cookie File\n".to_string());

    // Deduplicate existing entries matching the same (domain, path, name) as newly saved cookies.
    let mut out_lines: Vec<String> = existing
        .lines()
        .filter(|line| {
            let trimmed = line.trim();
            let effective = trimmed.strip_prefix("#HttpOnly_").unwrap_or(trimmed);
            if effective.is_empty() || effective.starts_with('#') {
                return true;
            }
            let cols: Vec<&str> = effective.split('\t').collect();
            if cols.len() >= 7 {
                let same_entry = new_cookies.iter().any(|c| {
                    cols[0].eq_ignore_ascii_case(&c.domain)
                        && cols[2] == c.path
                        && cols[5] == c.name
                });
                return !same_entry;
            }
            true
        })
        .map(ToString::to_string)
        .collect();
    if out_lines.is_empty() {
        out_lines.push("# Netscape HTTP Cookie File".to_string());
    }
    for c in new_cookies {
        out_lines.push(c.to_netscape_line());
    }
    let mut serialized = out_lines.join("\n");
    serialized.push('\n');

    let seq = COOKIE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "cookies.txt".to_string());
    let tmp_path = path.with_file_name(format!(".{file_name}.{}.{}.tmp", std::process::id(), seq));
    if tokio::fs::write(&tmp_path, serialized).await.is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                tokio::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600)).await;
        }
        if tokio::fs::rename(&tmp_path, path).await.is_err() {
            let _ = tokio::fs::remove_file(&tmp_path).await;
        }
    } else {
        let _ = tokio::fs::remove_file(&tmp_path).await;
    }
}
