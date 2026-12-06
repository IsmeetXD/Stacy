#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::StreamExt;
use reqwest::header::{
    ACCEPT_RANGES, AUTHORIZATION, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE,
    COOKIE, HeaderMap, HeaderName, HeaderValue, LINK, RANGE,
};
use reqwest::{Client, Proxy, StatusCode};
use stacy_core::{
    Checksum, DiskBackend, PieceLayout, PieceStore, ProgressHandle, RateLimiter, Result,
    StacyError, filename_from_url, lookup_default_netrc, lookup_netrc_file, parse_digest_header,
    sanitize_filename,
};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;
use url::Url;

#[derive(Debug, Clone)]
pub struct HttpProbe {
    pub final_url: Url,
    pub total_length: Option<u64>,
    pub accept_ranges: bool,
    pub suggested_filename: Option<String>,
    pub content_type: Option<String>,
    pub digest_checksums: Vec<Checksum>,
    pub metalink_links: Vec<String>,
}

#[derive(Debug)]
pub struct HttpDownloadOutcome {
    pub output_path: Option<PathBuf>,
    pub in_memory: Option<Vec<u8>>,
    pub probe: HttpProbe,
}

pub fn build_client(options: &TransferOptionsProxyRef<'_>) -> Result<Client> {
    build_client_with_mode(options, false)
}

pub fn build_http1_client(options: &TransferOptionsProxyRef<'_>) -> Result<Client> {
    build_client_with_mode(options, true)
}

fn build_client_with_mode(
    options: &TransferOptionsProxyRef<'_>,
    http1_only: bool,
) -> Result<Client> {
    let mut headers = HeaderMap::new();
    for raw in options.headers {
        if let Some((k, v)) = raw.split_once(':')
            && let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(k.trim().as_bytes()),
                HeaderValue::from_str(v.trim()),
            )
        {
            headers.append(name, val);
        }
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

    if let Some(proxy_url) = options.proxy {
        let p = Proxy::all(proxy_url)
            .map_err(|e| StacyError::Config(format!("Invalid proxy '{proxy_url}': {e}")))?;
        builder = builder.proxy(p);
    }

    builder
        .build()
        .map_err(|e| StacyError::Protocol(format!("Failed to build HTTP client: {e}")))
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
            Err(ProbeFailure::HttpStatus(status))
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
                let backoff_ms = (300 * (attempt as u64 + 1)).min(3000);
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                // Switch to a fresh HTTP/1.1 client on retry to bypass stalled HTTP/2 or pooled sockets.
                active_client =
                    build_http1_client(&options.into()).unwrap_or_else(|_| client.clone());
            }
        }
    }
    unreachable!("loop always returns on attempt >= max_attempts")
}

enum ProbeFailure {
    Transport(String),
    HttpStatus(StatusCode),
}

impl ProbeFailure {
    fn into_error(self, url: &Url) -> StacyError {
        match self {
            Self::Transport(msg) => StacyError::Protocol(msg),
            Self::HttpStatus(status) => {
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
    let cookie_hdr = load_cookies.and_then(|p| cookies_for_url(p, url));
    let mut req = client.head(url.clone());
    if let Some(auth) = auth_header {
        req = req.header(AUTHORIZATION, auth);
    }
    if let Some(ref c) = cookie_hdr {
        req = req.header(COOKIE, c);
    }
    let head_err = match req.send().await {
        Ok(resp) if resp.status().is_success() => {
            save_response_cookies(&resp, save_cookies);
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

    if !get_resp.status().is_success() && get_resp.status() != StatusCode::PARTIAL_CONTENT {
        return Err(ProbeFailure::HttpStatus(get_resp.status()));
    }
    save_response_cookies(&get_resp, save_cookies);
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

    HttpProbe {
        final_url: resp.url().clone(),
        total_length,
        accept_ranges,
        suggested_filename,
        content_type,
        digest_checksums,
        metalink_links,
    }
}

pub async fn download_range(
    client: &Client,
    url: &Url,
    start: u64,
    len: u64,
    options: &stacy_core::TransferOptions,
) -> Result<Bytes> {
    if len == 0 {
        return Ok(Bytes::new());
    }
    let end = start
        .checked_add(len - 1)
        .ok_or_else(|| StacyError::Protocol("HTTP range offset overflow".to_string()))?;
    let range_hdr = format!("bytes={start}-{end}");
    let mut req = client
        .get(url.clone())
        .header(RANGE, &range_hdr)
        .header(reqwest::header::ACCEPT_ENCODING, "identity");
    if let Some(auth) = resolve_basic_auth(url, options) {
        req = req.header(AUTHORIZATION, auth);
    }
    if let Some(cookie_hdr) = options
        .load_cookies
        .as_deref()
        .and_then(|p| cookies_for_url(p, url))
    {
        req = req.header(COOKIE, cookie_hdr);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| StacyError::Protocol(format!("HTTP range request failed: {e}")))?;

    if resp.status() != StatusCode::PARTIAL_CONTENT && !(start == 0 && resp.status().is_success()) {
        return Err(StacyError::Protocol(format!(
            "Expected 206 Partial Content for {range_hdr}, got {}",
            resp.status()
        )));
    }
    let expected_len = usize::try_from(len).map_err(|_| {
        StacyError::Protocol("HTTP range length exceeds memory capacity".to_string())
    })?;
    let mut out = Vec::with_capacity(expected_len.min(1024 * 1024));
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let part =
            chunk.map_err(|e| StacyError::Protocol(format!("Failed reading HTTP body: {e}")))?;
        if out.len().saturating_add(part.len()) > expected_len {
            return Err(StacyError::Protocol(format!(
                "HTTP range body exceeded requested {len} bytes"
            )));
        }
        out.extend_from_slice(&part);
    }
    if out.len() as u64 != len {
        return Err(StacyError::Protocol(format!(
            "Short HTTP range read: expected {len} bytes, got {}",
            out.len()
        )));
    }
    Ok(Bytes::from(out))
}

async fn send_get_with_retries(
    initial_client: &Client,
    url: &Url,
    options: &stacy_core::TransferOptions,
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
        if let Some(ref auth) = auth_header {
            req = req.header(AUTHORIZATION, auth);
        }
        if let Some(cookie_hdr) = options
            .load_cookies
            .as_deref()
            .and_then(|p| cookies_for_url(p, url))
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

        let failure = match send_res {
            Ok(resp) if resp.status().is_success() => return Ok(resp),
            Ok(resp) => {
                let status = resp.status();
                if status.is_client_error()
                    && status != StatusCode::REQUEST_TIMEOUT
                    && status != StatusCode::TOO_MANY_REQUESTS
                {
                    return Err(StacyError::Protocol(format!(
                        "HTTP server returned {status} for {url}"
                    )));
                }
                StacyError::Protocol(format!("HTTP server returned {status} for {url}"))
            }
            Err(e) => StacyError::Protocol(format!("HTTP GET failed for {url}: {e}")),
        };

        if attempt >= max_attempts {
            return Err(failure);
        }
        let backoff_ms = (300 * (attempt as u64 + 1)).min(3000);
        if let Some(rx) = cancel_rx.as_deref_mut() {
            tokio::select! {
                _ = rx.changed() => return Err(StacyError::Cancelled),
                _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
            }
        } else {
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        }
        active_client =
            build_http1_client(&options.into()).unwrap_or_else(|_| initial_client.clone());
    }
    unreachable!("loop always returns on attempt >= max_attempts")
}

pub async fn download_to_memory(
    url: &Url,
    options: &stacy_core::TransferOptions,
) -> Result<(Vec<u8>, HttpProbe)> {
    let client = build_client(&options.into())?;
    let resp = send_get_with_retries(&client, url, options, None).await?;
    let probe = extract_probe(&resp);
    let data = resp
        .bytes()
        .await
        .map_err(|e| StacyError::Protocol(format!("Failed reading HTTP body: {e}")))?;
    Ok((data.to_vec(), probe))
}

pub async fn download_http(
    urls: &[Url],
    options: &stacy_core::TransferOptions,
    progress: &ProgressHandle,
    in_memory_only: bool,
) -> Result<HttpDownloadOutcome> {
    if urls.is_empty() {
        return Err(StacyError::Config("No HTTP URLs provided".to_string()));
    }
    let client = build_client(&options.into())?;

    let mut cancel_rx = progress.cancel_receiver();
    if progress.is_cancelled() {
        return Err(StacyError::Cancelled);
    }

    if in_memory_only {
        let (bytes, probe) = tokio::select! {
            _ = cancel_rx.changed() => return Err(StacyError::Cancelled),
            res = download_to_memory(&urls[0], options) => res?,
        };
        progress.set_total_length(bytes.len() as u64);
        progress.set_completed_length(bytes.len() as u64);
        return Ok(HttpDownloadOutcome {
            output_path: None,
            in_memory: Some(bytes),
            probe,
        });
    }

    let probe = tokio::select! {
        _ = cancel_rx.changed() => return Err(StacyError::Cancelled),
        res = probe_url(&client, &urls[0], options) => res?,
    };
    let filename = if let Some(ref custom) = options.out {
        sanitize_filename(custom)?
    } else if let Some(ref cd_name) = probe.suggested_filename {
        cd_name.clone()
    } else {
        filename_from_url(&probe.final_url)
    };

    std::fs::create_dir_all(&options.dir)?;
    let out_path = options.dir.join(&filename);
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
        segmented_download(
            &client, urls, &filename, &out_path, total, options, progress, &limiter,
        )
        .await?;
    } else {
        stream_download(
            &client,
            &probe.final_url,
            &out_path,
            options,
            progress,
            &limiter,
        )
        .await?;
    }

    // Verify expected checksum (explicit user checksum takes priority, then HTTP Digest header).
    if let Some(ref cs) = options.checksum {
        cs.verify_file(&out_path).await?;
    } else if let Some(cs) = probe.digest_checksums.first() {
        cs.verify_file(&out_path).await?;
    }

    Ok(HttpDownloadOutcome {
        output_path: Some(out_path),
        in_memory: None,
        probe,
    })
}

#[allow(clippy::too_many_arguments)]
async fn segmented_download(
    client: &Client,
    urls: &[Url],
    filename: &str,
    out_path: &Path,
    total_length: u64,
    options: &stacy_core::TransferOptions,
    progress: &ProgressHandle,
    limiter: &RateLimiter,
) -> Result<()> {
    let workers = if options.split > 1 && total_length >= options.min_split_size {
        options
            .split
            .min(options.max_connection_per_server.max(1) * urls.len())
            .max(1)
    } else {
        1
    };
    let chunk_size = (total_length / (workers as u64 * 4))
        .clamp(256 * 1024, 1024 * 1024)
        .min(total_length)
        .max(1);

    let layout = PieceLayout::single_file(PathBuf::from(filename), total_length, chunk_size);
    let mut store = PieceStore::new(layout);
    let control_path = PathBuf::from(format!("{}.stacy", out_path.display()));
    let resumed = if options.auto_continue {
        store.load_state(&control_path).unwrap_or(false)
    } else {
        false
    };
    progress.set_completed_length(store.completed_bytes());

    let disk = DiskBackend::new_with_cache(
        &options.dir,
        store.layout().files.as_slice(),
        options.max_open_files,
        false,
        options.disk_cache_bytes,
    )?;
    disk.prepare(options.allocation_mode, options.allow_overwrite, resumed)?;

    if store.is_complete() {
        PieceStore::remove_state(&control_path);
        return Ok(());
    }

    let store = Arc::new(Mutex::new(store));
    let last_save = Arc::new(Mutex::new(Instant::now()));
    progress.set_connections(workers);

    let mut handles = Vec::with_capacity(workers);
    for worker_id in 0..workers {
        let fallback_client = client.clone();
        let urls = urls.to_vec();
        let options = options.clone();
        let progress = progress.clone();
        let limiter = limiter.clone();
        let store = Arc::clone(&store);
        let disk = disk.clone();
        let control_path = control_path.clone();
        let last_save = Arc::clone(&last_save);

        handles.push(tokio::spawn(async move {
            // Give each worker its own HTTP/1.1 connection pool when splitting >1 so `-x N` opens N independent TCP streams.
            let mut worker_client = if workers > 1 {
                build_http1_client(&(&options).into()).unwrap_or_else(|_| fallback_client.clone())
            } else {
                fallback_client.clone()
            };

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
                let data = loop {
                    if progress.is_cancelled() {
                        let mut guard = store.lock().await;
                        guard.mark_missing(idx);
                        return Err(StacyError::Cancelled);
                    }
                    let target_url = &urls[(worker_id + attempt) % urls.len()];
                    let dl_res = tokio::select! {
                        _ = cancel_rx.changed() => {
                            let mut guard = store.lock().await;
                            guard.mark_missing(idx);
                            return Err(StacyError::Cancelled);
                        }
                        res = download_range(&worker_client, target_url, offset, len, &options) => res,
                    };
                    match dl_res {
                        Ok(bytes) => break bytes,
                        Err(err) => {
                            attempt += 1;
                            if attempt > max_attempts {
                                let mut guard = store.lock().await;
                                guard.mark_missing(idx);
                                return Err(err);
                            }
                            // Rebuild worker client on failure so reset/broken connections are discarded.
                            worker_client = build_http1_client(&(&options).into())
                                .unwrap_or_else(|_| fallback_client.clone());
                            let backoff_ms = (300 * attempt as u64).min(3000);
                            tokio::select! {
                                _ = cancel_rx.changed() => {
                                    let mut guard = store.lock().await;
                                    guard.mark_missing(idx);
                                    return Err(StacyError::Cancelled);
                                }
                                _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                            }
                        }
                    }
                };

                limiter.acquire(data.len()).await;
                let disk_clone = disk.clone();
                tokio::task::spawn_blocking(move || disk_clone.write_at(offset, &data))
                    .await
                    .map_err(|e| StacyError::Io(std::io::Error::other(e)))??;

                {
                    let mut guard = store.lock().await;
                    guard.mark_verified(idx);
                    progress.add_completed_bytes(len);

                    let mut save_guard = last_save.lock().await;
                    if save_guard.elapsed() >= Duration::from_secs(2) {
                        let _ = guard.save_state(&control_path);
                        *save_guard = Instant::now();
                    }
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
    disk.flush()?;

    let guard = store.lock().await;
    if let Some(err) = first_err {
        let _ = guard.save_state(&control_path);
        return Err(err);
    }
    if guard.is_complete() {
        PieceStore::remove_state(&control_path);
    } else {
        let _ = guard.save_state(&control_path);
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
    if out_path.exists() && !options.allow_overwrite {
        return Err(StacyError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("File already exists: {}", out_path.display()),
        )));
    }
    let mut cancel_rx = progress.cancel_receiver();
    let resp = send_get_with_retries(client, url, options, Some(&mut cancel_rx)).await?;
    if let Some(len) = resp.content_length() {
        progress.set_total_length(len);
    }
    save_response_cookies(&resp, options.save_cookies.as_deref());

    let mut file = tokio::fs::File::create(out_path).await?;
    progress.set_connections(1);
    let mut stream = resp.bytes_stream();
    loop {
        let next_chunk = tokio::select! {
            _ = cancel_rx.changed() => {
                progress.set_connections(0);
                return Err(StacyError::Cancelled);
            }
            c = stream.next() => c,
        };
        let Some(chunk) = next_chunk else {
            break;
        };
        if progress.is_cancelled() {
            progress.set_connections(0);
            return Err(StacyError::Cancelled);
        }
        let bytes =
            chunk.map_err(|e| StacyError::Protocol(format!("Error streaming HTTP body: {e}")))?;
        limiter.acquire(bytes.len()).await;
        file.write_all(&bytes).await?;
        progress.add_completed_bytes(bytes.len() as u64);
    }
    file.flush().await?;
    progress.set_connections(0);
    Ok(())
}

fn resolve_basic_auth(url: &Url, options: &stacy_core::TransferOptions) -> Option<String> {
    use base64::Engine as _;
    let (user, pass) = if !url.username().is_empty() {
        (
            url.username().to_string(),
            url.password().unwrap_or("").to_string(),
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
    for part in val.split(';') {
        let p = part.trim();
        if let Some(raw) = p.strip_prefix("filename*=") {
            let cleaned = raw
                .rsplit_once("''")
                .map_or(raw, |(_, v)| v)
                .trim_matches('"');
            if let Ok(name) = sanitize_filename(cleaned) {
                return Some(name);
            }
        }
        if let Some(raw) = p.strip_prefix("filename=")
            && let Ok(name) = sanitize_filename(raw)
        {
            return Some(name);
        }
    }
    None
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
        && host_l.as_bytes().get(host_l.len() - dom_l.len() - 1) == Some(&b'.')
}

fn cookies_for_url(path: &Path, url: &Url) -> Option<String> {
    let host = url.host_str()?;
    let req_path = url.path();
    let is_https = url.scheme().eq_ignore_ascii_case("https");
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let content = std::fs::read_to_string(path).ok()?;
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
        if !cookie_path.is_empty() && !req_path.starts_with(cookie_path) {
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

fn save_response_cookies(resp: &reqwest::Response, save_path: Option<&Path>) {
    let Some(path) = save_path else {
        return;
    };
    let host = sanitize_cookie_field(resp.url().host_str().unwrap_or("localhost"));
    let secure = if resp.url().scheme().eq_ignore_ascii_case("https") {
        "TRUE"
    } else {
        "FALSE"
    };
    let mut lines = Vec::new();
    for val in resp.headers().get_all(reqwest::header::SET_COOKIE) {
        let Ok(raw) = val.to_str() else { continue };
        let Some((name, rest)) = raw.split_once('=') else {
            continue;
        };
        let clean_name = sanitize_cookie_field(name.trim());
        if clean_name.is_empty() {
            continue;
        }
        let clean_val = sanitize_cookie_field(rest.split(';').next().unwrap_or("").trim());
        lines.push(format!(
            "{host}\tFALSE\t/\t{secure}\t0\t{clean_name}\t{clean_val}"
        ));
    }
    if lines.is_empty() {
        return;
    }
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut existing = std::fs::read_to_string(path)
        .unwrap_or_else(|_| "# Netscape HTTP Cookie File\n".to_string());
    if !existing.ends_with('\n') {
        existing.push('\n');
    }
    for l in lines {
        existing.push_str(&l);
        existing.push('\n');
    }
    if std::fs::write(path, existing).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
    }
}
