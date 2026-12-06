#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls_platform_verifier::ConfigVerifierExt;
use stacy_core::{
    DiskBackend, PieceLayout, PieceStore, ProgressHandle, Result, StacyError, TransferOptions,
    filename_from_url, lookup_default_netrc, lookup_netrc_file, sanitize_filename,
};
use suppaftp::tokio::{
    AsyncFtpStream, AsyncRustlsConnector, AsyncRustlsFtpStream, ImplAsyncFtpStream, TokioTlsStream,
};
use suppaftp::types::{FileType, Mode};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::Mutex;
use url::Url;

pub async fn download_ftp(
    url: &Url,
    options: &TransferOptions,
    progress: &ProgressHandle,
) -> Result<PathBuf> {
    let scheme = url.scheme().to_ascii_lowercase();
    if scheme != "ftp" && scheme != "ftps" {
        return Err(StacyError::Protocol(format!(
            "Unsupported FTP scheme: {scheme}"
        )));
    }

    let host = url
        .host_str()
        .ok_or_else(|| StacyError::Protocol("FTP URL missing host".to_string()))?;
    let default_port = if scheme == "ftps" && options.ftps_implicit {
        990
    } else {
        21
    };
    let port = url.port().unwrap_or(default_port);
    let addr = format!("{host}:{port}");
    let (user, pass) = resolve_credentials(url, options);
    let remote_path = url.path().trim_start_matches('/');
    if remote_path.is_empty() {
        return Err(StacyError::Protocol(
            "FTP URL missing file path".to_string(),
        ));
    }

    let filename = if let Some(ref custom) = options.out {
        sanitize_filename(custom)?
    } else {
        filename_from_url(url)
    };
    std::fs::create_dir_all(&options.dir)?;
    let out_path = options.dir.join(&filename);
    progress.set_files(vec![out_path.to_string_lossy().to_string()]);

    let control_path = PathBuf::from(format!("{}.stacy", out_path.display()));
    let has_raw_partial = out_path.exists() && !control_path.exists() && !options.allow_overwrite;
    if out_path.exists() && !options.allow_overwrite && !options.auto_continue {
        return Err(StacyError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("File already exists: {}", out_path.display()),
        )));
    }

    let timeout = Duration::from_secs(options.timeout_secs.max(1));
    let addr_sock = tokio::net::lookup_host(&addr)
        .await?
        .next()
        .ok_or_else(|| StacyError::Protocol(format!("Failed to resolve FTP host {addr}")))?;

    let (probe_size, rest_supported) = if scheme == "ftps" {
        let mut ftp = connect_ftps_stream(
            addr_sock,
            timeout,
            host,
            options.ftps_implicit || port == 990,
        )
        .await?;
        ftp.set_mode(if options.ftp_pasv {
            Mode::Passive
        } else {
            Mode::Active
        });
        ftp.login(&user, &pass)
            .await
            .map_err(|e| StacyError::Auth(format!("FTP login failed: {e}")))?;
        ftp.transfer_type(FileType::Binary)
            .await
            .map_err(|e| StacyError::Protocol(format!("FTP TYPE I failed: {e}")))?;
        let sz = ftp.size(remote_path).await.ok().map(|s| s as u64);
        let can_seg = options.split > 1
            && !has_raw_partial
            && sz.is_some_and(|t| t >= options.min_split_size && t > 0)
            && ftp.resume_transfer(0).await.is_ok();
        if can_seg {
            let _ = ftp.quit().await;
            (sz, true)
        } else {
            transfer_with_stream(&mut ftp, remote_path, &out_path, options, progress, sz).await?;
            let _ = ftp.quit().await;
            (sz, false)
        }
    } else {
        let mut ftp = AsyncFtpStream::connect_timeout(addr_sock, timeout)
            .await
            .map_err(|e| StacyError::Protocol(format!("FTP connect failed: {e}")))?;
        ftp.set_mode(if options.ftp_pasv {
            Mode::Passive
        } else {
            Mode::Active
        });
        ftp.login(&user, &pass)
            .await
            .map_err(|e| StacyError::Auth(format!("FTP login failed: {e}")))?;
        ftp.transfer_type(FileType::Binary)
            .await
            .map_err(|e| StacyError::Protocol(format!("FTP TYPE I failed: {e}")))?;
        let sz = ftp.size(remote_path).await.ok().map(|s| s as u64);
        let can_seg = options.split > 1
            && !has_raw_partial
            && sz.is_some_and(|t| t >= options.min_split_size && t > 0)
            && ftp.resume_transfer(0).await.is_ok();
        if can_seg {
            let _ = ftp.quit().await;
            (sz, true)
        } else {
            transfer_with_stream(&mut ftp, remote_path, &out_path, options, progress, sz).await?;
            let _ = ftp.quit().await;
            (sz, false)
        }
    };

    if rest_supported && let Some(total_length) = probe_size {
        segmented_ftp_download(url, &filename, &out_path, total_length, options, progress).await?;
    }

    if let Some(ref cs) = options.checksum {
        cs.verify_file(&out_path).await?;
    }

    Ok(out_path)
}

pub async fn download_ftp_range(
    url: &Url,
    start: u64,
    len: u64,
    options: &TransferOptions,
) -> Result<Vec<u8>> {
    let scheme = url.scheme().to_ascii_lowercase();
    let host = url
        .host_str()
        .ok_or_else(|| StacyError::Protocol("FTP URL missing host".to_string()))?;
    let default_port = if scheme == "ftps" && options.ftps_implicit {
        990
    } else {
        21
    };
    let port = url.port().unwrap_or(default_port);
    let addr = format!("{host}:{port}");
    let (user, pass) = resolve_credentials(url, options);
    let remote_path = url.path().trim_start_matches('/');
    let timeout = Duration::from_secs(options.timeout_secs.max(1));
    let addr_sock = tokio::net::lookup_host(&addr)
        .await?
        .next()
        .ok_or_else(|| StacyError::Protocol(format!("Failed to resolve FTP host {addr}")))?;
    let mode = if options.ftp_pasv {
        Mode::Passive
    } else {
        Mode::Active
    };

    if scheme == "ftps" {
        let mut ftp = connect_ftps_stream(
            addr_sock,
            timeout,
            host,
            options.ftps_implicit || port == 990,
        )
        .await?;
        ftp.set_mode(mode);
        let data = read_range_from_stream(&mut ftp, &user, &pass, remote_path, start, len).await?;
        let _ = ftp.quit().await;
        Ok(data)
    } else {
        let mut ftp = AsyncFtpStream::connect_timeout(addr_sock, timeout)
            .await
            .map_err(|e| StacyError::Protocol(format!("FTP connect failed: {e}")))?;
        ftp.set_mode(mode);
        let data = read_range_from_stream(&mut ftp, &user, &pass, remote_path, start, len).await?;
        let _ = ftp.quit().await;
        Ok(data)
    }
}

async fn connect_ftps_stream(
    addr_sock: std::net::SocketAddr,
    timeout: Duration,
    host: &str,
    implicit: bool,
) -> Result<AsyncRustlsFtpStream> {
    let tls_config = rustls::ClientConfig::with_platform_verifier()
        .map_err(|e| StacyError::Config(format!("FTPS TLS init failed: {e}")))?;
    let connector =
        AsyncRustlsConnector::from(tokio_rustls::TlsConnector::from(Arc::new(tls_config)));
    if implicit {
        let tcp = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr_sock))
            .await
            .map_err(|_| StacyError::Protocol("FTPS connect timed out".to_string()))??;
        AsyncRustlsFtpStream::connect_secure_implicit_with_stream(tcp, connector, host)
            .await
            .map_err(|e| StacyError::Protocol(format!("FTPS implicit connect failed: {e}")))
    } else {
        let plain = AsyncRustlsFtpStream::connect_timeout(addr_sock, timeout)
            .await
            .map_err(|e| StacyError::Protocol(format!("FTPS connect failed: {e}")))?;
        plain
            .into_secure(connector, host)
            .await
            .map_err(|e| StacyError::Protocol(format!("FTPS AUTH TLS failed: {e}")))
    }
}

async fn segmented_ftp_download(
    url: &Url,
    filename: &str,
    out_path: &Path,
    total_length: u64,
    options: &TransferOptions,
    progress: &ProgressHandle,
) -> Result<()> {
    let workers = options
        .split
        .min(options.max_connection_per_server.max(1))
        .clamp(1, 8);
    let chunk_size = (total_length / (workers as u64 * 4))
        .clamp(256 * 1024, 2 * 1024 * 1024)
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
    progress.set_total_length(total_length);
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

    let limiter = progress.dl_limiter();
    if options.max_download_limit > 0 && limiter.bytes_per_sec() == 0 {
        limiter.set_rate(options.max_download_limit);
    }
    let store = Arc::new(Mutex::new(store));
    let last_save = Arc::new(Mutex::new(Instant::now()));
    progress.set_connections(workers);

    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let url = url.clone();
        let options = options.clone();
        let progress = progress.clone();
        let limiter = limiter.clone();
        let store = Arc::clone(&store);
        let disk = disk.clone();
        let control_path = control_path.clone();
        let last_save = Arc::clone(&last_save);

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
                let data = loop {
                    if progress.is_cancelled() {
                        store.lock().await.mark_missing(idx);
                        return Err(StacyError::Cancelled);
                    }
                    let res = tokio::select! {
                        _ = cancel_rx.changed() => {
                            store.lock().await.mark_missing(idx);
                            return Err(StacyError::Cancelled);
                        }
                        r = download_ftp_range(&url, offset, len, &options) => r,
                    };
                    match res {
                        Ok(bytes) => break bytes,
                        Err(err) => {
                            attempt += 1;
                            if attempt > options.retries {
                                store.lock().await.mark_missing(idx);
                                return Err(err);
                            }
                            let backoff_ms = (300 * attempt as u64).min(3000);
                            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        }
                    }
                };

                limiter.acquire(data.len()).await;
                let disk_clone = disk.clone();
                tokio::task::spawn_blocking(move || disk_clone.write_at(offset, &data))
                    .await
                    .map_err(|e| StacyError::Io(std::io::Error::other(e)))??;

                let mut guard = store.lock().await;
                guard.mark_verified(idx);
                progress.add_completed_bytes(len);
                let mut ls = last_save.lock().await;
                if ls.elapsed() >= Duration::from_secs(2) {
                    let _ = guard.save_state(&control_path);
                    *ls = Instant::now();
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
    }
    Ok(())
}

async fn transfer_with_stream<T: TokioTlsStream + Send>(
    ftp: &mut ImplAsyncFtpStream<T>,
    remote_path: &str,
    out_path: &PathBuf,
    options: &TransferOptions,
    progress: &ProgressHandle,
    known_size: Option<u64>,
) -> Result<()> {
    if let Some(total) = known_size {
        progress.set_total_length(total);
    } else if let Ok(total) = ftp.size(remote_path).await {
        progress.set_total_length(total as u64);
    }
    let _ = ftp.mdtm(remote_path).await;

    let existing_len = if options.auto_continue && !options.allow_overwrite && out_path.exists() {
        std::fs::metadata(out_path)?.len()
    } else {
        0
    };

    let mut file = if existing_len > 0 {
        ftp.resume_transfer(existing_len as usize)
            .await
            .map_err(|e| StacyError::Protocol(format!("FTP REST failed: {e}")))?;
        let mut f = tokio::fs::OpenOptions::new()
            .write(true)
            .open(out_path)
            .await?;
        f.seek(std::io::SeekFrom::Start(existing_len)).await?;
        progress.set_completed_length(existing_len);
        f
    } else {
        tokio::fs::File::create(out_path).await?
    };

    let mut data_stream = ftp
        .retr_as_stream(remote_path)
        .await
        .map_err(|e| StacyError::Protocol(format!("FTP RETR failed: {e}")))?;

    progress.set_connections(1);
    let limiter = progress.dl_limiter();
    if options.max_download_limit > 0 && limiter.bytes_per_sec() == 0 {
        limiter.set_rate(options.max_download_limit);
    }
    let mut buf = vec![0u8; 64 * 1024];

    loop {
        if progress.is_cancelled() {
            progress.set_connections(0);
            return Err(StacyError::Cancelled);
        }
        let n = data_stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        limiter.acquire(n).await;
        file.write_all(&buf[..n]).await?;
        progress.add_completed_bytes(n as u64);
    }

    file.flush().await?;
    data_stream
        .finish()
        .await
        .map_err(|e| StacyError::Protocol(format!("FTP finalize failed: {e}")))?;
    progress.set_connections(0);
    Ok(())
}

async fn read_range_from_stream<T: TokioTlsStream + Send>(
    ftp: &mut ImplAsyncFtpStream<T>,
    user: &str,
    pass: &str,
    remote_path: &str,
    start: u64,
    len: u64,
) -> Result<Vec<u8>> {
    ftp.login(user, pass)
        .await
        .map_err(|e| StacyError::Auth(format!("FTP login failed: {e}")))?;
    ftp.transfer_type(FileType::Binary)
        .await
        .map_err(|e| StacyError::Protocol(format!("FTP TYPE I failed: {e}")))?;
    if start > 0 {
        ftp.resume_transfer(start as usize)
            .await
            .map_err(|e| StacyError::Protocol(format!("FTP REST failed: {e}")))?;
    }
    let mut data_stream = ftp
        .retr_as_stream(remote_path)
        .await
        .map_err(|e| StacyError::Protocol(format!("FTP RETR failed: {e}")))?;

    let mut out = Vec::with_capacity(len as usize);
    let mut buf = vec![0u8; 32 * 1024];
    while (out.len() as u64) < len {
        let need = ((len as usize) - out.len()).min(buf.len());
        let n = data_stream.read(&mut buf[..need]).await?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    drop(data_stream);
    if out.len() as u64 != len {
        return Err(StacyError::Protocol(format!(
            "Short FTP range read: expected {len}, got {}",
            out.len()
        )));
    }
    Ok(out)
}

fn resolve_credentials(url: &Url, options: &TransferOptions) -> (String, String) {
    if !url.username().is_empty() {
        return (
            url.username().to_string(),
            url.password().unwrap_or("").to_string(),
        );
    }
    if options.use_netrc
        && let Some(host) = url.host_str()
    {
        let found = if let Some(ref p) = options.netrc_path {
            lookup_netrc_file(p, host)
        } else {
            lookup_default_netrc(host)
        };
        if let Some(creds) = found {
            return creds;
        }
    }
    ("anonymous".to_string(), "stacy@localhost".to_string())
}
