#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme};
use rustls_platform_verifier::ConfigVerifierExt;
use stacy_core::{
    DiskBackend, PieceLayout, PieceStore, ProgressHandle, RateLimiter, Result, StacyError,
    TransferOptions, filename_from_url, lookup_default_netrc, lookup_netrc_file, percent_decode,
    sanitize_filename,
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
    let decoded_path = percent_decode(url.path());
    let remote_path = decoded_path.trim_start_matches('/');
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
    tokio::fs::create_dir_all(&options.dir).await?;
    let out_path = options.dir.join(&filename);
    progress.set_files(vec![out_path.to_string_lossy().to_string()]);

    let control_path = PathBuf::from(format!("{}.stacy", out_path.display()));
    let part_path = PathBuf::from(format!("{}.part", out_path.display()));
    let has_raw_partial = out_path.exists() && !control_path.exists() && !options.allow_overwrite;
    if out_path.exists() && !options.allow_overwrite && !options.auto_continue {
        return Err(StacyError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("File already exists: {}", out_path.display()),
        )));
    }
    let stage_path =
        if has_raw_partial || (out_path.exists() && control_path.exists() && !part_path.exists()) {
            out_path.clone()
        } else {
            part_path.clone()
        };
    let stage_filename = stage_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| format!("{filename}.part"));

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
            options,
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
            transfer_with_stream(&mut ftp, remote_path, &stage_path, options, progress, sz).await?;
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
            transfer_with_stream(&mut ftp, remote_path, &stage_path, options, progress, sz).await?;
            let _ = ftp.quit().await;
            (sz, false)
        }
    };

    if rest_supported && let Some(total_length) = probe_size {
        segmented_ftp_download(
            url,
            &stage_filename,
            &out_path,
            total_length,
            options,
            progress,
        )
        .await?;
    }

    if let Some(ref cs) = options.checksum {
        cs.verify_file(&stage_path).await?;
    }

    if stage_path != out_path {
        tokio::fs::rename(&stage_path, &out_path).await?;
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
    let decoded_path = percent_decode(url.path());
    let remote_path = decoded_path.trim_start_matches('/');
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
            options,
        )
        .await?;
        ftp.set_mode(mode);
        let data = read_range_from_stream(&mut ftp, &user, &pass, remote_path, start, len, timeout)
            .await?;
        let _ = ftp.quit().await;
        Ok(data)
    } else {
        let mut ftp = AsyncFtpStream::connect_timeout(addr_sock, timeout)
            .await
            .map_err(|e| StacyError::Protocol(format!("FTP connect failed: {e}")))?;
        ftp.set_mode(mode);
        let data = read_range_from_stream(&mut ftp, &user, &pass, remote_path, start, len, timeout)
            .await?;
        let _ = ftp.quit().await;
        Ok(data)
    }
}

#[derive(Debug)]
struct NoCertVerifier;

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

fn build_ftps_tls_config(options: &TransferOptions) -> Result<rustls::ClientConfig> {
    if !options.check_certificate {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| StacyError::Config(format!("FTPS TLS config failed: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerifier));
        return if let Some(ref cert_path) = options.client_cert {
            let pem = std::fs::read(cert_path)?;
            let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&pem)
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| StacyError::Config(format!("Invalid FTPS client cert PEM: {e}")))?;
            let key = PrivateKeyDer::from_pem_slice(&pem)
                .map_err(|e| StacyError::Config(format!("Invalid FTPS client key PEM: {e}")))?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| StacyError::Config(format!("FTPS client auth config failed: {e}")))
        } else {
            Ok(builder.with_no_client_auth())
        };
    }

    if let Some(ref ca_path) = options.ca_certificate {
        let pem = std::fs::read(ca_path)?;
        let mut store = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(&pem) {
            let cert = cert.map_err(|e| StacyError::Config(format!("Invalid FTPS CA PEM: {e}")))?;
            store
                .add(cert)
                .map_err(|e| StacyError::Config(format!("Invalid FTPS CA cert: {e}")))?;
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| StacyError::Config(format!("FTPS TLS config failed: {e}")))?
            .with_root_certificates(store);
        return if let Some(ref cert_path) = options.client_cert {
            let cpem = std::fs::read(cert_path)?;
            let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cpem)
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| StacyError::Config(format!("Invalid FTPS client cert PEM: {e}")))?;
            let key = PrivateKeyDer::from_pem_slice(&cpem)
                .map_err(|e| StacyError::Config(format!("Invalid FTPS client key PEM: {e}")))?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| StacyError::Config(format!("FTPS client auth config failed: {e}")))
        } else {
            Ok(builder.with_no_client_auth())
        };
    }

    rustls::ClientConfig::with_platform_verifier()
        .map_err(|e| StacyError::Config(format!("FTPS TLS init failed: {e}")))
}

async fn connect_ftps_stream(
    addr_sock: std::net::SocketAddr,
    timeout: Duration,
    host: &str,
    implicit: bool,
    options: &TransferOptions,
) -> Result<AsyncRustlsFtpStream> {
    let tls_config = build_ftps_tls_config(options)?;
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
    stage_filename: &str,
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

    let layout = PieceLayout::single_file(PathBuf::from(stage_filename), total_length, chunk_size);
    let mut store = PieceStore::new(layout);
    let control_path = PathBuf::from(format!("{}.stacy", out_path.display()));
    let resumed = if options.auto_continue {
        store.load_state_async(&control_path).await.unwrap_or(false)
    } else {
        false
    };
    progress.set_total_length(total_length);
    progress.set_initial_completed_length(store.completed_bytes());

    let disk = DiskBackend::new_with_cache(
        &options.dir,
        store.layout().files.as_slice(),
        options.max_open_files,
        false,
        options.disk_cache_bytes,
    )?;
    let allow_part_overwrite = options.allow_overwrite || stage_filename.ends_with(".part");
    disk.prepare_async(options.allocation_mode, allow_part_overwrite, resumed)
        .await?;

    if store.is_complete() {
        PieceStore::remove_state_async(&control_path).await;
        return Ok(());
    }

    let num_pieces = store.num_pieces();
    let limiter = progress.dl_limiter();
    if options.max_download_limit > 0 && limiter.bytes_per_sec() == 0 {
        limiter.set_rate(options.max_download_limit);
    }
    let store = Arc::new(Mutex::new(store));
    let last_save = Arc::new(Mutex::new(Instant::now()));
    progress.set_connections(workers);

    let mut handles = Vec::with_capacity(workers);
    for worker_id in 0..workers {
        let start_piece = (worker_id * num_pieces) / workers;
        let end_piece = ((worker_id + 1) * num_pieces) / workers;
        let url = url.clone();
        let options = options.clone();
        let progress = progress.clone();
        let limiter = limiter.clone();
        let store = Arc::clone(&store);
        let disk = disk.clone();
        let control_path = control_path.clone();
        let last_save = Arc::clone(&last_save);

        handles.push(tokio::spawn(async move {
            run_ftp_worker(
                &url,
                start_piece,
                end_piece,
                &options,
                &progress,
                &limiter,
                &store,
                &disk,
                &control_path,
                &last_save,
            )
            .await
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

#[allow(clippy::too_many_arguments)]
async fn run_ftp_worker(
    url: &Url,
    start_piece: usize,
    end_piece: usize,
    options: &TransferOptions,
    progress: &ProgressHandle,
    limiter: &RateLimiter,
    store: &Arc<Mutex<PieceStore>>,
    disk: &DiskBackend,
    control_path: &Path,
    last_save: &Arc<Mutex<Instant>>,
) -> Result<()> {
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
    let decoded_path = percent_decode(url.path());
    let remote_path = decoded_path.trim_start_matches('/');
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

    // Claim our contiguous slice `[start_piece..end_piece)` first, then fall back to work stealing.
    let mut next_pref = start_piece;
    loop {
        if progress.is_cancelled() {
            return Err(StacyError::Cancelled);
        }
        let first_claim = {
            let mut guard = store.lock().await;
            let mut claimed = None;
            while next_pref < end_piece {
                let idx = next_pref;
                next_pref += 1;
                if guard.status(idx) == stacy_core::PieceStatus::Missing
                    && let Some((off, len)) = guard.layout().piece_range(idx)
                {
                    guard.mark_in_flight(idx);
                    claimed = Some((idx, off, len));
                    break;
                }
            }
            claimed.or_else(|| guard.claim_next_missing())
        };
        let Some(first_piece) = first_claim else {
            return Ok(());
        };

        let mut attempt = 0usize;
        let mut current = first_piece;
        loop {
            let res = if scheme == "ftps" {
                match connect_ftps_stream(
                    addr_sock,
                    timeout,
                    host,
                    options.ftps_implicit || port == 990,
                    options,
                )
                .await
                {
                    Ok(mut ftp) => {
                        ftp.set_mode(mode);
                        let r = stream_contiguous_ftp_pieces(
                            &mut ftp,
                            &user,
                            &pass,
                            remote_path,
                            &mut current,
                            &mut next_pref,
                            end_piece,
                            timeout,
                            progress,
                            limiter,
                            store,
                            disk,
                            control_path,
                            last_save,
                        )
                        .await;
                        let _ = ftp.quit().await;
                        r
                    }
                    Err(e) => Err(e),
                }
            } else {
                match AsyncFtpStream::connect_timeout(addr_sock, timeout).await {
                    Ok(mut ftp) => {
                        ftp.set_mode(mode);
                        let r = stream_contiguous_ftp_pieces(
                            &mut ftp,
                            &user,
                            &pass,
                            remote_path,
                            &mut current,
                            &mut next_pref,
                            end_piece,
                            timeout,
                            progress,
                            limiter,
                            store,
                            disk,
                            control_path,
                            last_save,
                        )
                        .await;
                        let _ = ftp.quit().await;
                        r
                    }
                    Err(e) => Err(StacyError::Protocol(format!("FTP connect failed: {e}"))),
                }
            };

            match res {
                Ok(()) => break,
                Err(StacyError::Cancelled) => {
                    store.lock().await.mark_missing(current.0);
                    return Err(StacyError::Cancelled);
                }
                Err(err) => {
                    attempt += 1;
                    if attempt > options.retries {
                        store.lock().await.mark_missing(current.0);
                        return Err(err);
                    }
                    let backoff_ms = (300 * attempt as u64).min(3000);
                    let mut cancel_rx = progress.cancel_receiver();
                    tokio::select! {
                        _ = cancel_rx.changed() => {
                            store.lock().await.mark_missing(current.0);
                            return Err(StacyError::Cancelled);
                        }
                        _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn stream_contiguous_ftp_pieces<T: TokioTlsStream + Send>(
    ftp: &mut ImplAsyncFtpStream<T>,
    user: &str,
    pass: &str,
    remote_path: &str,
    cur: &mut (usize, u64, u64),
    next_pref: &mut usize,
    end_piece: usize,
    timeout: Duration,
    progress: &ProgressHandle,
    limiter: &RateLimiter,
    store: &Arc<Mutex<PieceStore>>,
    disk: &DiskBackend,
    control_path: &Path,
    last_save: &Arc<Mutex<Instant>>,
) -> Result<()> {
    ftp.login(user, pass)
        .await
        .map_err(|e| StacyError::Auth(format!("FTP login failed: {e}")))?;
    ftp.transfer_type(FileType::Binary)
        .await
        .map_err(|e| StacyError::Protocol(format!("FTP TYPE I failed: {e}")))?;

    let (_, first_off, _) = *cur;
    if first_off > 0 {
        let rest_off = usize::try_from(first_off)
            .map_err(|_| StacyError::Protocol("FTP REST offset overflow".to_string()))?;
        ftp.resume_transfer(rest_off)
            .await
            .map_err(|e| StacyError::Protocol(format!("FTP REST failed: {e}")))?;
    }
    let mut data_stream = ftp
        .retr_as_stream(remote_path)
        .await
        .map_err(|e| StacyError::Protocol(format!("FTP RETR failed: {e}")))?;

    let mut cancel_rx = progress.cancel_receiver();
    let mut buf = vec![0u8; 64 * 1024];

    loop {
        let (idx, offset, len) = *cur;
        let mut piece_data = Vec::with_capacity(len as usize);
        while (piece_data.len() as u64) < len {
            let need = ((len as usize) - piece_data.len()).min(buf.len());
            let read_res = tokio::select! {
                _ = cancel_rx.changed() => {
                    store.lock().await.mark_missing(idx);
                    return Err(StacyError::Cancelled);
                }
                r = tokio::time::timeout(timeout, data_stream.read(&mut buf[..need])) => {
                    r.map_err(|_| StacyError::Protocol("FTP data read timed out".to_string()))?
                }
            };
            let n = read_res?;
            if n == 0 {
                break;
            }
            limiter.acquire(n).await;
            piece_data.extend_from_slice(&buf[..n]);
        }

        if piece_data.len() as u64 != len {
            store.lock().await.mark_missing(idx);
            return Err(StacyError::Protocol(format!(
                "Short FTP read on piece {idx}: expected {len}, got {}",
                piece_data.len()
            )));
        }

        disk.write_at_async(offset, piece_data).await?;

        let maybe_json = {
            let mut guard = store.lock().await;
            guard.mark_verified(idx);
            progress.add_completed_bytes(len);
            let mut ls = last_save.lock().await;
            if ls.elapsed() >= Duration::from_secs(2) {
                *ls = Instant::now();
                guard.encode_state().ok()
            } else {
                None
            }
        };
        if let Some(json) = maybe_json {
            let _ = PieceStore::write_state_async(control_path, json).await;
        }

        // Continue reading seamlessly from the same open data_stream if the next piece is contiguous.
        let expected_next_off = offset + len;
        let next_contiguous = {
            let mut guard = store.lock().await;
            let next_idx = idx + 1;
            if next_idx < end_piece
                && guard.status(next_idx) == stacy_core::PieceStatus::Missing
                && let Some((n_off, n_len)) = guard.layout().piece_range(next_idx)
                && n_off == expected_next_off
            {
                guard.mark_in_flight(next_idx);
                if *next_pref <= next_idx {
                    *next_pref = next_idx + 1;
                }
                Some((next_idx, n_off, n_len))
            } else {
                None
            }
        };
        match next_contiguous {
            Some(next_piece) => *cur = next_piece,
            None => break,
        }
    }

    drop(data_stream);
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
    let total_size = if let Some(total) = known_size {
        progress.set_total_length(total);
        Some(total)
    } else if let Ok(total) = ftp.size(remote_path).await {
        let t = total as u64;
        progress.set_total_length(t);
        Some(t)
    } else {
        None
    };
    let _ = ftp.mdtm(remote_path).await;

    let existing_len = if options.auto_continue && !options.allow_overwrite && out_path.exists() {
        tokio::fs::metadata(out_path).await?.len()
    } else {
        0
    };

    if let Some(total) = total_size
        && existing_len > 0
    {
        if existing_len == total {
            progress.set_initial_completed_length(total);
            return Ok(());
        }
        if existing_len > total {
            return Err(StacyError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!(
                    "Existing file is larger than remote target: {}",
                    out_path.display()
                ),
            )));
        }
    }

    let mut file = if existing_len > 0 {
        let rest_off = usize::try_from(existing_len)
            .map_err(|_| StacyError::Protocol("FTP REST offset overflow".to_string()))?;
        ftp.resume_transfer(rest_off)
            .await
            .map_err(|e| StacyError::Protocol(format!("FTP REST failed: {e}")))?;
        let mut f = tokio::fs::OpenOptions::new()
            .write(true)
            .open(out_path)
            .await?;
        f.seek(std::io::SeekFrom::Start(existing_len)).await?;
        progress.set_initial_completed_length(existing_len);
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
    let timeout = Duration::from_secs(options.timeout_secs.max(1));
    let mut cancel_rx = progress.cancel_receiver();
    let mut buf = vec![0u8; 64 * 1024];

    loop {
        if progress.is_cancelled() {
            progress.set_connections(0);
            return Err(StacyError::Cancelled);
        }
        let read_res = tokio::select! {
            _ = cancel_rx.changed() => {
                progress.set_connections(0);
                return Err(StacyError::Cancelled);
            }
            r = tokio::time::timeout(timeout, data_stream.read(&mut buf)) => {
                r.map_err(|_| {
                    progress.set_connections(0);
                    StacyError::Protocol("FTP data read timed out".to_string())
                })?
            }
        };
        let n = read_res?;
        if n == 0 {
            break;
        }
        limiter.acquire(n).await;
        file.write_all(&buf[..n]).await?;
        progress.add_completed_bytes(n as u64);
    }

    file.flush().await?;
    file.sync_data().await?;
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
    timeout: Duration,
) -> Result<Vec<u8>> {
    ftp.login(user, pass)
        .await
        .map_err(|e| StacyError::Auth(format!("FTP login failed: {e}")))?;
    ftp.transfer_type(FileType::Binary)
        .await
        .map_err(|e| StacyError::Protocol(format!("FTP TYPE I failed: {e}")))?;
    if start > 0 {
        let rest_off = usize::try_from(start)
            .map_err(|_| StacyError::Protocol("FTP REST offset overflow".to_string()))?;
        ftp.resume_transfer(rest_off)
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
        let n = tokio::time::timeout(timeout, data_stream.read(&mut buf[..need]))
            .await
            .map_err(|_| StacyError::Protocol("FTP range read timed out".to_string()))??;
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
            percent_decode(url.username()),
            percent_decode(url.password().unwrap_or("")),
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
