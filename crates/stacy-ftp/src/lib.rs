#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rustls_platform_verifier::ConfigVerifierExt;
use stacy_core::{
    ProgressHandle, RateLimiter, Result, StacyError, TransferOptions, filename_from_url,
    lookup_default_netrc, lookup_netrc_file, sanitize_filename,
};
use suppaftp::tokio::{
    AsyncFtpStream, AsyncRustlsConnector, AsyncRustlsFtpStream, ImplAsyncFtpStream, TokioTlsStream,
};
use suppaftp::types::{FileType, Mode};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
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
        return Err(StacyError::Protocol("FTP URL missing file path".to_string()));
    }

    let filename = if let Some(ref custom) = options.out {
        sanitize_filename(custom)?
    } else {
        filename_from_url(url)
    };
    std::fs::create_dir_all(&options.dir)?;
    let out_path = options.dir.join(&filename);
    progress.set_files(vec![out_path.to_string_lossy().to_string()]);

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

    if scheme == "ftps" {
        let tls_config = rustls::ClientConfig::with_platform_verifier()
            .map_err(|e| StacyError::Config(format!("FTPS TLS init failed: {e}")))?;
        let connector =
            AsyncRustlsConnector::from(tokio_rustls::TlsConnector::from(Arc::new(tls_config)));
        let mut ftp = if options.ftps_implicit || port == 990 {
            let tcp = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr_sock))
                .await
                .map_err(|_| StacyError::Protocol("FTPS connect timed out".to_string()))??;
            AsyncRustlsFtpStream::connect_secure_implicit_with_stream(tcp, connector, host)
                .await
                .map_err(|e| StacyError::Protocol(format!("FTPS implicit connect failed: {e}")))?
        } else {
            let plain = AsyncRustlsFtpStream::connect_timeout(addr_sock, timeout)
                .await
                .map_err(|e| StacyError::Protocol(format!("FTPS connect failed: {e}")))?;
            plain
                .into_secure(connector, host)
                .await
                .map_err(|e| StacyError::Protocol(format!("FTPS AUTH TLS failed: {e}")))?
        };
        ftp.set_mode(if options.ftp_pasv {
            Mode::Passive
        } else {
            Mode::Active
        });
        transfer_with_stream(&mut ftp, &user, &pass, remote_path, &out_path, options, progress)
            .await?;
        let _ = ftp.quit().await;
    } else {
        let mut ftp = AsyncFtpStream::connect_timeout(addr_sock, timeout)
            .await
            .map_err(|e| StacyError::Protocol(format!("FTP connect failed: {e}")))?;
        ftp.set_mode(if options.ftp_pasv {
            Mode::Passive
        } else {
            Mode::Active
        });
        transfer_with_stream(&mut ftp, &user, &pass, remote_path, &out_path, options, progress)
            .await?;
        let _ = ftp.quit().await;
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
        let mut ftp = connect_ftps_stream(addr_sock, timeout, host, options.ftps_implicit || port == 990).await?;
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

async fn transfer_with_stream<T: TokioTlsStream + Send>(
    ftp: &mut ImplAsyncFtpStream<T>,
    user: &str,
    pass: &str,
    remote_path: &str,
    out_path: &PathBuf,
    options: &TransferOptions,
    progress: &ProgressHandle,
) -> Result<()> {
    ftp.login(user, pass)
        .await
        .map_err(|e| StacyError::Auth(format!("FTP login failed: {e}")))?;
    ftp.transfer_type(FileType::Binary)
        .await
        .map_err(|e| StacyError::Protocol(format!("FTP TYPE I failed: {e}")))?;

    if let Ok(total) = ftp.size(remote_path).await {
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
    let limiter = RateLimiter::new(options.max_download_limit);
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
