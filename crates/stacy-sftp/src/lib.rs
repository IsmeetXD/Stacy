#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use russh::client::{self, AuthResult};
use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::AgentClient;
use russh::keys::known_hosts::check_known_hosts_path;
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate, load_secret_key};
use russh::{MethodKind, MethodSet};
use russh_sftp::client::{Config as SftpConfig, SftpSession};
use stacy_core::{
    DiskBackend, PieceLayout, PieceStatus, PieceStore, ProgressHandle, RateLimiter, Result,
    StacyError, TransferOptions, filename_from_url, home_dir, lookup_default_netrc,
    lookup_netrc_file, parse_netrc, percent_decode, sanitize_filename,
};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::{Mutex, watch};
use url::Url;

const MAX_SFTP_RANGE_BYTES: usize = 128 * 1024 * 1024;
const SFTP_READ_BUF_BYTES: usize = 64 * 1024;

#[derive(Debug)]
struct SshHandlerError(StacyError);

impl std::fmt::Display for SshHandlerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<russh::Error> for SshHandlerError {
    fn from(err: russh::Error) -> Self {
        Self(StacyError::Protocol(format!("SSH error: {err}")))
    }
}

impl From<SshHandlerError> for StacyError {
    fn from(err: SshHandlerError) -> Self {
        err.0
    }
}

struct SshClientHandler {
    host: String,
    port: u16,
    strict_host_key: bool,
}

fn known_hosts_candidates() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(home) = home_dir() {
        paths.push(home.join(".ssh").join("known_hosts"));
    }
    #[cfg(unix)]
    {
        paths.push(PathBuf::from("/etc/ssh/ssh_known_hosts"));
    }
    paths
}

fn verify_known_hosts_in_paths(
    host: &str,
    port: u16,
    pubkey: &russh::keys::PublicKey,
    paths: &[PathBuf],
) -> Result<bool> {
    for path in paths {
        if !path.exists() {
            continue;
        }
        match check_known_hosts_path(host, port, pubkey, path) {
            Ok(true) => return Ok(true),
            Ok(false) => continue,
            Err(russh::keys::Error::KeyChanged { line }) => {
                tracing::error!(
                    "SSH HOST KEY CHANGED for {}:{} ({} line {}); refusing connection",
                    host,
                    port,
                    path.display(),
                    line
                );
                return Err(StacyError::Auth(format!(
                    "SSH host key changed for {}:{} ({} line {line}); refusing connection",
                    host,
                    port,
                    path.display()
                )));
            }
            Err(e) => {
                return Err(StacyError::Auth(format!(
                    "SSH known_hosts verification failed for {}:{} ({}): {e}",
                    host,
                    port,
                    path.display()
                )));
            }
        }
    }
    tracing::warn!(
        "SSH host {}:{} not found in known_hosts (strict host key enabled; pass --no-ssh-strict-host-key to bypass)",
        host,
        port
    );
    Ok(false)
}

impl client::Handler for SshClientHandler {
    type Error = SshHandlerError;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        if !self.strict_host_key {
            return Ok(true);
        }
        let pubkey_owned;
        let pubkey = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key,
            PublicKeyOrCertificate::Certificate(c) => {
                pubkey_owned = russh::keys::PublicKey::from(c.public_key().clone());
                &pubkey_owned
            }
        };
        let candidates = known_hosts_candidates();
        verify_known_hosts_in_paths(&self.host, self.port, pubkey, &candidates)
            .map_err(SshHandlerError)
    }
}

pub async fn download_sftp(
    url: &Url,
    options: &TransferOptions,
    progress: &ProgressHandle,
) -> Result<PathBuf> {
    if !url.scheme().eq_ignore_ascii_case("sftp") {
        return Err(StacyError::Protocol(format!(
            "Unsupported SFTP scheme: {}",
            url.scheme()
        )));
    }
    let remote_path_decoded = percent_decode(url.path());
    let remote_path = remote_path_decoded.as_str();
    if remote_path.is_empty() || remote_path == "/" {
        return Err(StacyError::Protocol(
            "SFTP URL missing file path".to_string(),
        ));
    }
    if progress.is_cancelled() {
        return Err(StacyError::Cancelled);
    }

    let filename = if let Some(ref custom) = options.out {
        sanitize_filename(custom)?
    } else {
        filename_from_url(url)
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

    let io_timeout = Duration::from_secs(options.timeout_secs.max(1));
    let mut cancel_rx = progress.cancel_receiver();

    let session = Arc::new(
        run_cancellable_timeout(
            io_timeout,
            &mut cancel_rx,
            "SFTP connect/auth",
            connect_and_auth(url, options, io_timeout),
        )
        .await?,
    );
    let sftp = run_cancellable_timeout(
        io_timeout,
        &mut cancel_rx,
        "SFTP session init",
        open_sftp_session(&session, io_timeout),
    )
    .await?;

    let meta = run_cancellable_timeout(io_timeout, &mut cancel_rx, "SFTP stat", async {
        sftp.metadata(remote_path)
            .await
            .map_err(|e| StacyError::Protocol(format!("SFTP stat failed for {remote_path}: {e}")))
    })
    .await?;

    if meta.is_dir() {
        let _ = sftp.close().await;
        return Err(StacyError::Protocol(format!(
            "Remote SFTP path is a directory: {remote_path}"
        )));
    }

    let limiter = progress.dl_limiter();
    if options.max_download_limit > 0 && limiter.bytes_per_sec() == 0 {
        limiter.set_rate(options.max_download_limit);
    }

    match meta.size {
        None => {
            stream_unsized_sftp(
                &sftp,
                remote_path,
                &stage_path,
                options,
                progress,
                &limiter,
                io_timeout,
            )
            .await?;
            let _ = sftp.close().await;
        }
        Some(0) => {
            progress.set_total_length(0);
            tokio::fs::File::create(&stage_path).await?;
            let _ = sftp.close().await;
            PieceStore::remove_state_async(&control_path).await;
        }
        Some(total_length) => {
            progress.set_total_length(total_length);
            transfer_sized_sftp(
                session,
                sftp,
                remote_path,
                &stage_filename,
                &control_path,
                total_length,
                options,
                progress,
                &limiter,
                io_timeout,
            )
            .await?;
        }
    }

    if let Some(ref cs) = options.checksum {
        cs.verify_file(&stage_path).await?;
    }
    finalize_stage_file(&stage_path, &out_path, options.allow_overwrite).await?;
    Ok(out_path)
}

#[allow(clippy::too_many_arguments)]
async fn stream_unsized_sftp(
    sftp: &SftpSession,
    remote_path: &str,
    stage_path: &Path,
    options: &TransferOptions,
    progress: &ProgressHandle,
    limiter: &RateLimiter,
    io_timeout: Duration,
) -> Result<()> {
    let mut cancel_rx = progress.cancel_receiver();
    let mut remote_file = run_cancellable_timeout(io_timeout, &mut cancel_rx, "SFTP open", async {
        sftp.open(remote_path)
            .await
            .map_err(|e| StacyError::Protocol(format!("SFTP open failed for {remote_path}: {e}")))
    })
    .await?;

    let file = tokio::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(stage_path)
        .await?;
    let mut writer = tokio::io::BufWriter::with_capacity(256 * 1024, file);
    let mut buf = vec![0u8; SFTP_READ_BUF_BYTES];
    let mut received = 0u64;
    progress.set_connections(1);

    let res: Result<()> = loop {
        if progress.is_cancelled() {
            break Err(StacyError::Cancelled);
        }
        let read_res = tokio::select! {
            _ = cancel_rx.changed() => break Err(StacyError::Cancelled),
            r = tokio::time::timeout(io_timeout, remote_file.read(&mut buf)) => {
                match r {
                    Ok(inner) => inner.map_err(StacyError::from),
                    Err(_) => Err(StacyError::Protocol("SFTP read timed out".to_string())),
                }
            }
        };
        let n = match read_res {
            Ok(0) => break Ok(()),
            Ok(n) => n,
            Err(e) => break Err(e),
        };
        limiter.acquire(n).await;
        if let Err(e) = writer.write_all(&buf[..n]).await {
            break Err(e.into());
        }
        received = received.saturating_add(n as u64);
        progress.add_completed_bytes(n as u64);
        let _ = options;
    };

    progress.set_connections(0);
    res?;
    writer.flush().await?;
    writer.into_inner().sync_data().await?;
    progress.set_total_length(received);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn transfer_sized_sftp(
    session: Arc<client::Handle<SshClientHandler>>,
    initial_sftp: SftpSession,
    remote_path: &str,
    stage_filename: &str,
    control_path: &Path,
    total_length: u64,
    options: &TransferOptions,
    progress: &ProgressHandle,
    limiter: &RateLimiter,
    io_timeout: Duration,
) -> Result<()> {
    let workers = if total_length >= options.min_split_size && options.split > 1 {
        options
            .split
            .min(options.max_connection_per_server.max(1))
            .clamp(1, 8)
    } else {
        1
    };
    let chunk_size = if workers > 1 {
        (total_length / (workers as u64 * 4))
            .clamp(256 * 1024, 2 * 1024 * 1024)
            .min(total_length)
            .max(1)
    } else {
        512 * 1024
    };
    let layout = PieceLayout::single_file(PathBuf::from(stage_filename), total_length, chunk_size);
    let mut store = PieceStore::new(layout);
    let resumed = if options.auto_continue {
        store.load_state_async(control_path).await.unwrap_or(false)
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
    let allow_part_overwrite = options.allow_overwrite || stage_filename.ends_with(".part");
    disk.prepare_async(options.allocation_mode, allow_part_overwrite, resumed)
        .await?;

    if store.is_complete() {
        let _ = initial_sftp.close().await;
        PieceStore::remove_state_async(control_path).await;
        return Ok(());
    }

    let num_pieces = store.num_pieces();
    let effective_workers = workers.min(num_pieces).max(1);
    let store_arc = Arc::new(Mutex::new(store));
    let last_save = Arc::new(Mutex::new(Instant::now()));
    let (abort_tx, _) = watch::channel(false);
    let active_conns = Arc::new(AtomicUsize::new(effective_workers));
    progress.set_connections(effective_workers);

    let mut initial_sftp_opt = Some(initial_sftp);
    let mut handles = Vec::with_capacity(effective_workers);
    for worker_id in 0..effective_workers {
        let start_piece = (worker_id * num_pieces) / effective_workers;
        let end_piece = ((worker_id + 1) * num_pieces) / effective_workers;
        let preopened_sftp = initial_sftp_opt.take();
        let session = Arc::clone(&session);
        let remote_path = remote_path.to_string();
        let store_arc = Arc::clone(&store_arc);
        let disk = disk.clone();
        let limiter = limiter.clone();
        let progress = progress.clone();
        let control_path = control_path.to_path_buf();
        let last_save = Arc::clone(&last_save);
        let max_retries = options.retries;
        let abort_tx_c = abort_tx.clone();
        let abort_rx = abort_tx.subscribe();
        let active_conns = Arc::clone(&active_conns);

        handles.push(tokio::spawn(async move {
            run_sftp_worker(SftpWorkerArgs {
                worker_id,
                start_piece,
                end_piece,
                preopened_sftp,
                session,
                remote_path,
                store_arc,
                disk,
                limiter,
                progress,
                control_path,
                last_save,
                max_retries,
                io_timeout,
                abort_tx: abort_tx_c,
                abort_rx,
                active_conns,
            })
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
                    let _ = abort_tx.send(true);
                }
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(StacyError::Io(std::io::Error::other(e)));
                    let _ = abort_tx.send(true);
                }
            }
        }
    }

    progress.set_connections(0);
    let flush_res = disk.flush_async().await;

    let (err_or_done, maybe_json) = {
        let guard = store_arc.lock().await;
        if let Some(err) = first_err {
            (Err(err), guard.encode_state().ok())
        } else if let Err(err) = flush_res {
            (Err(err), guard.encode_state().ok())
        } else if guard.is_complete() {
            (Ok(true), None)
        } else {
            (Ok(false), guard.encode_state().ok())
        }
    };
    if let Some(json) = maybe_json {
        let _ = PieceStore::write_state_async(control_path, json).await;
    }

    match err_or_done {
        Err(e) => Err(e),
        Ok(true) => {
            PieceStore::remove_state_async(control_path).await;
            Ok(())
        }
        Ok(false) => Err(StacyError::Protocol(
            "SFTP transfer ended with incomplete pieces".to_string(),
        )),
    }
}

struct SftpWorkerArgs {
    worker_id: usize,
    start_piece: usize,
    end_piece: usize,
    preopened_sftp: Option<SftpSession>,
    session: Arc<client::Handle<SshClientHandler>>,
    remote_path: String,
    store_arc: Arc<Mutex<PieceStore>>,
    disk: DiskBackend,
    limiter: RateLimiter,
    progress: ProgressHandle,
    control_path: PathBuf,
    last_save: Arc<Mutex<Instant>>,
    max_retries: usize,
    io_timeout: Duration,
    abort_tx: watch::Sender<bool>,
    abort_rx: watch::Receiver<bool>,
    active_conns: Arc<AtomicUsize>,
}

async fn run_sftp_worker(mut args: SftpWorkerArgs) -> Result<()> {
    let mut cancel_rx = args.progress.cancel_receiver();

    let mut worker_sftp = match args.preopened_sftp.take() {
        Some(s) => s,
        None => match run_cancellable_timeout(
            args.io_timeout,
            &mut cancel_rx,
            "SFTP worker session init",
            open_sftp_session(&args.session, args.io_timeout),
        )
        .await
        {
            Ok(s) => s,
            Err(StacyError::Cancelled) => return Err(StacyError::Cancelled),
            Err(e) => {
                // Worker 0 always owns the initial SFTP session, so secondary workers can
                // degrade gracefully if the SSH server caps MaxSessions below `workers`.
                if args.worker_id > 0 {
                    let prev = args.active_conns.fetch_sub(1, Ordering::Relaxed);
                    args.progress.set_connections(prev.saturating_sub(1));
                    tracing::warn!(
                        "SFTP secondary channel #{} unavailable ({e}); continuing with fewer connections",
                        args.worker_id
                    );
                    return Ok(());
                }
                return Err(e);
            }
        },
    };

    let mut remote_file = match run_cancellable_timeout(
        args.io_timeout,
        &mut cancel_rx,
        "SFTP open",
        async {
            worker_sftp
                .open(&args.remote_path)
                .await
                .map_err(|e| StacyError::Protocol(format!("SFTP open failed: {e}")))
        },
    )
    .await
    {
        Ok(f) => Some(f),
        Err(StacyError::Cancelled) => return Err(StacyError::Cancelled),
        Err(e) => {
            if args.worker_id > 0 {
                let prev = args.active_conns.fetch_sub(1, Ordering::Relaxed);
                args.progress.set_connections(prev.saturating_sub(1));
                let _ = worker_sftp.close().await;
                tracing::warn!(
                    "SFTP secondary file open #{} failed ({e}); continuing with fewer connections",
                    args.worker_id
                );
                return Ok(());
            }
            return Err(e);
        }
    };

    let mut current_pos: Option<u64> = Some(0);
    let mut next_pref = args.start_piece;
    let mut read_buf = vec![0u8; SFTP_READ_BUF_BYTES];

    loop {
        if args.progress.is_cancelled() {
            let _ = worker_sftp.close().await;
            return Err(StacyError::Cancelled);
        }
        if *args.abort_rx.borrow() {
            let _ = worker_sftp.close().await;
            return Ok(());
        }

        let next = {
            let mut g = args.store_arc.lock().await;
            let mut claimed = None;
            while next_pref < args.end_piece {
                let idx = next_pref;
                next_pref += 1;
                if g.status(idx) == PieceStatus::Missing
                    && let Some((off, len)) = g.layout().piece_range(idx)
                {
                    g.mark_in_flight(idx);
                    claimed = Some((idx, off, len));
                    break;
                }
            }
            claimed.or_else(|| g.claim_next_missing())
        };

        let Some((idx, offset, len)) = next else {
            drop(remote_file);
            let _ = worker_sftp.close().await;
            return Ok(());
        };

        let len_usize = match usize::try_from(len) {
            Ok(n) if n <= MAX_SFTP_RANGE_BYTES => n,
            _ => {
                args.store_arc.lock().await.mark_missing(idx);
                let _ = args.abort_tx.send(true);
                return Err(StacyError::Protocol(format!(
                    "SFTP piece {idx} length ({len} bytes) exceeds safe bound"
                )));
            }
        };

        let mut piece_res: Result<Vec<u8>> = Err(StacyError::Protocol(
            "SFTP worker did not execute".to_string(),
        ));

        for attempt in 0..=args.max_retries {
            if remote_file.is_none() {
                let reopened_file = match worker_sftp.open(&args.remote_path).await {
                    Ok(f) => Ok(f),
                    Err(_) => {
                        let _ = worker_sftp.close().await;
                        match open_sftp_session(&args.session, args.io_timeout).await {
                            Ok(new_sftp) => {
                                worker_sftp = new_sftp;
                                worker_sftp.open(&args.remote_path).await.map_err(|e| {
                                    StacyError::Protocol(format!("SFTP reopen failed: {e}"))
                                })
                            }
                            Err(e) => Err(e),
                        }
                    }
                };
                match reopened_file {
                    Ok(f) => {
                        remote_file = Some(f);
                        current_pos = Some(0);
                    }
                    Err(e) => {
                        piece_res = Err(e);
                        if attempt >= args.max_retries {
                            break;
                        }
                        if wait_retry_backoff(attempt, &mut cancel_rx, &mut args.abort_rx)
                            .await
                            .is_err()
                        {
                            args.store_arc.lock().await.mark_missing(idx);
                            return if args.progress.is_cancelled() {
                                Err(StacyError::Cancelled)
                            } else {
                                Ok(())
                            };
                        }
                        continue;
                    }
                }
            }

            let file = remote_file.as_mut().expect("opened above");
            let read_fut = read_sftp_piece(
                file,
                &mut current_pos,
                offset,
                len_usize,
                &mut read_buf,
                Some(&args.limiter),
            );
            piece_res = tokio::select! {
                _ = cancel_rx.changed() => {
                    args.store_arc.lock().await.mark_missing(idx);
                    return Err(StacyError::Cancelled);
                }
                _ = args.abort_rx.changed() => {
                    args.store_arc.lock().await.mark_missing(idx);
                    return Ok(());
                }
                r = tokio::time::timeout(args.io_timeout, read_fut) => {
                    r.unwrap_or_else(|_| Err(StacyError::Protocol("SFTP read timed out".to_string())))
                }
            };

            if piece_res.is_ok() {
                break;
            }
            // Drop broken handle so the next retry reopens cleanly.
            remote_file = None;
            current_pos = None;

            if attempt >= args.max_retries {
                break;
            }
            if wait_retry_backoff(attempt, &mut cancel_rx, &mut args.abort_rx)
                .await
                .is_err()
            {
                args.store_arc.lock().await.mark_missing(idx);
                return if args.progress.is_cancelled() {
                    Err(StacyError::Cancelled)
                } else {
                    Ok(())
                };
            }
        }

        let buf = match piece_res {
            Ok(b) => b,
            Err(e) => {
                args.store_arc.lock().await.mark_missing(idx);
                let _ = args.abort_tx.send(true);
                return Err(e);
            }
        };

        if let Err(e) = args.disk.write_at_async(offset, buf).await {
            args.store_arc.lock().await.mark_missing(idx);
            let _ = args.abort_tx.send(true);
            return Err(e);
        }

        let maybe_json = {
            let mut g = args.store_arc.lock().await;
            g.mark_verified(idx);
            args.progress.add_completed_bytes(len);
            let mut ls = args.last_save.lock().await;
            if ls.elapsed() >= Duration::from_secs(2) {
                *ls = Instant::now();
                g.encode_state().ok()
            } else {
                None
            }
        };
        if let Some(json) = maybe_json {
            let _ = PieceStore::write_state_async(&args.control_path, json).await;
        }
    }
}

async fn read_sftp_piece(
    file: &mut russh_sftp::client::fs::File,
    current_pos: &mut Option<u64>,
    offset: u64,
    len: usize,
    scratch: &mut [u8],
    limiter: Option<&RateLimiter>,
) -> Result<Vec<u8>> {
    // Only seek when non-contiguous so russh-sftp preserves its 16-packet read-ahead pipeline.
    if *current_pos != Some(offset) {
        file.seek(std::io::SeekFrom::Start(offset)).await?;
        *current_pos = Some(offset);
    }

    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        let want = (len - out.len()).min(scratch.len());
        let n = file.read(&mut scratch[..want]).await?;
        if n == 0 {
            *current_pos = None;
            return Err(StacyError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("Unexpected EOF reading SFTP piece at offset {offset}"),
            )));
        }
        *current_pos = current_pos.and_then(|p| p.checked_add(n as u64));
        if let Some(lim) = limiter {
            lim.acquire(n).await;
        }
        out.extend_from_slice(&scratch[..n]);
    }
    Ok(out)
}

async fn wait_retry_backoff(
    attempt: usize,
    cancel_rx: &mut watch::Receiver<bool>,
    abort_rx: &mut watch::Receiver<bool>,
) -> std::result::Result<(), ()> {
    let backoff = Duration::from_millis((300 * (attempt + 1) as u64).min(3000));
    tokio::select! {
        _ = cancel_rx.changed() => Err(()),
        _ = abort_rx.changed() => Err(()),
        _ = tokio::time::sleep(backoff) => Ok(()),
    }
}

pub async fn download_sftp_range(
    url: &Url,
    start: u64,
    len: u64,
    options: &TransferOptions,
) -> Result<Vec<u8>> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let len_usize = usize::try_from(len)
        .ok()
        .filter(|&n| n <= MAX_SFTP_RANGE_BYTES)
        .ok_or_else(|| {
            StacyError::Protocol(format!(
                "SFTP range length ({len} bytes) exceeds limit ({MAX_SFTP_RANGE_BYTES} bytes)"
            ))
        })?;

    let remote_path_decoded = percent_decode(url.path());
    let remote_path = remote_path_decoded.as_str();
    let timeout = Duration::from_secs(options.timeout_secs.max(1));

    let session = tokio::time::timeout(timeout, connect_and_auth(url, options, timeout))
        .await
        .map_err(|_| StacyError::Protocol("SFTP connect/auth timed out".to_string()))??;
    let sftp = tokio::time::timeout(timeout, open_sftp_session(&session, timeout))
        .await
        .map_err(|_| StacyError::Protocol("SFTP session init timed out".to_string()))??;
    let mut remote_file = tokio::time::timeout(timeout, sftp.open(remote_path))
        .await
        .map_err(|_| StacyError::Protocol("SFTP open timed out".to_string()))?
        .map_err(|e| StacyError::Protocol(format!("SFTP open failed for {remote_path}: {e}")))?;

    let mut pos = Some(0);
    let mut scratch = vec![0u8; SFTP_READ_BUF_BYTES];
    let data = tokio::time::timeout(
        timeout,
        read_sftp_piece(
            &mut remote_file,
            &mut pos,
            start,
            len_usize,
            &mut scratch,
            None,
        ),
    )
    .await
    .map_err(|_| StacyError::Protocol("SFTP range read timed out".to_string()))??;
    let _ = sftp.close().await;
    Ok(data)
}

async fn open_sftp_session(
    session: &client::Handle<SshClientHandler>,
    io_timeout: Duration,
) -> Result<SftpSession> {
    let channel = session
        .channel_open_session()
        .await
        .map_err(|e| StacyError::Protocol(format!("SSH channel open failed: {e}")))?;
    channel
        .request_subsystem(true, "sftp")
        .await
        .map_err(|e| StacyError::Protocol(format!("SFTP subsystem request failed: {e}")))?;
    let cfg = SftpConfig {
        request_timeout_secs: io_timeout.as_secs().max(1),
        ..Default::default()
    };
    SftpSession::new_with_config(channel.into_stream(), cfg)
        .await
        .map_err(|e| StacyError::Protocol(format!("SFTP session init failed: {e}")))
}

async fn run_cancellable_timeout<T, F>(
    timeout: Duration,
    cancel_rx: &mut watch::Receiver<bool>,
    phase: &str,
    fut: F,
) -> Result<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    tokio::select! {
        _ = cancel_rx.changed() => Err(StacyError::Cancelled),
        res = tokio::time::timeout(timeout, fut) => {
            res.map_err(|_| StacyError::Protocol(format!("{phase} timed out")))?
        }
    }
}

async fn finalize_stage_file(
    stage_path: &Path,
    out_path: &Path,
    allow_overwrite: bool,
) -> Result<()> {
    if stage_path == out_path {
        return Ok(());
    }
    if let Err(err) = tokio::fs::rename(stage_path, out_path).await {
        if allow_overwrite && out_path.exists() {
            tokio::fs::remove_file(out_path).await?;
            tokio::fs::rename(stage_path, out_path).await?;
            return Ok(());
        }
        return Err(err.into());
    }
    Ok(())
}

async fn connect_and_auth(
    url: &Url,
    options: &TransferOptions,
    io_timeout: Duration,
) -> Result<client::Handle<SshClientHandler>> {
    let host = url
        .host_str()
        .ok_or_else(|| StacyError::Protocol("SFTP URL missing host".to_string()))?
        .to_string();
    let port = url.port().unwrap_or(22);

    let (user, pass) = resolve_ssh_credentials(url, options, &host);
    let config = Arc::new(client::Config {
        inactivity_timeout: Some(io_timeout.max(Duration::from_secs(30))),
        keepalive_interval: Some(Duration::from_secs(15)),
        keepalive_max: 3,
        window_size: 4 * 1024 * 1024,
        nodelay: true,
        ..Default::default()
    });
    let handler = SshClientHandler {
        host: host.clone(),
        port,
        strict_host_key: options.ssh_strict_host_key,
    };

    let mut session = client::connect(config, (host.as_str(), port), handler)
        .await
        .map_err(|e| StacyError::Protocol(format!("SSH connection failed: {e}")))?;

    let mut allowed_methods = MethodSet::client_supported();

    // 1. Explicit key path
    if let Some(ref key_path) = options.ssh_key {
        if !key_path.exists() {
            return Err(StacyError::Config(format!(
                "SSH key file not found: {}",
                key_path.display()
            )));
        }
        match try_key_auth(&mut session, &user, key_path, true).await? {
            AuthResult::Success => return Ok(session),
            AuthResult::Failure {
                remaining_methods, ..
            } => allowed_methods = remaining_methods,
        }
    }

    // 2. Default user SSH keys
    if allowed_methods.contains(&MethodKind::PublicKey)
        && let Some(home) = home_dir()
    {
        for candidate in ["id_ed25519", "id_ecdsa", "id_rsa"] {
            let path = home.join(".ssh").join(candidate);
            if path.exists() {
                match try_key_auth(&mut session, &user, &path, false).await? {
                    AuthResult::Success => return Ok(session),
                    AuthResult::Failure {
                        remaining_methods, ..
                    } => {
                        allowed_methods = remaining_methods;
                        if !allowed_methods.contains(&MethodKind::PublicKey) {
                            break;
                        }
                    }
                }
            }
        }
    }

    // 3. SSH agent
    if allowed_methods.contains(&MethodKind::PublicKey)
        && let Some(rest) = try_agent_auth(&mut session, &user).await
    {
        match rest {
            AuthResult::Success => return Ok(session),
            AuthResult::Failure {
                remaining_methods, ..
            } => allowed_methods = remaining_methods,
        }
    }

    // 4. Password auth (URL or .netrc)
    if allowed_methods.contains(&MethodKind::Password)
        && let Some(password) = pass
    {
        let res = session
            .authenticate_password(&user, password)
            .await
            .map_err(|e| StacyError::Auth(format!("SSH password auth failed: {e}")))?;
        if res.success() {
            return Ok(session);
        }
    }

    Err(StacyError::Auth(format!(
        "All SSH authentication methods failed for {user}@{host}:{port}"
    )))
}

#[cfg(unix)]
async fn try_agent_auth(
    session: &mut client::Handle<SshClientHandler>,
    user: &str,
) -> Option<AuthResult> {
    let mut agent = AgentClient::connect_env().await.ok()?;
    try_agent_identities(session, user, &mut agent).await
}

#[cfg(windows)]
async fn try_agent_auth(
    session: &mut client::Handle<SshClientHandler>,
    user: &str,
) -> Option<AuthResult> {
    if let Ok(mut agent) = AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent").await
        && let Some(res) = try_agent_identities(session, user, &mut agent).await
    {
        return Some(res);
    }
    if let Ok(mut agent) = AgentClient::connect_pageant().await {
        return try_agent_identities(session, user, &mut agent).await;
    }
    None
}

#[cfg(not(any(unix, windows)))]
async fn try_agent_auth(
    _session: &mut client::Handle<SshClientHandler>,
    _user: &str,
) -> Option<AuthResult> {
    None
}

async fn try_agent_identities<S: russh::keys::agent::client::AgentStream + Send + Unpin>(
    session: &mut client::Handle<SshClientHandler>,
    user: &str,
    agent: &mut AgentClient<S>,
) -> Option<AuthResult> {
    let identities = agent.request_identities().await.ok()?;
    let mut last_failure = None;
    for identity in identities {
        let AgentIdentity::PublicKey { key: pubkey, .. } = identity else {
            continue;
        };
        let hash_alg = session
            .best_supported_rsa_hash()
            .await
            .ok()
            .flatten()
            .flatten();
        if let Ok(res) = session
            .authenticate_publickey_with(user, pubkey, hash_alg, agent)
            .await
        {
            if res.success() {
                return Some(AuthResult::Success);
            }
            last_failure = Some(res);
        }
    }
    last_failure
}

async fn try_key_auth(
    session: &mut client::Handle<SshClientHandler>,
    user: &str,
    path: &Path,
    explicit: bool,
) -> Result<AuthResult> {
    let passphrase = std::env::var("STACY_SSH_PASSPHRASE").ok();
    let key = match load_secret_key(path, passphrase.as_deref()) {
        Ok(k) => k,
        Err(russh::keys::Error::KeyIsEncrypted) => {
            if explicit {
                tracing::warn!(
                    "SSH key {} is encrypted; set STACY_SSH_PASSPHRASE to unlock it",
                    path.display()
                );
            }
            return Ok(AuthResult::Failure {
                remaining_methods: MethodSet::client_supported(),
                partial_success: false,
            });
        }
        Err(e) => {
            if explicit {
                tracing::warn!("Failed to load SSH key {}: {e}", path.display());
            }
            return Ok(AuthResult::Failure {
                remaining_methods: MethodSet::client_supported(),
                partial_success: false,
            });
        }
    };
    let hash_alg = session
        .best_supported_rsa_hash()
        .await
        .ok()
        .flatten()
        .flatten();
    session
        .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg))
        .await
        .map_err(|e| StacyError::Auth(format!("SSH publickey auth error: {e}")))
}

fn lookup_netrc_password_for_user(path: &Path, host: &str, user: &str) -> Option<String> {
    let content = std::fs::read_to_string(path).ok()?;
    let entries = parse_netrc(&content);
    for entry in &entries {
        if entry
            .machine
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case(host))
            && entry.login.as_deref() == Some(user)
            && let Some(ref p) = entry.password
        {
            return Some(p.clone());
        }
    }
    for entry in &entries {
        if entry.machine.is_none()
            && entry.login.as_deref() == Some(user)
            && let Some(ref p) = entry.password
        {
            return Some(p.clone());
        }
    }
    None
}

fn resolve_ssh_credentials(
    url: &Url,
    options: &TransferOptions,
    host: &str,
) -> (String, Option<String>) {
    if !url.username().is_empty() {
        let user = percent_decode(url.username());
        let pass = url.password().map(percent_decode).or_else(|| {
            if !options.use_netrc {
                return None;
            }
            if let Some(ref p) = options.netrc_path {
                lookup_netrc_password_for_user(p, host, &user)
            } else {
                let home = home_dir()?;
                let primary = home.join(".netrc");
                if primary.exists() {
                    return lookup_netrc_password_for_user(&primary, host, &user);
                }
                #[cfg(windows)]
                {
                    let win_netrc = home.join("_netrc");
                    if win_netrc.exists() {
                        return lookup_netrc_password_for_user(&win_netrc, host, &user);
                    }
                }
                None
            }
        });
        return (user, pass);
    }
    if options.use_netrc {
        let found = if let Some(ref p) = options.netrc_path {
            lookup_netrc_file(p, host)
        } else {
            lookup_default_netrc(host)
        };
        if let Some((u, p)) = found {
            return (u, Some(p));
        }
    }
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "root".to_string());
    (user, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::PrivateKey;

    #[test]
    fn known_hosts_verification_distinguishes_match_unknown_and_key_changed() {
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("stacy_kh_unit_{ns}"));
        std::fs::create_dir_all(&dir).unwrap();

        let key_a = PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
        let key_b = PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
        let pub_a = key_a.public_key();
        let pub_b = key_b.public_key();

        let missing = dir.join("missing_known_hosts");
        let kh_user = dir.join("known_hosts");
        let kh_sys = dir.join("ssh_known_hosts");
        let line_a = format!(
            "[example.com]:2222 {}\n",
            pub_a.to_openssh().expect("openssh format")
        );
        std::fs::write(&kh_user, &line_a).unwrap();
        std::fs::write(&kh_sys, &line_a).unwrap();

        // Missing file -> Ok(false)
        assert!(!verify_known_hosts_in_paths("example.com", 2222, pub_a, &[missing]).unwrap());
        // Exact match -> Ok(true)
        assert!(
            verify_known_hosts_in_paths("example.com", 2222, pub_a, std::slice::from_ref(&kh_user))
                .unwrap()
        );
        // Different key for known host -> Auth error (MITM protection), never falls back
        let err = verify_known_hosts_in_paths("example.com", 2222, pub_b, &[kh_user, kh_sys])
            .unwrap_err();
        assert!(matches!(err, StacyError::Auth(_)));

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn netrc_resolves_password_even_when_username_is_in_sftp_url() {
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("stacy_sftp_netrc_{ns}"));
        std::fs::create_dir_all(&dir).unwrap();
        let netrc = dir.join(".netrc");
        std::fs::write(
            &netrc,
            "machine files.example.com login deploy password secretpw\n",
        )
        .unwrap();

        let opts = TransferOptions {
            netrc_path: Some(netrc),
            ..Default::default()
        };
        let url_with_user = Url::parse("sftp://deploy@files.example.com/app.tar.gz").unwrap();
        let (u, p) = resolve_ssh_credentials(&url_with_user, &opts, "files.example.com");
        assert_eq!(u, "deploy");
        assert_eq!(p.as_deref(), Some("secretpw"));

        let url_other_user = Url::parse("sftp://other@files.example.com/app.tar.gz").unwrap();
        let (u2, p2) = resolve_ssh_credentials(&url_other_user, &opts, "files.example.com");
        assert_eq!(u2, "other");
        assert_eq!(p2, None);

        let _ = std::fs::remove_dir_all(dir);
    }
}
