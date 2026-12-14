#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use russh::client;
use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::AgentClient;
use russh::keys::known_hosts::check_known_hosts;
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate, load_secret_key};
use russh_sftp::client::SftpSession;
use stacy_core::{
    DiskBackend, PieceLayout, PieceStore, ProgressHandle, Result, StacyError, TransferOptions,
    filename_from_url, home_dir, lookup_default_netrc, lookup_netrc_file, sanitize_filename,
};
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use url::Url;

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
        match check_known_hosts(&self.host, self.port, pubkey) {
            Ok(matched) => {
                if !matched {
                    tracing::warn!(
                        "SSH host {}:{} not found in ~/.ssh/known_hosts (strict host key enabled)",
                        self.host,
                        self.port
                    );
                }
                Ok(matched)
            }
            Err(e) => Err(SshHandlerError(StacyError::Auth(format!(
                "SSH known_hosts verification failed for {}:{}: {e}",
                self.host, self.port
            )))),
        }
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
    let remote_path = url.path();
    if remote_path.is_empty() || remote_path == "/" {
        return Err(StacyError::Protocol(
            "SFTP URL missing file path".to_string(),
        ));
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

    let session = Arc::new(connect_and_auth(url, options).await?);
    let channel = session
        .channel_open_session()
        .await
        .map_err(|e| StacyError::Protocol(format!("SSH channel open failed: {e}")))?;
    channel
        .request_subsystem(true, "sftp")
        .await
        .map_err(|e| StacyError::Protocol(format!("SFTP subsystem request failed: {e}")))?;
    let sftp = SftpSession::new(channel.into_stream())
        .await
        .map_err(|e| StacyError::Protocol(format!("SFTP session init failed: {e}")))?;

    let meta = sftp
        .metadata(remote_path)
        .await
        .map_err(|e| StacyError::Protocol(format!("SFTP stat failed for {remote_path}: {e}")))?;
    let total_length = meta.size.unwrap_or(0);
    progress.set_total_length(total_length);

    let chunk_size = if total_length >= options.min_split_size && options.split > 1 {
        (total_length / (options.split as u64 * 4))
            .clamp(64 * 1024, 1024 * 1024)
            .min(total_length)
            .max(1)
    } else {
        512 * 1024
    };
    let layout = PieceLayout::single_file(PathBuf::from(&stage_filename), total_length, chunk_size);
    let mut store = PieceStore::new(layout);
    let resumed = if options.auto_continue {
        store.load_state_async(&control_path).await.unwrap_or(false)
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
    let allow_part_overwrite = options.allow_overwrite || stage_filename.ends_with(".part");
    disk.prepare_async(options.allocation_mode, allow_part_overwrite, resumed)
        .await?;

    if !store.is_complete() {
        let workers = if total_length >= options.min_split_size && options.split > 1 {
            options.split.clamp(1, 8)
        } else {
            1
        };
        let limiter = progress.dl_limiter();
        if options.max_download_limit > 0 && limiter.bytes_per_sec() == 0 {
            limiter.set_rate(options.max_download_limit);
        }

        if workers == 1 {
            let mut remote_file = sftp.open(remote_path).await.map_err(|e| {
                StacyError::Protocol(format!("SFTP open failed for {remote_path}: {e}"))
            })?;

            let mut last_save = Instant::now();
            progress.set_connections(1);

            while let Some((idx, offset, len)) = store.claim_next_missing() {
                if progress.is_cancelled() {
                    store.mark_missing(idx);
                    let _ = disk.flush_async().await;
                    let _ = store.save_state(&control_path);
                    progress.set_connections(0);
                    return Err(StacyError::Cancelled);
                }
                remote_file.seek(std::io::SeekFrom::Start(offset)).await?;
                let mut buf = vec![0u8; len as usize];
                remote_file.read_exact(&mut buf).await?;
                limiter.acquire(buf.len()).await;

                disk.write_at_async(offset, buf).await?;

                store.mark_verified(idx);
                progress.add_completed_bytes(len);
                if last_save.elapsed() >= Duration::from_secs(2) {
                    let _ = store.save_state(&control_path);
                    last_save = Instant::now();
                }
            }
            progress.set_connections(0);
            disk.flush_async().await?;
        } else {
            let _ = sftp.close().await;
            let store_arc = Arc::new(tokio::sync::Mutex::new(store));
            let last_save = Arc::new(tokio::sync::Mutex::new(Instant::now()));
            progress.set_connections(workers);

            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                let session = Arc::clone(&session);
                let remote_path = remote_path.to_string();
                let store_arc = Arc::clone(&store_arc);
                let disk = disk.clone();
                let limiter = limiter.clone();
                let progress = progress.clone();
                let control_path = control_path.clone();
                let last_save = Arc::clone(&last_save);

                handles.push(tokio::spawn(async move {
                    let ch = session.channel_open_session().await.map_err(|e| {
                        StacyError::Protocol(format!("SSH channel open failed: {e}"))
                    })?;
                    ch.request_subsystem(true, "sftp").await.map_err(|e| {
                        StacyError::Protocol(format!("SFTP subsystem request failed: {e}"))
                    })?;
                    let worker_sftp = SftpSession::new(ch.into_stream()).await.map_err(|e| {
                        StacyError::Protocol(format!("SFTP session init failed: {e}"))
                    })?;
                    let mut remote_file = worker_sftp
                        .open(&remote_path)
                        .await
                        .map_err(|e| StacyError::Protocol(format!("SFTP open failed: {e}")))?;

                    loop {
                        if progress.is_cancelled() {
                            return Err(StacyError::Cancelled);
                        }
                        let next = store_arc.lock().await.claim_next_missing();
                        let Some((idx, offset, len)) = next else {
                            let _ = worker_sftp.close().await;
                            return Ok(());
                        };
                        remote_file.seek(std::io::SeekFrom::Start(offset)).await?;
                        let mut buf = vec![0u8; len as usize];
                        if let Err(e) = remote_file.read_exact(&mut buf).await {
                            store_arc.lock().await.mark_missing(idx);
                            return Err(e.into());
                        }
                        limiter.acquire(buf.len()).await;

                        let disk_clone = disk.clone();
                        tokio::task::spawn_blocking(move || disk_clone.write_at(offset, &buf))
                            .await
                            .map_err(|e| StacyError::Io(std::io::Error::other(e)))??;

                        let mut g = store_arc.lock().await;
                        g.mark_verified(idx);
                        progress.add_completed_bytes(len);
                        let mut ls = last_save.lock().await;
                        if ls.elapsed() >= Duration::from_secs(2) {
                            let _ = g.save_state(&control_path);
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
            disk.flush_async().await?;
            let guard = store_arc.lock().await;
            if let Some(e) = first_err {
                let _ = guard.save_state(&control_path);
                return Err(e);
            }
            if guard.is_complete() {
                PieceStore::remove_state_async(&control_path).await;
            }
            drop(guard);
            if let Some(ref cs) = options.checksum {
                cs.verify_file(&stage_path).await?;
            }
            if stage_path != out_path {
                tokio::fs::rename(&stage_path, &out_path).await?;
            }
            return Ok(out_path);
        }
    }

    if store.is_complete() {
        PieceStore::remove_state_async(&control_path).await;
    }
    let _ = sftp.close().await;

    if let Some(ref cs) = options.checksum {
        cs.verify_file(&stage_path).await?;
    }
    if stage_path != out_path {
        tokio::fs::rename(&stage_path, &out_path).await?;
    }

    Ok(out_path)
}

pub async fn download_sftp_range(
    url: &Url,
    start: u64,
    len: u64,
    options: &TransferOptions,
) -> Result<Vec<u8>> {
    let remote_path = url.path();
    let session = connect_and_auth(url, options).await?;
    let channel = session
        .channel_open_session()
        .await
        .map_err(|e| StacyError::Protocol(format!("SSH channel open failed: {e}")))?;
    channel
        .request_subsystem(true, "sftp")
        .await
        .map_err(|e| StacyError::Protocol(format!("SFTP subsystem request failed: {e}")))?;
    let sftp = SftpSession::new(channel.into_stream())
        .await
        .map_err(|e| StacyError::Protocol(format!("SFTP session init failed: {e}")))?;
    let mut remote_file = sftp
        .open(remote_path)
        .await
        .map_err(|e| StacyError::Protocol(format!("SFTP open failed for {remote_path}: {e}")))?;
    remote_file.seek(std::io::SeekFrom::Start(start)).await?;
    let mut buf = vec![0u8; len as usize];
    remote_file.read_exact(&mut buf).await?;
    let _ = sftp.close().await;
    Ok(buf)
}

async fn connect_and_auth(
    url: &Url,
    options: &TransferOptions,
) -> Result<client::Handle<SshClientHandler>> {
    let host = url
        .host_str()
        .ok_or_else(|| StacyError::Protocol("SFTP URL missing host".to_string()))?
        .to_string();
    let port = url.port().unwrap_or(22);

    let (user, pass) = resolve_ssh_credentials(url, options, &host);
    let config = Arc::new(client::Config {
        inactivity_timeout: Some(Duration::from_secs(options.timeout_secs.max(10))),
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

    // 1. Explicit key path
    if let Some(ref key_path) = options.ssh_key
        && try_key_auth(&mut session, &user, key_path).await?
    {
        return Ok(session);
    }

    // 2. Default user SSH keys
    if let Some(home) = home_dir() {
        for candidate in ["id_ed25519", "id_rsa"] {
            let path = home.join(".ssh").join(candidate);
            if path.exists() && try_key_auth(&mut session, &user, &path).await? {
                return Ok(session);
            }
        }
    }

    // 3. SSH agent
    #[cfg(unix)]
    if let Ok(mut agent) = AgentClient::connect_env().await
        && let Ok(identities) = agent.request_identities().await
    {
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
                .authenticate_publickey_with(&user, pubkey, hash_alg, &mut agent)
                .await
                && res.success()
            {
                return Ok(session);
            }
        }
    }

    // 4. Password auth (URL or .netrc)
    if let Some(password) = pass {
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

async fn try_key_auth(
    session: &mut client::Handle<SshClientHandler>,
    user: &str,
    path: &std::path::Path,
) -> Result<bool> {
    let passphrase = std::env::var("STACY_SSH_PASSPHRASE").ok();
    let Ok(key) = load_secret_key(path, passphrase.as_deref()) else {
        return Ok(false);
    };
    let hash_alg = session
        .best_supported_rsa_hash()
        .await
        .ok()
        .flatten()
        .flatten();
    let res = session
        .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg))
        .await
        .map_err(|e| StacyError::Auth(format!("SSH publickey auth error: {e}")))?;
    Ok(res.success())
}

fn resolve_ssh_credentials(
    url: &Url,
    options: &TransferOptions,
    host: &str,
) -> (String, Option<String>) {
    if !url.username().is_empty() {
        return (
            url.username().to_string(),
            url.password().map(ToString::to_string),
        );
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
