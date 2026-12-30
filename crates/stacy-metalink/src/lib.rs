#![forbid(unsafe_code)]

pub mod parser;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use stacy_bt::{TorrentMeta, download_torrent};
use stacy_core::{
    DiskBackend, FileSpan, FollowTorrentMode, PieceLayout, PieceStore, ProgressHandle, Result,
    StacyError, TransferOptions, sanitize_relative_path,
};
use stacy_ftp::{download_ftp, download_ftp_range};
use stacy_http::{build_client_async, download_http, download_range, download_to_memory};
use stacy_sftp::{download_sftp, download_sftp_range};
use tokio::sync::Mutex;
use url::Url;

pub use parser::{MetalinkDocument, MetalinkFile, MetalinkPieces, MetalinkUrl, parse_metalink};

pub async fn download_metalink(
    doc: &MetalinkDocument,
    options: &TransferOptions,
    progress: &ProgressHandle,
) -> Result<()> {
    let total_all: u64 = doc.files.iter().filter_map(|f| f.size).sum();
    if total_all > 0 {
        progress.set_total_length(total_all);
    }

    if doc.files.len() == 1 {
        return download_metalink_file(&doc.files[0], options, progress).await;
    }

    let mut all_paths = Vec::with_capacity(doc.files.len());
    for file in &doc.files {
        if let Ok(rel) = sanitize_relative_path(&file.name) {
            all_paths.push(options.dir.join(rel).to_string_lossy().to_string());
        }
    }
    if !all_paths.is_empty() {
        progress.set_files(all_paths.clone());
    }

    let mut cumulative_done = 0u64;
    for file in &doc.files {
        if progress.is_cancelled() {
            return Err(StacyError::Cancelled);
        }
        let file_prog = ProgressHandle::with_global_limits(
            progress.cancel_receiver(),
            0,
            0,
            Some(progress.dl_limiter()),
            Some(progress.ul_limiter()),
        );
        let progress_c = progress.clone();
        let file_prog_c = file_prog.clone();
        let base_done = cumulative_done;
        let forwarder = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let snap = file_prog_c.snapshot("ml", stacy_core::JobStatus::Active, None);
                progress_c.set_completed_length(base_done.saturating_add(snap.completed_length));
                progress_c.set_connections(snap.connections);
            }
        });
        let res = download_metalink_file(file, options, &file_prog).await;
        forwarder.abort();
        let snap = file_prog.snapshot("ml", stacy_core::JobStatus::Complete, None);
        cumulative_done =
            cumulative_done.saturating_add(snap.completed_length.max(file.size.unwrap_or(0)));
        progress.set_completed_length(cumulative_done);
        if !all_paths.is_empty() {
            progress.set_files(all_paths.clone());
        }
        res?;
    }
    progress.set_connections(0);
    Ok(())
}

async fn download_metalink_file(
    file: &MetalinkFile,
    options: &TransferOptions,
    progress: &ProgressHandle,
) -> Result<()> {
    let rel_path = sanitize_relative_path(&file.name)?;
    let out_path = options.dir.join(&rel_path);
    if let Some(parent) = out_path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }

    let ranked_urls = rank_urls(&file.urls, options);

    // If chunk hashes + size are present and we have mirrors, use multi-mirror verified chunk download.
    if let (Some(total_len), Some(pieces)) = (file.size, file.pieces.as_ref())
        && !ranked_urls.is_empty()
        && total_len > 0
        && pieces.length > 0
        && usize::try_from(total_len.div_ceil(pieces.length)).ok() == Some(pieces.hashes.len())
    {
        match download_chunked_mirrors(
            &rel_path,
            total_len,
            pieces,
            file.hashes.first(),
            &ranked_urls,
            options,
            progress,
        )
        .await
        {
            Ok(()) => return Ok(()),
            Err(StacyError::Cancelled) => return Err(StacyError::Cancelled),
            Err(StacyError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(StacyError::Io(e));
            }
            Err(err) => {
                tracing::warn!(
                    "Metalink chunked mirror download failed for {}, falling back to sequential mirrors: {err}",
                    file.name
                );
            }
        }
    }

    // Try ranked mirrors sequentially with full-file fallback + hash verification.
    let mut last_err: Option<StacyError> = None;
    for mu in &ranked_urls {
        if progress.is_cancelled() {
            return Err(StacyError::Cancelled);
        }
        let Ok(parsed) = Url::parse(&mu.url) else {
            continue;
        };
        let mut file_opts = options.clone();
        if let Some(parent) = out_path.parent() {
            file_opts.dir = parent.to_path_buf();
        }
        file_opts.out = out_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .or_else(|| Some(rel_path.to_string_lossy().to_string()));
        if file_opts.checksum.is_none() {
            file_opts.checksum = file.hashes.first().cloned();
        }

        let res = match parsed.scheme().to_ascii_lowercase().as_str() {
            "http" | "https" => download_http(&[parsed], &file_opts, progress, false)
                .await
                .map(|_| ()),
            "ftp" | "ftps" => download_ftp(&parsed, &file_opts, progress)
                .await
                .map(|_| ()),
            "sftp" => download_sftp(&parsed, &file_opts, progress)
                .await
                .map(|_| ()),
            _ => continue,
        };

        match res {
            Ok(()) => return Ok(()),
            Err(StacyError::Cancelled) => return Err(StacyError::Cancelled),
            Err(StacyError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(StacyError::Io(e));
            }
            Err(e) => last_err = Some(e),
        }
    }

    // Fallback to BitTorrent metaurl if available.
    if options.follow_torrent != FollowTorrentMode::False {
        for metaurl in &file.metaurls {
            if progress.is_cancelled() {
                return Err(StacyError::Cancelled);
            }
            if metaurl.media_type.contains("torrent")
                && let Ok(parsed) = Url::parse(&metaurl.url)
                && let Ok((bytes, _)) = download_to_memory(&parsed, options).await
                && let Ok(meta) = TorrentMeta::from_bytes(&bytes)
            {
                return download_torrent(&meta, options, progress).await;
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        StacyError::Metalink(format!("All Metalink sources failed for {}", file.name))
    }))
}

async fn download_chunked_mirrors(
    rel_path: &Path,
    total_len: u64,
    pieces: &MetalinkPieces,
    expected_hash: Option<&stacy_core::Checksum>,
    mirrors: &[MetalinkUrl],
    options: &TransferOptions,
    progress: &ProgressHandle,
) -> Result<()> {
    let out_path = options.dir.join(rel_path);
    let control_path = PathBuf::from(format!("{}.stacy", out_path.display()));
    let part_rel = PathBuf::from(format!("{}.part", rel_path.display()));
    let part_path = options.dir.join(&part_rel);
    let legacy_resume =
        options.auto_continue && out_path.exists() && control_path.exists() && !part_path.exists();
    if out_path.exists() && !options.allow_overwrite && !legacy_resume {
        return Err(StacyError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("File already exists: {}", out_path.display()),
        )));
    }
    let (stage_rel, stage_path) = if legacy_resume {
        (rel_path.to_path_buf(), out_path.clone())
    } else {
        (part_rel, part_path)
    };

    let layout = PieceLayout {
        total_length: total_len,
        piece_length: pieces.length,
        piece_hashes: pieces.hashes.clone(),
        files: vec![FileSpan {
            relative_path: stage_rel.clone(),
            length: total_len,
            offset: 0,
            selected: true,
        }],
    };

    let mut store = PieceStore::new(layout);
    let resumed = if options.auto_continue {
        store.load_state_async(&control_path).await.unwrap_or(false)
    } else {
        false
    };
    progress.set_total_length(total_len);
    progress.set_initial_completed_length(store.completed_bytes());
    progress.set_files(vec![out_path.to_string_lossy().to_string()]);

    let disk = DiskBackend::new_with_cache(
        &options.dir,
        store.layout().files.as_slice(),
        options.max_open_files,
        false,
        options.disk_cache_bytes,
    )?;
    let allow_part_overwrite = options.allow_overwrite || !legacy_resume;
    disk.prepare_async(options.allocation_mode, allow_part_overwrite, resumed)
        .await?;

    if store.is_complete() {
        PieceStore::remove_state_async(&control_path).await;
        if let Some(cs) = expected_hash {
            cs.verify_file(&stage_path).await?;
        }
        if stage_path != out_path {
            tokio::fs::rename(&stage_path, &out_path).await?;
        }
        return Ok(());
    }

    let client = build_client_async(&options.into()).await?;
    let limiter = progress.dl_limiter();
    if options.max_download_limit > 0 && limiter.bytes_per_sec() == 0 {
        limiter.set_rate(options.max_download_limit);
    }
    let piece_hashes = Arc::new(pieces.hashes.clone());
    let store = Arc::new(Mutex::new(store));
    let last_save = Arc::new(Mutex::new(Instant::now()));
    let workers = options.split.min(mirrors.len().max(1) * 2).clamp(1, 32);
    progress.set_connections(workers);

    let mut handles = Vec::with_capacity(workers);
    for wid in 0..workers {
        let mirrors = mirrors.to_vec();
        let store = Arc::clone(&store);
        let piece_hashes = Arc::clone(&piece_hashes);
        let disk = disk.clone();
        let client = client.clone();
        let limiter = limiter.clone();
        let options = options.clone();
        let progress = progress.clone();
        let control_path = control_path.clone();
        let last_save = Arc::clone(&last_save);

        handles.push(tokio::spawn(async move {
            let mut mirror_idx = wid % mirrors.len();
            let mut cancel_rx = progress.cancel_receiver();
            loop {
                if progress.is_cancelled() {
                    return Err(StacyError::Cancelled);
                }
                let next = {
                    let mut g = store.lock().await;
                    g.claim_next_missing()
                };
                let Some((idx, off, len)) = next else {
                    return Ok(());
                };

                let mut success = false;
                for attempt in 0..mirrors.len() {
                    if progress.is_cancelled() {
                        store.lock().await.mark_missing(idx);
                        return Err(StacyError::Cancelled);
                    }
                    let m = &mirrors[(mirror_idx + attempt) % mirrors.len()];
                    let Ok(parsed) = Url::parse(&m.url) else {
                        continue;
                    };
                    let fetched = tokio::select! {
                        _ = cancel_rx.changed() => {
                            store.lock().await.mark_missing(idx);
                            return Err(StacyError::Cancelled);
                        }
                        res = async {
                            match parsed.scheme().to_ascii_lowercase().as_str() {
                                "http" | "https" => download_range(&client, &parsed, off, len, &options)
                                    .await
                                    .map(|b| b.to_vec()),
                                "ftp" | "ftps" => download_ftp_range(&parsed, off, len, &options).await,
                                "sftp" => download_sftp_range(&parsed, off, len, &options).await,
                                _ => Err(StacyError::Protocol("Unsupported mirror scheme".to_string())),
                            }
                        } => res,
                    };

                    if let Ok(data) = fetched {
                        let valid = piece_hashes
                            .get(idx)
                            .is_some_and(|expected| expected.verify_bytes(&data).is_ok());
                        if valid {
                            limiter.acquire(data.len()).await;
                            disk.write_at_async(off, data).await?;
                            let maybe_json = {
                                let mut g = store.lock().await;
                                g.mark_verified(idx);
                                progress.add_completed_bytes(len);
                                let mut ls = last_save.lock().await;
                                if ls.elapsed() >= Duration::from_secs(2) {
                                    *ls = Instant::now();
                                    g.encode_state().ok()
                                } else {
                                    None
                                }
                            };
                            if let Some(json) = maybe_json {
                                let _ = PieceStore::write_state_async(&control_path, json).await;
                            }
                            mirror_idx = (mirror_idx + attempt) % mirrors.len();
                            success = true;
                            break;
                        }
                    }
                }

                if !success {
                    store.lock().await.mark_missing(idx);
                    return Err(StacyError::Metalink(format!(
                        "Failed downloading valid piece {idx} from all mirrors"
                    )));
                }
            }
        }));
    }

    let mut err: Option<StacyError> = None;
    for h in handles {
        match h.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                if err.is_none() {
                    err = Some(e);
                }
            }
            Err(e) => {
                if err.is_none() {
                    err = Some(StacyError::Io(std::io::Error::other(e)));
                }
            }
        }
    }

    progress.set_connections(0);
    disk.flush_async().await?;
    let guard = store.lock().await;
    if let Some(e) = err {
        let _ = guard.save_state(&control_path);
        return Err(e);
    }
    if guard.is_complete() {
        PieceStore::remove_state_async(&control_path).await;
    }
    drop(guard);
    if let Some(cs) = expected_hash {
        cs.verify_file(&stage_path).await?;
    }
    if stage_path != out_path {
        tokio::fs::rename(&stage_path, &out_path).await?;
    }
    Ok(())
}

fn rank_urls(urls: &[MetalinkUrl], options: &TransferOptions) -> Vec<MetalinkUrl> {
    let mut ranked = urls.to_vec();
    ranked.sort_by_key(|u| {
        let loc_penalty = if options.metalink_location.is_empty()
            || u.location.as_ref().is_some_and(|l| {
                options
                    .metalink_location
                    .iter()
                    .any(|pref| pref.eq_ignore_ascii_case(l))
            }) {
            0
        } else {
            10000
        };
        let proto_penalty = if let Some(ref pref) = options.metalink_preferred_protocol {
            if u.protocol
                .as_ref()
                .is_some_and(|p| p.eq_ignore_ascii_case(pref))
            {
                0
            } else {
                5000
            }
        } else {
            0
        };
        let os_penalty = if let Some(ref pref_os) = options.metalink_os {
            if u.os
                .as_ref()
                .is_some_and(|o| o.eq_ignore_ascii_case(pref_os))
            {
                0
            } else if u.os.is_some() {
                4000
            } else {
                0
            }
        } else {
            0
        };
        let lang_penalty = if let Some(ref pref_lang) = options.metalink_language {
            if u.language
                .as_ref()
                .is_some_and(|l| l.eq_ignore_ascii_case(pref_lang))
            {
                0
            } else if u.language.is_some() {
                3000
            } else {
                0
            }
        } else {
            0
        };
        loc_penalty + proto_penalty + os_penalty + lang_penalty + u.priority
    });
    ranked
}
