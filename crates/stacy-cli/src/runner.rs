use base64::Engine as _;
use stacy_bt::{MagnetLink, TorrentMeta, download_magnet, download_torrent};
use stacy_core::{
    BoxFuture, FollowTorrentMode, JobRunner, JobSpec, ProgressHandle, Result, StacyError,
    TransferOptions,
};
use stacy_ftp::download_ftp;
use stacy_http::{build_client_async, download_http_with_probe, probe_url};
use stacy_metalink::{download_metalink, parse_metalink};
use stacy_sftp::download_sftp;
use url::Url;

pub struct StacyRunner {
    pub hybrid_torrent: Option<TorrentMeta>,
}

impl JobRunner for StacyRunner {
    fn run_job(
        &self,
        spec: JobSpec,
        options: TransferOptions,
        progress: ProgressHandle,
    ) -> BoxFuture<'static, Result<()>> {
        let hybrid = self.hybrid_torrent.clone();
        Box::pin(async move { execute_job(spec, options, progress, hybrid).await })
    }
}

async fn execute_job(
    spec: JobSpec,
    options: TransferOptions,
    progress: ProgressHandle,
    hybrid_torrent: Option<TorrentMeta>,
) -> Result<()> {
    match spec {
        JobSpec::TorrentFile { path } => {
            let bytes = tokio::fs::read(&path).await?;
            let meta = TorrentMeta::from_bytes(&bytes)?;
            download_torrent(&meta, &options, &progress).await
        }
        JobSpec::TorrentBytes { data_base64 } => {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(data_base64.trim())
                .map_err(|e| StacyError::Bencode(format!("Invalid base64 torrent: {e}")))?;
            let meta = TorrentMeta::from_bytes(&bytes)?;
            download_torrent(&meta, &options, &progress).await
        }
        JobSpec::Magnet { uri } => {
            let magnet = MagnetLink::parse(&uri)?;
            download_magnet(&magnet, &options, &progress).await
        }
        JobSpec::MetalinkFile { path } => {
            let xml = tokio::fs::read_to_string(&path).await?;
            let doc = parse_metalink(&xml)?;
            download_metalink(&doc, &options, &progress).await
        }
        JobSpec::MetalinkBytes { data_base64 } => {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(data_base64.trim())
                .map_err(|e| StacyError::Metalink(format!("Invalid base64 metalink: {e}")))?;
            let xml = String::from_utf8(bytes)
                .map_err(|e| StacyError::Metalink(format!("Metalink XML is not UTF-8: {e}")))?;
            let doc = parse_metalink(&xml)?;
            download_metalink(&doc, &options, &progress).await
        }
        JobSpec::Uris { uris } => {
            if let Some(mut meta) = hybrid_torrent {
                for u in uris {
                    if !meta.url_list.contains(&u) {
                        meta.url_list.push(u);
                    }
                }
                return download_torrent(&meta, &options, &progress).await;
            }

            let parsed: Vec<Url> = uris
                .iter()
                .map(|u| Url::parse(u))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            let first = parsed
                .first()
                .ok_or_else(|| StacyError::Config("Empty URI list".to_string()))?;

            match first.scheme().to_ascii_lowercase().as_str() {
                "magnet" => {
                    let magnet = MagnetLink::parse(first.as_str())?;
                    download_magnet(&magnet, &options, &progress).await
                }
                "http" | "https" => run_http_or_meta(&parsed, &options, &progress).await,
                "ftp" | "ftps" => {
                    download_ftp(first, &options, &progress).await?;
                    Ok(())
                }
                "sftp" => {
                    download_sftp(first, &options, &progress).await?;
                    Ok(())
                }
                other => Err(StacyError::Protocol(format!(
                    "Unsupported URI scheme: {other}"
                ))),
            }
        }
    }
}

async fn run_http_or_meta(
    urls: &[Url],
    options: &TransferOptions,
    progress: &ProgressHandle,
) -> Result<()> {
    let client = build_client_async(&options.into()).await?;
    let mut cancel_rx = progress.cancel_receiver();
    let probe = tokio::select! {
        _ = cancel_rx.changed() => return Err(StacyError::Cancelled),
        res = probe_url(&client, &urls[0], options) => res?,
    };

    let is_torrent = options.follow_torrent != FollowTorrentMode::False
        && (probe
            .content_type
            .as_deref()
            .is_some_and(|ct| ct == "application/x-bittorrent")
            || urls[0].path().to_ascii_lowercase().ends_with(".torrent")
            || probe
                .suggested_filename
                .as_deref()
                .is_some_and(|n| n.to_ascii_lowercase().ends_with(".torrent")));

    if is_torrent {
        let in_mem = options.follow_torrent == FollowTorrentMode::Mem;
        let outcome =
            download_http_with_probe(urls, options, progress, in_mem, Some(client), Some(probe))
                .await?;
        let raw_bytes = if let Some(b) = outcome.in_memory {
            b
        } else if let Some(p) = outcome.output_path {
            tokio::fs::read(p).await?
        } else {
            return Err(StacyError::Protocol(
                "Missing downloaded torrent bytes".to_string(),
            ));
        };
        let meta = TorrentMeta::from_bytes(&raw_bytes)?;
        return download_torrent(&meta, options, progress).await;
    }

    let is_metalink = probe
        .content_type
        .as_deref()
        .is_some_and(|ct| ct.contains("metalink"))
        || urls[0].path().to_ascii_lowercase().ends_with(".metalink")
        || urls[0].path().to_ascii_lowercase().ends_with(".meta4");

    if is_metalink {
        let outcome =
            download_http_with_probe(urls, options, progress, true, Some(client), Some(probe))
                .await?;
        let raw_bytes = outcome.in_memory.unwrap_or_default();
        let xml = String::from_utf8(raw_bytes)
            .map_err(|e| StacyError::Metalink(format!("Remote Metalink not UTF-8: {e}")))?;
        let doc = parse_metalink(&xml)?;
        return download_metalink(&doc, options, progress).await;
    }

    // Metalink/HTTP (RFC 6249): fold `Link: rel=duplicate` mirror URLs into the download set.
    let mut all_urls = urls.to_vec();
    for dup in &probe.metalink_links {
        if let Ok(u) = Url::parse(dup)
            && !all_urls.contains(&u)
        {
            all_urls.push(u);
        }
    }

    let mut eff_options = options.clone();
    if eff_options.checksum.is_none()
        && let Some(cs) = probe.digest_checksums.first()
    {
        eff_options.checksum = Some(cs.clone());
    }

    download_http_with_probe(
        &all_urls,
        &eff_options,
        progress,
        false,
        Some(client),
        Some(probe),
    )
    .await?;
    Ok(())
}
