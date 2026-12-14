use std::sync::Arc;
use std::time::Duration;

use stacy_core::{Result, StacyError, TransferOptions};
use stacy_http::{build_client, download_range};
use tokio::sync::Mutex;
use url::Url;

use super::SwarmState;

/// BEP-19 Web-Seeding worker: downloads pieces from HTTP(S) `url-list` into the shared `PieceStore`.
pub(super) async fn run_webseed_worker(
    swarm: Arc<Mutex<SwarmState>>,
    seed_url_base: &str,
    options: &TransferOptions,
) -> Result<()> {
    let client = build_client(&options.into())?;
    let is_single = swarm.lock().await.meta.files.len() == 1;
    let base_parsed = Url::parse(seed_url_base)?;

    loop {
        let (claimed, is_done, cancelled, files, dl_lim) = {
            let mut g = swarm.lock().await;
            if g.progress.is_cancelled() {
                return Err(StacyError::Cancelled);
            }
            if g.store.is_complete() {
                return Ok(());
            }
            let claim = g.store.claim_next_missing();
            (
                claim,
                g.store.is_complete(),
                g.progress.is_cancelled(),
                g.meta.files.clone(),
                g.dl_limiter.clone(),
            )
        };

        if cancelled || is_done {
            return Ok(());
        }
        let Some((idx, off, len)) = claimed else {
            tokio::time::sleep(Duration::from_millis(250)).await;
            continue;
        };

        // Fetch the piece from single-file or multi-file webseed URL(s).
        let fetch_res = async {
            let mut buf = Vec::with_capacity(len as usize);
            let mut cur = off;
            let end = off + len;

            for f in &files {
                let f_end = f.offset + f.length;
                if cur >= f_end || end <= f.offset || f.length == 0 {
                    continue;
                }
                let local_start = cur - f.offset;
                let part_len = (end.min(f_end) - cur).min(f.length - local_start);

                let target_url = if is_single && !seed_url_base.ends_with('/') {
                    base_parsed.clone()
                } else {
                    let rel = f.relative_path.to_string_lossy().replace('\\', "/");
                    let trimmed = seed_url_base.trim_end_matches('/');
                    Url::parse(&format!("{trimmed}/{rel}"))?
                };

                let bytes =
                    download_range(&client, &target_url, local_start, part_len, options).await?;
                dl_lim.acquire(bytes.len()).await;
                buf.extend_from_slice(&bytes);
                cur += part_len;
                if cur >= end {
                    break;
                }
            }
            Ok::<Vec<u8>, StacyError>(buf)
        }
        .await;

        match fetch_res {
            Ok(data) if data.len() as u64 == len => {
                let valid = swarm
                    .lock()
                    .await
                    .store
                    .verify_piece_data(idx, &data)
                    .is_ok();
                if valid {
                    let disk = swarm.lock().await.disk.clone();
                    disk.write_at_async(off, data).await?;

                    let mut g = swarm.lock().await;
                    g.store.mark_verified(idx);
                    g.progress.add_completed_bytes(len);
                    let _ = g.have_tx.send(idx as u32);
                    g.save_if_due();
                } else {
                    swarm.lock().await.store.mark_missing(idx);
                }
            }
            _ => {
                swarm.lock().await.store.mark_missing(idx);
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}
