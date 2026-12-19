mod peer_session;
mod webseed;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use futures::stream::{FuturesUnordered, StreamExt};
use rand::RngExt;
use stacy_core::{
    BtEncryptionMode, DiskBackend, PieceStore, ProgressHandle, RateLimiter, Result, StacyError,
    TransferOptions, sha1_raw,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify, Semaphore, broadcast, mpsc};

use self::peer_session::{accept_peer_stream, run_peer_session};
use self::webseed::run_webseed_worker;
use crate::dht::DhtDiscovery;
use crate::lpd::run_lpd_loop;
use crate::magnet::MagnetLink;
use crate::metainfo::TorrentMeta;
use crate::mse::{PeerStream, negotiate_outbound_mse};
use crate::tracker::{TrackerEvent, announce_tracker};
use crate::wire::{
    Handshake, METADATA_PIECE_SIZE, PeerMessage, UtMetadataMsg, decode_ext_handshake,
    decode_ut_metadata_msg, encode_ext_handshake, encode_ut_metadata_request, read_handshake,
    read_message, write_handshake, write_message,
};

pub fn generate_peer_id() -> [u8; 20] {
    let mut id = [0u8; 20];
    id[..8].copy_from_slice(b"-ST0001-");
    rand::rng().fill(&mut id[8..]);
    id
}

pub async fn download_magnet(
    magnet: &MagnetLink,
    options: &TransferOptions,
    progress: &ProgressHandle,
) -> Result<()> {
    progress.set_info_hash(magnet.info_hash_hex());
    let meta = fetch_magnet_metadata(magnet, options, progress).await?;
    download_torrent(&meta, options, progress).await
}

pub async fn fetch_magnet_metadata(
    magnet: &MagnetLink,
    options: &TransferOptions,
    progress: &ProgressHandle,
) -> Result<TorrentMeta> {
    let peer_id = generate_peer_id();
    let mut candidates = Vec::new();
    let mut seen = HashSet::new();

    for tr in &magnet.trackers {
        if let Ok(resp) = announce_tracker(
            tr,
            &magnet.info_hash,
            &peer_id,
            options.bt_listen_port,
            0,
            0,
            16384,
            TrackerEvent::Started,
            options,
        )
        .await
        {
            for p in resp.peers {
                if seen.insert(p) {
                    candidates.push(p);
                }
            }
        }
    }

    if options.enable_dht {
        let mut dht = DhtDiscovery::load_or_new_async().await;
        if let Ok(dht_peers) = dht
            .find_peers(&magnet.info_hash, &[], options.dht_listen_port)
            .await
        {
            for p in dht_peers {
                if seen.insert(p) {
                    candidates.push(p);
                }
            }
        }
    }

    if candidates.is_empty() {
        return Err(StacyError::Protocol(
            "No peers discovered for Magnet URI metadata fetch".to_string(),
        ));
    }

    let limit = options.bt_max_peers.max(10);
    for pass in 0..2 {
        if progress.is_cancelled() {
            return Err(StacyError::Cancelled);
        }
        let sem = Arc::new(Semaphore::new(6));
        let mut futs = FuturesUnordered::new();
        for &addr in candidates.iter().take(limit) {
            let sem_c = Arc::clone(&sem);
            let ih = magnet.info_hash;
            let timeout_secs = options.timeout_secs;
            let trackers = magnet.trackers.clone();
            let web_seeds = magnet.web_seeds.clone();
            futs.push(async move {
                let _permit = sem_c.acquire().await.ok()?;
                let raw_info = fetch_metadata_from_peer(addr, ih, peer_id, timeout_secs)
                    .await
                    .ok()?;
                TorrentMeta::from_info_bytes(&raw_info, ih, trackers, web_seeds).ok()
            });
        }
        let mut cancel_rx = progress.cancel_receiver();
        loop {
            tokio::select! {
                _ = cancel_rx.changed() => return Err(StacyError::Cancelled),
                next = futs.next() => {
                    match next {
                        Some(Some(meta)) => return Ok(meta),
                        Some(None) => continue,
                        None => break,
                    }
                }
            }
        }
        if pass == 0 {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    Err(StacyError::Protocol(
        "Failed to retrieve valid torrent metadata from discovered peers".to_string(),
    ))
}

async fn fetch_metadata_from_peer(
    addr: SocketAddr,
    info_hash: [u8; 20],
    peer_id: [u8; 20],
    timeout_secs: u64,
) -> Result<Vec<u8>> {
    let timeout = Duration::from_secs(timeout_secs.clamp(3, 15));
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| StacyError::Protocol("Peer connect timeout".to_string()))??;

    let hs = Handshake::new(info_hash, peer_id);
    write_handshake(&mut stream, &hs).await?;
    let peer_hs = tokio::time::timeout(timeout, read_handshake(&mut stream))
        .await
        .map_err(|_| StacyError::Protocol("Peer handshake timeout".to_string()))??;
    if peer_hs.info_hash != info_hash || !peer_hs.supports_extension {
        return Err(StacyError::Protocol(
            "Peer does not support BEP-10 metadata extension".to_string(),
        ));
    }

    write_message(&mut stream, &encode_ext_handshake(None)).await?;

    const MAX_METADATA_SIZE: usize = 16 * 1024 * 1024;
    let mut total_size: Option<usize> = None;
    let mut pieces: HashMap<usize, Vec<u8>> = HashMap::new();
    let mut requested = false;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while tokio::time::Instant::now() < deadline {
        let msg = tokio::time::timeout(Duration::from_secs(6), read_message(&mut stream))
            .await
            .map_err(|_| StacyError::Protocol("Metadata read timeout".to_string()))??;

        if let PeerMessage::Extended { ext_id, payload } = msg {
            if ext_id == 0 {
                let info = decode_ext_handshake(&payload)?;
                if let Some(sz) = info.metadata_size {
                    if sz == 0 || sz > MAX_METADATA_SIZE {
                        return Err(StacyError::Protocol(format!(
                            "Invalid ut_metadata size from peer: {sz}"
                        )));
                    }
                    total_size = Some(sz);
                }
                if let (Some(mid), Some(sz)) = (info.ut_metadata_id, total_size)
                    && !requested
                {
                    requested = true;
                    let num = sz.div_ceil(METADATA_PIECE_SIZE);
                    for p in 0..num {
                        write_message(&mut stream, &encode_ut_metadata_request(mid, p)).await?;
                    }
                }
            } else if ext_id == 1 {
                match decode_ut_metadata_msg(&payload) {
                    Ok(UtMetadataMsg::Data {
                        piece,
                        total_size: tsz,
                        data,
                    }) => {
                        let sz = total_size.unwrap_or(tsz);
                        if sz == 0 || sz > MAX_METADATA_SIZE {
                            return Err(StacyError::Protocol(format!(
                                "Invalid ut_metadata size from peer: {sz}"
                            )));
                        }
                        total_size = Some(sz);
                        let expected = sz.div_ceil(METADATA_PIECE_SIZE);
                        if piece >= expected || data.len() > METADATA_PIECE_SIZE {
                            continue;
                        }
                        pieces.entry(piece).or_insert(data);
                        if pieces.len() == expected {
                            let mut raw = Vec::with_capacity(sz);
                            for p in 0..expected {
                                if let Some(chunk) = pieces.get(&p) {
                                    raw.extend_from_slice(chunk);
                                }
                            }
                            raw.truncate(sz);
                            if sha1_raw(&raw) == info_hash {
                                return Ok(raw);
                            }
                            return Err(StacyError::Protocol(
                                "Metadata hash mismatch from peer".to_string(),
                            ));
                        }
                    }
                    Ok(UtMetadataMsg::Reject { piece }) => {
                        return Err(StacyError::Protocol(format!(
                            "Peer rejected metadata piece {piece}"
                        )));
                    }
                    _ => {}
                }
            }
        }
    }

    Err(StacyError::Protocol(
        "Timed out fetching metadata".to_string(),
    ))
}

pub(super) struct SwarmState {
    pub(super) store: PieceStore,
    pub(super) rarity: Vec<usize>,
    pub(super) have_tx: broadcast::Sender<u32>,
    pub(super) meta: TorrentMeta,
    pub(super) peer_id: [u8; 20],
    pub(super) disk: DiskBackend,
    pub(super) control_path: PathBuf,
    pub(super) dl_limiter: RateLimiter,
    pub(super) ul_limiter: RateLimiter,
    pub(super) progress: ProgressHandle,
    pub(super) last_save: Instant,
    pub(super) uploaded_bytes: u64,
    pub(super) active_peers: Arc<AtomicUsize>,
    pub(super) peer_slot_freed: Arc<Notify>,
    pub(super) known_peers: Vec<SocketAddr>,
}

impl SwarmState {
    pub(super) fn save_if_due(&mut self) {
        if self.last_save.elapsed() >= Duration::from_secs(2) {
            let _ = self.store.save_state(&self.control_path);
            self.last_save = Instant::now();
        }
    }
}

pub async fn download_torrent(
    meta: &TorrentMeta,
    options: &TransferOptions,
    progress: &ProgressHandle,
) -> Result<()> {
    let layout = meta.to_piece_layout(&options.select_files, &options.index_out)?;
    tokio::fs::create_dir_all(&options.dir).await?;
    let disk = DiskBackend::new_with_cache(
        &options.dir,
        &layout.files,
        options.max_open_files,
        false,
        options.disk_cache_bytes,
    )?;

    let mut store = PieceStore::new(layout);
    let control_path = options.dir.join(format!("{}.stacy", meta.name));
    let resumed = if options.auto_continue {
        store.load_state_async(&control_path).await.unwrap_or(false)
    } else {
        false
    };

    disk.prepare_async(options.allocation_mode, options.allow_overwrite, resumed)
        .await?;

    if options.bt_seed_unverified {
        store.mark_all_verified();
    } else if !resumed && options.auto_continue {
        // Verify any pre-existing file blocks against SHA-1 hashes so seeding/resume works smoothly.
        let disk_for_verify = disk.clone();
        store = tokio::task::spawn_blocking(move || {
            verify_existing_pieces(&mut store, &disk_for_verify);
            store
        })
        .await
        .map_err(|e| StacyError::Io(std::io::Error::other(e)))?;
    }

    progress.set_info_hash(meta.info_hash_hex());
    progress.set_total_length(store.wanted_bytes());
    progress.set_initial_completed_length(store.completed_bytes());
    progress.set_files(
        store
            .layout()
            .files
            .iter()
            .filter(|f| f.selected)
            .map(|f| {
                options
                    .dir
                    .join(&f.relative_path)
                    .to_string_lossy()
                    .to_string()
            })
            .collect(),
    );

    let peer_id = generate_peer_id();
    let num_pieces = store.num_pieces();
    let (have_tx, _) = broadcast::channel(512);

    let dl_limiter = progress.dl_limiter();
    if options.max_download_limit > 0 && dl_limiter.bytes_per_sec() == 0 {
        dl_limiter.set_rate(options.max_download_limit);
    }
    let ul_limiter = progress.ul_limiter();
    if options.max_upload_limit > 0 && ul_limiter.bytes_per_sec() == 0 {
        ul_limiter.set_rate(options.max_upload_limit);
    }

    let active_peers = Arc::new(AtomicUsize::new(0));
    let peer_slot_freed = Arc::new(Notify::new());
    let swarm = Arc::new(Mutex::new(SwarmState {
        store,
        rarity: vec![0; num_pieces],
        have_tx,
        meta: meta.clone(),
        peer_id,
        disk,
        control_path: control_path.clone(),
        dl_limiter,
        ul_limiter,
        progress: progress.clone(),
        last_save: Instant::now(),
        uploaded_bytes: 0,
        active_peers: Arc::clone(&active_peers),
        peer_slot_freed: Arc::clone(&peer_slot_freed),
        known_peers: Vec::new(),
    }));

    // Bind inbound listener for incoming peer connections & seeding.
    let listener = match TcpListener::bind(("0.0.0.0", options.bt_listen_port)).await {
        Ok(l) => l,
        Err(_) => TcpListener::bind("0.0.0.0:0").await?,
    };
    let listen_port = listener.local_addr()?.port();

    let (peer_tx, mut peer_rx) = mpsc::channel::<SocketAddr>(256);

    // Spawn inbound peer acceptor.
    let accept_swarm = Arc::clone(&swarm);
    let accept_cancel = progress.cancel_receiver();
    let accept_enc = options.bt_encryption;
    let accept_ih = meta.info_hash;
    let accept_max_peers = options.bt_max_peers.max(1);
    let accept_active = Arc::clone(&active_peers);
    let accept_handle = tokio::spawn(async move {
        let mut cancel = accept_cancel;
        loop {
            tokio::select! {
                _ = cancel.changed() => break,
                res = listener.accept() => {
                    if let Ok((stream, addr)) = res {
                        if accept_active.load(Ordering::Relaxed) >= accept_max_peers {
                            drop(stream);
                            continue;
                        }
                        let s = Arc::clone(&accept_swarm);
                        tokio::spawn(async move {
                            if let Ok(peer_stream) = accept_peer_stream(stream, &accept_ih, accept_enc).await {
                                let _ = run_peer_session(s, peer_stream, false, Some(addr), None).await;
                            }
                        });
                    }
                }
            }
        }
    });

    // Spawn Local Peer Discovery (LPD) strictly for non-private torrents.
    let lpd_handle = if !meta.private && options.bt_enable_lpd {
        let lpd_ih = meta.info_hash;
        let lpd_tx = peer_tx.clone();
        let lpd_cancel = progress.cancel_receiver();
        Some(tokio::spawn(async move {
            run_lpd_loop(lpd_ih, listen_port, lpd_tx, lpd_cancel).await;
        }))
    } else {
        None
    };

    // Spawn BEP-19 Web-Seeding workers if url-list is present.
    let mut webseed_handles = Vec::new();
    if !meta.url_list.is_empty() {
        for seed_url in &meta.url_list {
            let s = Arc::clone(&swarm);
            let url_str = seed_url.clone();
            let opts = options.clone();
            webseed_handles.push(tokio::spawn(async move {
                let _ = run_webseed_worker(s, &url_str, &opts).await;
            }));
        }
    }

    // Spawn tracker announce & DHT discovery task.
    let disc_swarm = Arc::clone(&swarm);
    let disc_opts = options.clone();
    let disc_peer_tx = peer_tx.clone();
    let disc_handle = tokio::spawn(async move {
        run_discovery_loop(disc_swarm, disc_opts, listen_port, disc_peer_tx).await;
    });

    // Spawn peer connector coordinator with bounded candidate backlog when max_peers is saturated.
    let conn_swarm = Arc::clone(&swarm);
    let max_peers = options.bt_max_peers.max(1);
    let conn_peer_tx = peer_tx.clone();
    let conn_cancel = progress.cancel_receiver();
    let conn_enc = options.bt_encryption;
    let conn_ih = meta.info_hash;
    let conn_active = Arc::clone(&active_peers);
    let conn_slot_freed = Arc::clone(&peer_slot_freed);
    let conn_handle = tokio::spawn(async move {
        let in_flight_addrs = Arc::new(Mutex::new(HashSet::<SocketAddr>::new()));
        let cooldowns = Arc::new(Mutex::new(HashMap::<SocketAddr, Instant>::new()));
        let mut pending = VecDeque::<SocketAddr>::new();
        let mut pending_set = HashSet::<SocketAddr>::new();
        let mut cancel = conn_cancel;

        loop {
            while conn_active.load(Ordering::Relaxed) < max_peers {
                let Some(addr) = pending.pop_front() else {
                    break;
                };
                pending_set.remove(&addr);
                {
                    let mut active_set = in_flight_addrs.lock().await;
                    if active_set.contains(&addr) {
                        continue;
                    }
                    let cd_guard = cooldowns.lock().await;
                    if cd_guard
                        .get(&addr)
                        .is_some_and(|until| Instant::now() < *until)
                    {
                        continue;
                    }
                    active_set.insert(addr);
                }
                let s = Arc::clone(&conn_swarm);
                let ptx = conn_peer_tx.clone();
                let active_set_c = Arc::clone(&in_flight_addrs);
                let cooldowns_c = Arc::clone(&cooldowns);
                tokio::spawn(async move {
                    let Ok(Ok(stream)) =
                        tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(addr))
                            .await
                    else {
                        cooldowns_c
                            .lock()
                            .await
                            .insert(addr, Instant::now() + Duration::from_secs(2));
                        active_set_c.lock().await.remove(&addr);
                        return;
                    };
                    match conn_enc {
                        BtEncryptionMode::Disable => {
                            let _ = run_peer_session(
                                s,
                                PeerStream::Plain(stream),
                                true,
                                Some(addr),
                                Some(ptx),
                            )
                            .await;
                        }
                        BtEncryptionMode::Require => {
                            if let Ok(Ok(ps)) = tokio::time::timeout(
                                Duration::from_secs(6),
                                negotiate_outbound_mse(stream, &conn_ih),
                            )
                            .await
                            {
                                let _ = run_peer_session(s, ps, true, Some(addr), Some(ptx)).await;
                            }
                        }
                        BtEncryptionMode::Auto => {
                            if run_peer_session(
                                Arc::clone(&s),
                                PeerStream::Plain(stream),
                                true,
                                Some(addr),
                                Some(ptx.clone()),
                            )
                            .await
                            .is_err()
                                && let Ok(Ok(retry_stream)) = tokio::time::timeout(
                                    Duration::from_secs(6),
                                    TcpStream::connect(addr),
                                )
                                .await
                                && let Ok(Ok(ps)) = tokio::time::timeout(
                                    Duration::from_secs(6),
                                    negotiate_outbound_mse(retry_stream, &conn_ih),
                                )
                                .await
                            {
                                let _ = run_peer_session(s, ps, true, Some(addr), Some(ptx)).await;
                            }
                        }
                    }
                    cooldowns_c
                        .lock()
                        .await
                        .insert(addr, Instant::now() + Duration::from_secs(2));
                    active_set_c.lock().await.remove(&addr);
                });
            }

            tokio::select! {
                _ = cancel.changed() => break,
                _ = conn_slot_freed.notified(), if !pending.is_empty() => {}
                maybe_addr = peer_rx.recv() => {
                    let Some(addr) = maybe_addr else { break };
                    if pending.len() < 512 && pending_set.insert(addr) {
                        pending.push_back(addr);
                    }
                }
            }
        }
    });

    // Main completion & seeding monitor loop.
    let mut completed_at: Option<Instant> = None;
    let mut announced_complete = false;
    let res = loop {
        if progress.is_cancelled() {
            let (disk_to_flush, maybe_json, ctrl) = {
                let guard = swarm.lock().await;
                (
                    guard.disk.clone(),
                    guard.store.encode_state().ok(),
                    guard.control_path.clone(),
                )
            };
            if let Some(json) = maybe_json {
                let _ = PieceStore::write_state_async(&ctrl, json).await;
            }
            let _ = disk_to_flush.flush_async().await;
            break Err(StacyError::Cancelled);
        }

        let (done, wanted_bytes, uploaded) = {
            let guard = swarm.lock().await;
            (
                guard.store.is_complete(),
                guard.store.wanted_bytes(),
                guard.uploaded_bytes,
            )
        };

        if done {
            if !announced_complete {
                announced_complete = true;
                completed_at = Some(Instant::now());
                PieceStore::remove_state_async(&control_path).await;
                let (disk_to_flush, tiers, ih, pid) = {
                    let guard = swarm.lock().await;
                    (
                        guard.disk.clone(),
                        guard.meta.announce_tiers.clone(),
                        guard.meta.info_hash,
                        guard.peer_id,
                    )
                };
                let _ = disk_to_flush.flush_async().await;
                for tier in &tiers {
                    for tr in tier {
                        let _ = announce_tracker(
                            tr,
                            &ih,
                            &pid,
                            listen_port,
                            uploaded,
                            wanted_bytes,
                            0,
                            TrackerEvent::Completed,
                            options,
                        )
                        .await;
                    }
                }
            }

            if let Some(done_at) = completed_at
                && should_stop_seeding(options, done_at, uploaded, wanted_bytes)
            {
                break Ok(());
            }
        }

        tokio::time::sleep(Duration::from_millis(200)).await;
    };

    accept_handle.abort();
    disc_handle.abort();
    conn_handle.abort();
    if let Some(h) = lpd_handle {
        h.abort();
    }
    for h in webseed_handles {
        h.abort();
    }

    // Notify trackers cleanly that this session stopped (bounded timeout).
    let (tiers, ih, pid, uploaded, downloaded, wanted) = {
        let guard = swarm.lock().await;
        (
            guard.meta.announce_tiers.clone(),
            guard.meta.info_hash,
            guard.peer_id,
            guard.uploaded_bytes,
            guard.store.completed_bytes(),
            guard.store.wanted_bytes(),
        )
    };
    let left = wanted.saturating_sub(downloaded);
    if !tiers.is_empty() {
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            for tier in &tiers {
                for tr in tier {
                    if announce_tracker(
                        tr,
                        &ih,
                        &pid,
                        listen_port,
                        uploaded,
                        downloaded,
                        left,
                        TrackerEvent::Stopped,
                        options,
                    )
                    .await
                    .is_ok()
                    {
                        break;
                    }
                }
            }
        })
        .await;
    }

    res
}

fn should_stop_seeding(
    options: &TransferOptions,
    completed_at: Instant,
    uploaded: u64,
    wanted_bytes: u64,
) -> bool {
    let time_met = options
        .seed_time_secs
        .is_some_and(|secs| completed_at.elapsed() >= Duration::from_secs(secs));
    let ratio_met = options.seed_ratio.is_some_and(|target| {
        if wanted_bytes == 0 {
            true
        } else {
            (uploaded as f64) / (wanted_bytes as f64) >= target
        }
    });

    match (options.seed_time_secs, options.seed_ratio) {
        (Some(_), Some(_)) => time_met || ratio_met,
        (Some(_), None) => time_met,
        (None, Some(_)) => ratio_met,
        (None, None) => false, // Seed indefinitely until user cancels.
    }
}

fn verify_existing_pieces(store: &mut PieceStore, disk: &DiskBackend) {
    for idx in 0..store.num_pieces() {
        if !store.is_wanted(idx) {
            continue;
        }
        if let Some((off, len)) = store.layout().piece_range(idx)
            && let Ok(bytes) = disk.read_at(off, len as usize)
            && store.verify_piece_data(idx, &bytes).is_ok()
        {
            store.mark_verified(idx);
        }
    }
}

async fn run_discovery_loop(
    swarm: Arc<Mutex<SwarmState>>,
    options: TransferOptions,
    listen_port: u16,
    peer_tx: mpsc::Sender<SocketAddr>,
) {
    let (meta, peer_id) = {
        let g = swarm.lock().await;
        (g.meta.clone(), g.peer_id)
    };

    let mut last_dht_query: Option<Instant> = None;
    let mut first = true;
    loop {
        if options.enable_dht
            && !meta.private
            && last_dht_query.is_none_or(|t| t.elapsed() >= Duration::from_secs(300))
        {
            let mut dht = DhtDiscovery::load_or_new_async().await;
            if let Ok(peers) = dht
                .find_peers(&meta.info_hash, &meta.dht_nodes, options.dht_listen_port)
                .await
            {
                for p in peers {
                    let _ = peer_tx.send(p).await;
                }
            }
            last_dht_query = Some(Instant::now());
        }
        let (uploaded, downloaded, left, cancelled) = {
            let g = swarm.lock().await;
            let done = g.store.completed_bytes();
            let total = g.store.wanted_bytes();
            (
                g.uploaded_bytes,
                done,
                total.saturating_sub(done),
                g.progress.is_cancelled(),
            )
        };
        if cancelled {
            break;
        }

        let event = if first {
            first = false;
            TrackerEvent::Started
        } else {
            TrackerEvent::None
        };

        let mut interval = 60u64;
        for tier in &meta.announce_tiers {
            for tr in tier {
                if let Ok(resp) = announce_tracker(
                    tr,
                    &meta.info_hash,
                    &peer_id,
                    listen_port,
                    uploaded,
                    downloaded,
                    left,
                    event,
                    &options,
                )
                .await
                {
                    interval = resp.interval.min(300);
                    for p in resp.peers {
                        let _ = peer_tx.send(p).await;
                    }
                    break;
                }
            }
        }

        let sleep_secs = {
            let g = swarm.lock().await;
            if !g.store.is_complete() && g.active_peers.load(Ordering::Relaxed) == 0 {
                interval.min(3)
            } else {
                interval
            }
        };
        tokio::time::sleep(Duration::from_secs(sleep_secs)).await;
    }
}
