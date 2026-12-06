use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::RngExt;
use stacy_core::{
    BtEncryptionMode, DiskBackend, PieceStore, ProgressHandle, RateLimiter, Result, StacyError,
    TransferOptions, sha1_raw,
};
use stacy_http::{build_client, download_range};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, broadcast, mpsc};
use url::Url;

use crate::dht::DhtDiscovery;
use crate::lpd::run_lpd_loop;
use crate::magnet::MagnetLink;
use crate::metainfo::TorrentMeta;
use crate::mse::{PeerStream, negotiate_inbound_mse, negotiate_outbound_mse};
use crate::tracker::{TrackerEvent, announce_tracker};
use crate::wire::{
    BLOCK_SIZE, Handshake, METADATA_PIECE_SIZE, PeerMessage, UtMetadataMsg, decode_bitfield,
    decode_ext_handshake, decode_ut_metadata_msg, decode_ut_pex_added, encode_bitfield,
    encode_ext_handshake, encode_ut_metadata_data, encode_ut_metadata_request, encode_ut_pex_added,
    read_handshake, read_message, write_handshake, write_message,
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
        let mut dht = DhtDiscovery::load_or_new();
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

    for addr in candidates.into_iter().take(options.bt_max_peers.max(10)) {
        if progress.is_cancelled() {
            return Err(StacyError::Cancelled);
        }
        if let Ok(raw_info) =
            fetch_metadata_from_peer(addr, magnet.info_hash, peer_id, options.timeout_secs).await
            && let Ok(meta) = TorrentMeta::from_info_bytes(
                &raw_info,
                magnet.info_hash,
                magnet.trackers.clone(),
                magnet.web_seeds.clone(),
            )
        {
            return Ok(meta);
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
            } else if ext_id == 1
                && let Ok(UtMetadataMsg::Data {
                    piece,
                    total_size: tsz,
                    data,
                }) = decode_ut_metadata_msg(&payload)
            {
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
        }
    }

    Err(StacyError::Protocol(
        "Timed out fetching metadata".to_string(),
    ))
}

struct SwarmState {
    store: PieceStore,
    rarity: Vec<usize>,
    have_tx: broadcast::Sender<u32>,
    meta: TorrentMeta,
    peer_id: [u8; 20],
    disk: DiskBackend,
    control_path: PathBuf,
    dl_limiter: RateLimiter,
    ul_limiter: RateLimiter,
    progress: ProgressHandle,
    last_save: Instant,
    uploaded_bytes: u64,
    active_peers: usize,
    known_peers: Vec<SocketAddr>,
}

impl SwarmState {
    fn save_if_due(&mut self) {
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
    std::fs::create_dir_all(&options.dir)?;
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
        store.load_state(&control_path).unwrap_or(false)
    } else {
        false
    };

    disk.prepare(options.allocation_mode, options.allow_overwrite, resumed)?;

    if options.bt_seed_unverified {
        store.mark_all_verified();
    } else if !resumed && options.auto_continue {
        // Verify any pre-existing file blocks against SHA-1 hashes so seeding/resume works smoothly.
        verify_existing_pieces(&mut store, &disk);
    }

    progress.set_info_hash(meta.info_hash_hex());
    progress.set_total_length(store.wanted_bytes());
    progress.set_completed_length(store.completed_bytes());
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
        active_peers: 0,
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
    let accept_handle = tokio::spawn(async move {
        let mut cancel = accept_cancel;
        loop {
            tokio::select! {
                _ = cancel.changed() => break,
                res = listener.accept() => {
                    if let Ok((stream, addr)) = res {
                        let s = Arc::clone(&accept_swarm);
                        tokio::spawn(async move {
                            {
                                let mut g = s.lock().await;
                                if g.known_peers.len() < 256 && !g.known_peers.contains(&addr) {
                                    g.known_peers.push(addr);
                                }
                            }
                            if let Ok(peer_stream) = accept_peer_stream(stream, &accept_ih, accept_enc).await {
                                let _ = run_peer_session(s, peer_stream, false, None).await;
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

    // Spawn peer connector coordinator.
    let conn_swarm = Arc::clone(&swarm);
    let max_peers = options.bt_max_peers.max(1);
    let conn_peer_tx = peer_tx.clone();
    let conn_cancel = progress.cancel_receiver();
    let conn_enc = options.bt_encryption;
    let conn_ih = meta.info_hash;
    let conn_handle = tokio::spawn(async move {
        let mut known = HashSet::new();
        let mut cancel = conn_cancel;
        loop {
            tokio::select! {
                _ = cancel.changed() => break,
                maybe_addr = peer_rx.recv() => {
                    let Some(addr) = maybe_addr else { break };
                    if !known.insert(addr) {
                        continue;
                    }
                    let active = conn_swarm.lock().await.active_peers;
                    if active >= max_peers {
                        continue;
                    }
                    let s = Arc::clone(&conn_swarm);
                    let ptx = conn_peer_tx.clone();
                    tokio::spawn(async move {
                        let Ok(Ok(stream)) = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(addr)).await else {
                            return;
                        };
                        {
                            let mut g = s.lock().await;
                            if g.known_peers.len() < 256 && !g.known_peers.contains(&addr) {
                                g.known_peers.push(addr);
                            }
                        }
                        match conn_enc {
                            BtEncryptionMode::Disable => {
                                let _ = run_peer_session(s, PeerStream::Plain(stream), true, Some(ptx)).await;
                            }
                            BtEncryptionMode::Require => {
                                if let Ok(ps) = tokio::time::timeout(Duration::from_secs(6), negotiate_outbound_mse(stream, &conn_ih)).await
                                    && let Ok(ps) = ps
                                {
                                    let _ = run_peer_session(s, ps, true, Some(ptx)).await;
                                }
                            }
                            BtEncryptionMode::Auto => {
                                if run_peer_session(Arc::clone(&s), PeerStream::Plain(stream), true, Some(ptx.clone())).await.is_err()
                                    && let Ok(Ok(retry_stream)) = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(addr)).await
                                    && let Ok(Ok(ps)) = tokio::time::timeout(Duration::from_secs(6), negotiate_outbound_mse(retry_stream, &conn_ih)).await
                                {
                                    let _ = run_peer_session(s, ps, true, Some(ptx)).await;
                                }
                            }
                        }
                    });
                }
            }
        }
    });

    // Main completion & seeding monitor loop.
    let mut completed_at: Option<Instant> = None;
    let mut announced_complete = false;
    let res = loop {
        if progress.is_cancelled() {
            let guard = swarm.lock().await;
            let _ = guard.disk.flush();
            let _ = guard.store.save_state(&guard.control_path);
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
                PieceStore::remove_state(&control_path);
                let guard = swarm.lock().await;
                let _ = guard.disk.flush();
                let tiers = guard.meta.announce_tiers.clone();
                let ih = guard.meta.info_hash;
                let pid = guard.peer_id;
                drop(guard);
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

            if should_stop_seeding(options, completed_at.unwrap(), uploaded, wanted_bytes) {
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
            let mut dht = DhtDiscovery::load_or_new();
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

        tokio::time::sleep(Duration::from_secs(interval)).await;
    }
}

async fn accept_peer_stream(
    stream: TcpStream,
    info_hash: &[u8; 20],
    mode: BtEncryptionMode,
) -> Result<PeerStream> {
    let mut peek_buf = [0u8; 20];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.peek(&mut peek_buf))
        .await
        .map_err(|_| StacyError::Protocol("Inbound peek timeout".to_string()))??;
    let is_plain_bt = n >= 20 && peek_buf[0] == 19 && &peek_buf[1..20] == b"BitTorrent protocol";
    match mode {
        BtEncryptionMode::Disable => {
            if is_plain_bt {
                Ok(PeerStream::Plain(stream))
            } else {
                Err(StacyError::Protocol(
                    "Encrypted peer rejected because --bt-encryption=disable".to_string(),
                ))
            }
        }
        BtEncryptionMode::Require => {
            if is_plain_bt {
                Err(StacyError::Protocol(
                    "Plaintext peer rejected because --bt-encryption=require".to_string(),
                ))
            } else {
                negotiate_inbound_mse(stream, info_hash).await
            }
        }
        BtEncryptionMode::Auto => {
            if is_plain_bt {
                Ok(PeerStream::Plain(stream))
            } else {
                negotiate_inbound_mse(stream, info_hash).await
            }
        }
    }
}

async fn run_peer_session(
    swarm: Arc<Mutex<SwarmState>>,
    mut stream: PeerStream,
    outbound: bool,
    pex_tx: Option<mpsc::Sender<SocketAddr>>,
) -> Result<()> {
    let (
        info_hash,
        peer_id,
        bitfield_bytes,
        raw_info_len,
        mut have_rx,
        private_torrent,
        is_complete,
        is_empty,
    ) = {
        let mut g = swarm.lock().await;
        g.active_peers += 1;
        g.progress.set_connections(g.active_peers);
        let bf_bits = g.store.bitfield();
        let complete = !bf_bits.is_empty() && bf_bits.iter().all(|&b| b);
        let empty = bf_bits.iter().all(|&b| !b);
        let bf = encode_bitfield(&bf_bits);
        (
            g.meta.info_hash,
            g.peer_id,
            bf,
            g.meta.raw_info.len(),
            g.have_tx.subscribe(),
            g.meta.private,
            complete,
            empty,
        )
    };

    let _guard = PeerDisconnectGuard {
        swarm: Arc::clone(&swarm),
    };

    let local_hs = Handshake::new(info_hash, peer_id);
    if outbound {
        write_handshake(&mut stream, &local_hs).await?;
    }
    let remote_hs = tokio::time::timeout(Duration::from_secs(8), read_handshake(&mut stream))
        .await
        .map_err(|_| StacyError::Protocol("Handshake timeout".to_string()))??;
    if !outbound {
        write_handshake(&mut stream, &local_hs).await?;
    }

    if remote_hs.info_hash != info_hash || remote_hs.peer_id == peer_id {
        return Err(StacyError::Protocol(
            "Peer info_hash mismatch or self-connection".to_string(),
        ));
    }

    if remote_hs.supports_extension {
        write_message(&mut stream, &encode_ext_handshake(Some(raw_info_len))).await?;
    }
    if remote_hs.supports_fast && is_complete {
        write_message(&mut stream, &PeerMessage::HaveAll).await?;
    } else if remote_hs.supports_fast && is_empty {
        write_message(&mut stream, &PeerMessage::HaveNone).await?;
    } else {
        write_message(&mut stream, &PeerMessage::Bitfield(bitfield_bytes)).await?;
    }
    // Unchoke initially so seeding starts promptly; optimistic choking ticker adjusts larger swarms.
    let mut am_choking = false;
    write_message(&mut stream, &PeerMessage::Unchoke).await?;

    let num_pieces = swarm.lock().await.store.num_pieces();
    let mut peer_have = vec![false; num_pieces];
    let mut peer_choking = true;
    let mut am_interested = false;
    let mut peer_ut_metadata: Option<u8> = None;
    let mut peer_ut_pex: Option<u8> = None;
    let mut pex_sent_count: usize = 0;
    let mut choke_tick = tokio::time::interval(Duration::from_secs(15));
    choke_tick.tick().await;
    let mut pex_tick = tokio::time::interval(Duration::from_secs(60));
    pex_tick.tick().await;
    let mut session_dl_bytes: u64 = 0;

    let mut current_piece: Option<(usize, u64, u64)> = None;
    let mut piece_buf: Vec<u8> = Vec::new();
    let mut received_blocks: HashSet<u32> = HashSet::new();
    let mut expected_blocks: usize = 0;

    let (mut reader, mut writer) = tokio::io::split(stream);

    loop {
        // Claim a new piece if unchoked and idle.
        if !peer_choking && current_piece.is_none() {
            let claim = {
                let mut g = swarm.lock().await;
                let missing_cnt = (0..g.store.num_pieces())
                    .filter(|&i| {
                        g.store.is_wanted(i)
                            && g.store.status(i) == stacy_core::PieceStatus::Missing
                    })
                    .count();
                let SwarmState { store, rarity, .. } = &mut *g;
                store.claim_for_peer(&peer_have, rarity, missing_cnt == 0)
            };

            if let Some((idx, off, len)) = claim {
                current_piece = Some((idx, off, len));
                piece_buf = vec![0u8; len as usize];
                received_blocks.clear();
                expected_blocks = (len as usize).div_ceil(BLOCK_SIZE as usize);

                let mut begin = 0u32;
                while (begin as u64) < len {
                    let req_len = BLOCK_SIZE.min((len - begin as u64) as u32);
                    write_message(
                        &mut writer,
                        &PeerMessage::Request {
                            index: idx as u32,
                            begin,
                            length: req_len,
                        },
                    )
                    .await?;
                    begin += req_len;
                }
            }
        }

        tokio::select! {
            _ = choke_tick.tick() => {
                let active_peers = swarm.lock().await.active_peers;
                // In larger swarms, rotate choking for idle peers unless optimistically selected.
                if active_peers > 4 {
                    let keep_unchoked = session_dl_bytes > 0 || rand::rng().random_bool(0.25);
                    if keep_unchoked && am_choking {
                        am_choking = false;
                        write_message(&mut writer, &PeerMessage::Unchoke).await?;
                    } else if !keep_unchoked && !am_choking {
                        am_choking = true;
                        write_message(&mut writer, &PeerMessage::Choke).await?;
                    }
                    session_dl_bytes = 0;
                }
            }
            _ = pex_tick.tick(), if !private_torrent && peer_ut_pex.is_some() => {
                if let Some(pex_id) = peer_ut_pex {
                    let new_peers: Vec<SocketAddr> = {
                        let g = swarm.lock().await;
                        if g.known_peers.len() > pex_sent_count {
                            g.known_peers[pex_sent_count..].to_vec()
                        } else {
                            Vec::new()
                        }
                    };
                    if !new_peers.is_empty() {
                        pex_sent_count += new_peers.len();
                        write_message(&mut writer, &encode_ut_pex_added(pex_id, &new_peers)).await?;
                    }
                }
            }
            Ok(have_idx) = have_rx.recv() => {
                write_message(&mut writer, &PeerMessage::Have(have_idx)).await?;
            }
            msg_res = tokio::time::timeout(Duration::from_secs(45), read_message(&mut reader)) => {
                let msg = msg_res.map_err(|_| StacyError::Protocol("Peer read timeout".to_string()))??;
                match msg {
                    PeerMessage::KeepAlive => {}
                    PeerMessage::Choke => {
                        peer_choking = true;
                        if let Some((idx, _, _)) = current_piece.take() {
                            swarm.lock().await.store.mark_missing(idx);
                        }
                    }
                    PeerMessage::Unchoke => {
                        peer_choking = false;
                    }
                    PeerMessage::Interested | PeerMessage::NotInterested | PeerMessage::Cancel { .. } | PeerMessage::Port(_) => {}
                    PeerMessage::SuggestPiece(_) | PeerMessage::AllowedFast(_) => {}
                    PeerMessage::HaveNone => {
                        peer_have.fill(false);
                    }
                    PeerMessage::HaveAll => {
                        let mut need_interest = false;
                        {
                            let mut g = swarm.lock().await;
                            for i in 0..num_pieces {
                                if !peer_have[i] {
                                    peer_have[i] = true;
                                    g.rarity[i] += 1;
                                    if g.store.is_wanted(i) && g.store.status(i) != stacy_core::PieceStatus::Verified {
                                        need_interest = true;
                                    }
                                }
                            }
                        }
                        if need_interest && !am_interested {
                            am_interested = true;
                            write_message(&mut writer, &PeerMessage::Interested).await?;
                        }
                    }
                    PeerMessage::RejectRequest { index, .. } => {
                        if let Some((cur_idx, _, _)) = current_piece
                            && index as usize == cur_idx
                        {
                            current_piece = None;
                            swarm.lock().await.store.mark_missing(cur_idx);
                        }
                    }
                    PeerMessage::Have(idx) => {
                        let i = idx as usize;
                        if i < peer_have.len() && !peer_have[i] {
                            peer_have[i] = true;
                            let mut g = swarm.lock().await;
                            g.rarity[i] += 1;
                            if !am_interested && g.store.is_wanted(i) && g.store.status(i) != stacy_core::PieceStatus::Verified {
                                am_interested = true;
                                drop(g);
                                write_message(&mut writer, &PeerMessage::Interested).await?;
                            }
                        }
                    }
                    PeerMessage::Bitfield(bytes) => {
                        let decoded = decode_bitfield(&bytes, num_pieces);
                        let mut need_interest = false;
                        {
                            let mut g = swarm.lock().await;
                            for (i, &has) in decoded.iter().enumerate() {
                                if has && !peer_have[i] {
                                    peer_have[i] = true;
                                    g.rarity[i] += 1;
                                    if g.store.is_wanted(i) && g.store.status(i) != stacy_core::PieceStatus::Verified {
                                        need_interest = true;
                                    }
                                }
                            }
                        }
                        if need_interest && !am_interested {
                            am_interested = true;
                            write_message(&mut writer, &PeerMessage::Interested).await?;
                        }
                    }
                    PeerMessage::Piece { index, begin, data } => {
                        if let Some((cur_idx, cur_off, cur_len)) = current_piece
                            && index as usize == cur_idx
                        {
                            let b_idx = begin / BLOCK_SIZE;
                            let start = begin as usize;
                            if let Some(end) = start.checked_add(data.len())
                                && end <= piece_buf.len()
                            {
                                let dl_lim = swarm.lock().await.dl_limiter.clone();
                                dl_lim.acquire(data.len()).await;
                                session_dl_bytes += data.len() as u64;
                                piece_buf[start..end].copy_from_slice(&data);
                                received_blocks.insert(b_idx);
                            }

                            if received_blocks.len() == expected_blocks {
                                let verify_ok = {
                                    let g = swarm.lock().await;
                                    g.store.verify_piece_data(cur_idx, &piece_buf).is_ok()
                                };
                                if verify_ok {
                                    let disk = swarm.lock().await.disk.clone();
                                    let to_write = std::mem::take(&mut piece_buf);
                                    tokio::task::spawn_blocking(move || disk.write_at(cur_off, &to_write))
                                        .await
                                        .map_err(|e| StacyError::Io(std::io::Error::other(e)))??;

                                    let mut g = swarm.lock().await;
                                    if g.store.status(cur_idx) != stacy_core::PieceStatus::Verified {
                                        g.store.mark_verified(cur_idx);
                                        g.progress.add_completed_bytes(cur_len);
                                        let _ = g.have_tx.send(cur_idx as u32);
                                        g.save_if_due();
                                    }
                                } else {
                                    swarm.lock().await.store.mark_missing(cur_idx);
                                }
                                current_piece = None;
                            }
                        }
                    }
                    PeerMessage::Request { index, begin, length } => {
                        if am_choking {
                            if remote_hs.supports_fast {
                                write_message(
                                    &mut writer,
                                    &PeerMessage::RejectRequest {
                                        index,
                                        begin,
                                        length,
                                    },
                                )
                                .await?;
                            }
                            continue;
                        }
                        if length <= 128 * 1024 {
                            let maybe_chunk = {
                                let g = swarm.lock().await;
                                let idx = index as usize;
                                if g.store.status(idx) == stacy_core::PieceStatus::Verified
                                    && let Some((p_off, p_len)) = g.store.layout().piece_range(idx)
                                    && (begin as u64) + (length as u64) <= p_len
                                {
                                    Some((g.disk.clone(), p_off + begin as u64, g.ul_limiter.clone()))
                                } else {
                                    None
                                }
                            };
                            if let Some((disk, abs_off, ul_lim)) = maybe_chunk {
                                let block = tokio::task::spawn_blocking(move || {
                                    disk.read_at(abs_off, length as usize)
                                })
                                .await
                                .map_err(|e| StacyError::Io(std::io::Error::other(e)))??;
                                ul_lim.acquire(block.len()).await;
                                let sent_len = block.len() as u64;
                                write_message(
                                    &mut writer,
                                    &PeerMessage::Piece {
                                        index,
                                        begin,
                                        data: block,
                                    },
                                )
                                .await?;
                                let mut g = swarm.lock().await;
                                g.uploaded_bytes += sent_len;
                                g.progress.add_uploaded_bytes(sent_len);
                            }
                        }
                    }
                    PeerMessage::Extended { ext_id, payload } => {
                        if ext_id == 0 {
                            if let Ok(info) = decode_ext_handshake(&payload) {
                                peer_ut_metadata = info.ut_metadata_id;
                                peer_ut_pex = info.ut_pex_id;
                            }
                        } else if ext_id == 1
                            && let Ok(UtMetadataMsg::Request { piece }) = decode_ut_metadata_msg(&payload)
                            && let Some(mid) = peer_ut_metadata
                        {
                            let raw_info = swarm.lock().await.meta.raw_info.clone();
                            if let Some(start) = piece.checked_mul(METADATA_PIECE_SIZE)
                                && start < raw_info.len()
                            {
                                let end = start.saturating_add(METADATA_PIECE_SIZE).min(raw_info.len());
                                let msg = encode_ut_metadata_data(
                                    mid,
                                    piece,
                                    raw_info.len(),
                                    &raw_info[start..end],
                                );
                                write_message(&mut writer, &msg).await?;
                            }
                        } else if ext_id == 2 && !private_torrent
                            && let Some(ref tx) = pex_tx
                        {
                            for p in decode_ut_pex_added(&payload) {
                                let _ = tx.try_send(p);
                            }
                        }
                    }
                }
            }
        }
    }
}

struct PeerDisconnectGuard {
    swarm: Arc<Mutex<SwarmState>>,
}

impl Drop for PeerDisconnectGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = self.swarm.try_lock() {
            g.active_peers = g.active_peers.saturating_sub(1);
            g.progress.set_connections(g.active_peers);
        }
    }
}

/// BEP-19 Web-Seeding worker: downloads pieces from HTTP(S) `url-list` into the shared `PieceStore`.
async fn run_webseed_worker(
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
                    tokio::task::spawn_blocking(move || disk.write_at(off, &data))
                        .await
                        .map_err(|e| StacyError::Io(std::io::Error::other(e)))??;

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
