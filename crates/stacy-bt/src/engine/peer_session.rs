use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rand::RngExt;
use stacy_core::{BtEncryptionMode, ProgressHandle, RateLimiter, Result, StacyError};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Notify, broadcast, mpsc};

use super::SwarmState;
use crate::mse::{PeerStream, negotiate_inbound_mse};
use crate::wire::{
    BLOCK_SIZE, Handshake, METADATA_PIECE_SIZE, PeerMessage, UtMetadataMsg, decode_bitfield,
    decode_ext_handshake, decode_ut_metadata_msg, decode_ut_pex_added, encode_bitfield,
    encode_ext_handshake, encode_ut_metadata_data, encode_ut_pex_added, read_handshake,
    read_message, write_handshake, write_message,
};

pub(super) async fn accept_peer_stream(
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
                tokio::time::timeout(
                    Duration::from_secs(8),
                    negotiate_inbound_mse(stream, info_hash),
                )
                .await
                .map_err(|_| StacyError::Protocol("Inbound MSE timeout".to_string()))?
            }
        }
        BtEncryptionMode::Auto => {
            if is_plain_bt {
                Ok(PeerStream::Plain(stream))
            } else {
                tokio::time::timeout(
                    Duration::from_secs(8),
                    negotiate_inbound_mse(stream, info_hash),
                )
                .await
                .map_err(|_| StacyError::Protocol("Inbound MSE timeout".to_string()))?
            }
        }
    }
}

struct ActivePiece {
    idx: usize,
    offset: u64,
    len: u64,
    buf: Vec<u8>,
    received_blocks: HashSet<u32>,
    expected_blocks: usize,
}

struct PeerSessionInit {
    remote_hs: Handshake,
    num_pieces: usize,
    piece_length: u64,
    have_rx: broadcast::Receiver<u32>,
    private_torrent: bool,
    dl_limiter: RateLimiter,
    ul_limiter: RateLimiter,
}

async fn negotiate_peer_extensions(
    swarm: &Arc<Mutex<SwarmState>>,
    stream: &mut PeerStream,
    outbound: bool,
    peer_addr: Option<SocketAddr>,
) -> Result<PeerSessionInit> {
    let (
        info_hash,
        peer_id,
        bitfield_bytes,
        raw_info_len,
        have_rx,
        private_torrent,
        is_complete,
        is_empty,
        num_pieces,
        piece_length,
        dl_limiter,
        ul_limiter,
    ) = {
        let g = swarm.lock().await;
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
            g.store.num_pieces(),
            g.meta.piece_length,
            g.dl_limiter.clone(),
            g.ul_limiter.clone(),
        )
    };

    let local_hs = Handshake::new(info_hash, peer_id);
    if outbound {
        write_handshake(stream, &local_hs).await?;
    }
    let remote_hs = tokio::time::timeout(Duration::from_secs(8), read_handshake(stream))
        .await
        .map_err(|_| StacyError::Protocol("Handshake timeout".to_string()))??;
    if !outbound {
        write_handshake(stream, &local_hs).await?;
    }

    if remote_hs.info_hash != info_hash || remote_hs.peer_id == peer_id {
        return Err(StacyError::Protocol(
            "Peer info_hash mismatch or self-connection".to_string(),
        ));
    }

    if let Some(addr) = peer_addr {
        let mut g = swarm.lock().await;
        if g.known_peers.len() < 256 && !g.known_peers.contains(&addr) {
            g.known_peers.push(addr);
        }
    }

    if remote_hs.supports_extension {
        write_message(stream, &encode_ext_handshake(Some(raw_info_len))).await?;
    }
    if remote_hs.supports_fast && is_complete {
        write_message(stream, &PeerMessage::HaveAll).await?;
    } else if remote_hs.supports_fast && is_empty {
        write_message(stream, &PeerMessage::HaveNone).await?;
    } else {
        write_message(stream, &PeerMessage::Bitfield(bitfield_bytes)).await?;
    }
    // Unchoke initially so seeding starts promptly; optimistic choking ticker adjusts larger swarms.
    write_message(stream, &PeerMessage::Unchoke).await?;

    Ok(PeerSessionInit {
        remote_hs,
        num_pieces,
        piece_length,
        have_rx,
        private_torrent,
        dl_limiter,
        ul_limiter,
    })
}

async fn claim_and_request_piece<W: tokio::io::AsyncWrite + Unpin>(
    swarm: &Arc<Mutex<SwarmState>>,
    peer_have: &[bool],
    in_flight: &[ActivePiece],
    writer: &mut W,
) -> Result<Option<ActivePiece>> {
    let exclude: Vec<usize> = in_flight.iter().map(|p| p.idx).collect();
    let claim = {
        let mut g = swarm.lock().await;
        let missing_cnt = (0..g.store.num_pieces())
            .filter(|&i| {
                g.store.is_wanted(i) && g.store.status(i) == stacy_core::PieceStatus::Missing
            })
            .count();
        let SwarmState { store, rarity, .. } = &mut *g;
        store.claim_for_peer_excluding(peer_have, rarity, missing_cnt == 0, &exclude)
    };

    let Some((idx, offset, len)) = claim else {
        return Ok(None);
    };

    let mut begin = 0u32;
    while (begin as u64) < len {
        let req_len = BLOCK_SIZE.min((len - begin as u64) as u32);
        write_message(
            writer,
            &PeerMessage::Request {
                index: idx as u32,
                begin,
                length: req_len,
            },
        )
        .await?;
        begin += req_len;
    }

    Ok(Some(ActivePiece {
        idx,
        offset,
        len,
        buf: vec![0u8; len as usize],
        received_blocks: HashSet::new(),
        expected_blocks: (len as usize).div_ceil(BLOCK_SIZE as usize),
    }))
}

async fn cancel_unreceived_blocks<W: tokio::io::AsyncWrite + Unpin>(
    active: &ActivePiece,
    writer: &mut W,
) -> Result<()> {
    let mut begin = 0u32;
    while (begin as u64) < active.len {
        let b_idx = begin / BLOCK_SIZE;
        let req_len = BLOCK_SIZE.min((active.len - begin as u64) as u32);
        if !active.received_blocks.contains(&b_idx) {
            write_message(
                writer,
                &PeerMessage::Cancel {
                    index: active.idx as u32,
                    begin,
                    length: req_len,
                },
            )
            .await?;
        }
        begin += req_len;
    }
    Ok(())
}

async fn mark_peer_pieces_and_interest<W: tokio::io::AsyncWrite + Unpin>(
    swarm: &Arc<Mutex<SwarmState>>,
    peer_have: &mut [bool],
    indices: impl Iterator<Item = usize>,
    am_interested: &mut bool,
    writer: &mut W,
) -> Result<()> {
    let mut need_interest = false;
    {
        let mut g = swarm.lock().await;
        for i in indices {
            if i < peer_have.len() && !peer_have[i] {
                peer_have[i] = true;
                g.rarity[i] += 1;
                if g.store.is_wanted(i) && g.store.status(i) != stacy_core::PieceStatus::Verified {
                    need_interest = true;
                }
            }
        }
    }
    if need_interest && !*am_interested {
        *am_interested = true;
        write_message(writer, &PeerMessage::Interested).await?;
    }
    Ok(())
}

async fn refresh_interest_if_satisfied<W: tokio::io::AsyncWrite + Unpin>(
    swarm: &Arc<Mutex<SwarmState>>,
    peer_have: &[bool],
    am_interested: &mut bool,
    writer: &mut W,
) -> Result<()> {
    if !*am_interested {
        return Ok(());
    }
    let still_interested = {
        let g = swarm.lock().await;
        peer_have.iter().enumerate().any(|(i, &has)| {
            has && g.store.is_wanted(i) && g.store.status(i) != stacy_core::PieceStatus::Verified
        })
    };
    if !still_interested {
        *am_interested = false;
        write_message(writer, &PeerMessage::NotInterested).await?;
    }
    Ok(())
}

async fn handle_piece_block(
    swarm: &Arc<Mutex<SwarmState>>,
    in_flight: &mut Vec<ActivePiece>,
    dl_limiter: &RateLimiter,
    index: u32,
    begin: u32,
    data: &[u8],
    session_dl_bytes: &mut u64,
) -> Result<()> {
    let Some(pos) = in_flight.iter().position(|p| p.idx == index as usize) else {
        return Ok(());
    };
    #[allow(clippy::manual_is_multiple_of)]
    if begin % BLOCK_SIZE != 0 {
        return Ok(());
    }

    let b_idx = begin / BLOCK_SIZE;
    let start = begin as usize;
    let is_complete = {
        let active = &mut in_flight[pos];
        let expected_block_len =
            BLOCK_SIZE.min((active.len.saturating_sub(begin as u64)) as u32) as usize;
        if data.len() != expected_block_len {
            return Ok(());
        }
        if let Some(end) = start.checked_add(data.len())
            && end <= active.buf.len()
        {
            dl_limiter.acquire(data.len()).await;
            *session_dl_bytes += data.len() as u64;
            active.buf[start..end].copy_from_slice(data);
            active.received_blocks.insert(b_idx);
        }
        active.received_blocks.len() == active.expected_blocks
    };

    if is_complete {
        let finished = in_flight.swap_remove(pos);
        let verify_ok = {
            let g = swarm.lock().await;
            g.store
                .verify_piece_data(finished.idx, &finished.buf)
                .is_ok()
        };
        if verify_ok {
            let disk = swarm.lock().await.disk.clone();
            disk.write_at_async(finished.offset, finished.buf).await?;

            let mut g = swarm.lock().await;
            if g.store.status(finished.idx) != stacy_core::PieceStatus::Verified {
                g.store.mark_verified(finished.idx);
                g.progress.add_completed_bytes(finished.len);
                let _ = g.have_tx.send(finished.idx as u32);
                g.save_if_due();
            }
        } else {
            swarm.lock().await.store.mark_missing(finished.idx);
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct BlockReq {
    index: u32,
    begin: u32,
    length: u32,
}

async fn serve_piece_request<W: tokio::io::AsyncWrite + Unpin>(
    swarm: &Arc<Mutex<SwarmState>>,
    writer: &mut W,
    ul_limiter: &RateLimiter,
    am_choking: bool,
    supports_fast: bool,
    req: BlockReq,
) -> Result<()> {
    let BlockReq {
        index,
        begin,
        length,
    } = req;
    if am_choking || length == 0 || length > 128 * 1024 {
        if supports_fast {
            write_message(
                writer,
                &PeerMessage::RejectRequest {
                    index,
                    begin,
                    length,
                },
            )
            .await?;
        }
        return Ok(());
    }

    let maybe_chunk = {
        let g = swarm.lock().await;
        let idx = index as usize;
        if g.store.status(idx) == stacy_core::PieceStatus::Verified
            && let Some((p_off, p_len)) = g.store.layout().piece_range(idx)
            && let Some(req_end) = (begin as u64).checked_add(length as u64)
            && req_end <= p_len
        {
            Some((g.disk.clone(), p_off + begin as u64))
        } else {
            None
        }
    };

    if let Some((disk, abs_off)) = maybe_chunk {
        let block = disk.read_at_async(abs_off, length as usize).await?;
        ul_limiter.acquire(block.len()).await;
        let sent_len = block.len() as u64;
        write_message(
            writer,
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
    } else if supports_fast {
        write_message(
            writer,
            &PeerMessage::RejectRequest {
                index,
                begin,
                length,
            },
        )
        .await?;
    }
    Ok(())
}

#[derive(Default)]
struct PeerExtIds {
    ut_metadata: Option<u8>,
    ut_pex: Option<u8>,
}

async fn handle_extended_msg<W: tokio::io::AsyncWrite + Unpin>(
    swarm: &Arc<Mutex<SwarmState>>,
    writer: &mut W,
    ext_id: u8,
    payload: &[u8],
    ext_ids: &mut PeerExtIds,
    private_torrent: bool,
    pex_tx: Option<&mpsc::Sender<SocketAddr>>,
) -> Result<()> {
    if ext_id == 0 {
        if let Ok(info) = decode_ext_handshake(payload) {
            ext_ids.ut_metadata = info.ut_metadata_id;
            ext_ids.ut_pex = info.ut_pex_id;
        }
    } else if ext_id == 1
        && let Ok(UtMetadataMsg::Request { piece }) = decode_ut_metadata_msg(payload)
        && let Some(mid) = ext_ids.ut_metadata
    {
        let raw_info = swarm.lock().await.meta.raw_info.clone();
        if let Some(start) = piece.checked_mul(METADATA_PIECE_SIZE)
            && start < raw_info.len()
        {
            let end = start
                .saturating_add(METADATA_PIECE_SIZE)
                .min(raw_info.len());
            let msg = encode_ut_metadata_data(mid, piece, raw_info.len(), &raw_info[start..end]);
            write_message(writer, &msg).await?;
        }
    } else if ext_id == 2
        && !private_torrent
        && let Some(tx) = pex_tx
    {
        for p in decode_ut_pex_added(payload) {
            let _ = tx.try_send(p);
        }
    }
    Ok(())
}

pub(super) async fn run_peer_session(
    swarm: Arc<Mutex<SwarmState>>,
    mut stream: PeerStream,
    outbound: bool,
    peer_addr: Option<SocketAddr>,
    pex_tx: Option<mpsc::Sender<SocketAddr>>,
) -> Result<()> {
    let (active_peers_atomic, peer_slot_freed, progress_handle) = {
        let g = swarm.lock().await;
        let cnt = g.active_peers.fetch_add(1, Ordering::Relaxed) + 1;
        g.progress.set_connections(cnt);
        (
            Arc::clone(&g.active_peers),
            Arc::clone(&g.peer_slot_freed),
            g.progress.clone(),
        )
    };
    let _guard = PeerDisconnectGuard {
        active_peers: active_peers_atomic.clone(),
        peer_slot_freed,
        progress: progress_handle,
    };

    let PeerSessionInit {
        remote_hs,
        num_pieces,
        piece_length,
        mut have_rx,
        private_torrent,
        dl_limiter,
        ul_limiter,
    } = negotiate_peer_extensions(&swarm, &mut stream, outbound, peer_addr).await?;

    let max_in_flight_pieces =
        ((64 * BLOCK_SIZE as u64) / piece_length.max(1)).clamp(1, 3) as usize;
    let mut am_choking = false;
    let mut peer_have = vec![false; num_pieces];
    let mut peer_choking = true;
    let mut am_interested = false;
    let mut ext_ids = PeerExtIds::default();
    let mut pex_sent_count: usize = 0;
    let mut choke_tick = tokio::time::interval(Duration::from_secs(15));
    choke_tick.tick().await;
    let mut pex_tick = tokio::time::interval(Duration::from_secs(60));
    pex_tick.tick().await;
    let mut session_dl_bytes: u64 = 0;
    let mut in_flight: Vec<ActivePiece> = Vec::with_capacity(max_in_flight_pieces);

    let (mut reader, mut writer) = tokio::io::split(stream);

    let loop_res: Result<()> = loop {
        while !peer_choking && in_flight.len() < max_in_flight_pieces {
            match claim_and_request_piece(&swarm, &peer_have, &in_flight, &mut writer).await {
                Ok(Some(piece)) => in_flight.push(piece),
                Ok(None) => break,
                Err(e) => {
                    let mut g = swarm.lock().await;
                    for p in in_flight.drain(..) {
                        g.store.mark_missing(p.idx);
                    }
                    for (i, &has) in peer_have.iter().enumerate() {
                        if has && i < g.rarity.len() {
                            g.rarity[i] = g.rarity[i].saturating_sub(1);
                        }
                    }
                    return Err(e);
                }
            }
        }

        tokio::select! {
            _ = choke_tick.tick() => {
                let active_peers = active_peers_atomic.load(Ordering::Relaxed);
                // In larger swarms, rotate choking for idle peers unless optimistically selected.
                if active_peers > 4 {
                    let keep_unchoked = session_dl_bytes > 0 || rand::rng().random_bool(0.25);
                    if keep_unchoked && am_choking {
                        am_choking = false;
                        if let Err(e) = write_message(&mut writer, &PeerMessage::Unchoke).await {
                            break Err(e);
                        }
                    } else if !keep_unchoked && !am_choking {
                        am_choking = true;
                        if let Err(e) = write_message(&mut writer, &PeerMessage::Choke).await {
                            break Err(e);
                        }
                    }
                    session_dl_bytes = 0;
                }
            }
            _ = pex_tick.tick(), if !private_torrent && ext_ids.ut_pex.is_some() => {
                if let Some(pex_id) = ext_ids.ut_pex {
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
                        if let Err(e) = write_message(&mut writer, &encode_ut_pex_added(pex_id, &new_peers)).await {
                            break Err(e);
                        }
                    }
                }
            }
            recv_res = have_rx.recv() => {
                match recv_res {
                    Ok(have_idx) => {
                        if let Some(pos) = in_flight.iter().position(|p| p.idx == have_idx as usize) {
                            let completed_elsewhere = in_flight.swap_remove(pos);
                            if let Err(e) = cancel_unreceived_blocks(&completed_elsewhere, &mut writer).await {
                                break Err(e);
                            }
                        }
                        if let Err(e) = write_message(&mut writer, &PeerMessage::Have(have_idx)).await {
                            break Err(e);
                        }
                        if let Err(e) = refresh_interest_if_satisfied(&swarm, &peer_have, &mut am_interested, &mut writer).await {
                            break Err(e);
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::debug!("Peer broadcast receiver lagged by {skipped} Have events");
                    }
                    Err(broadcast::error::RecvError::Closed) => break Ok(()),
                }
            }
            msg_res = tokio::time::timeout(Duration::from_secs(45), read_message(&mut reader)) => {
                let msg = match msg_res {
                    Ok(Ok(m)) => m,
                    Ok(Err(e)) => break Err(e),
                    Err(_) => break Err(StacyError::Protocol("Peer read timeout".to_string())),
                };
                let step_res: Result<()> = match msg {
                    PeerMessage::KeepAlive
                    | PeerMessage::Interested
                    | PeerMessage::NotInterested
                    | PeerMessage::Cancel { .. }
                    | PeerMessage::Port(_)
                    | PeerMessage::SuggestPiece(_)
                    | PeerMessage::AllowedFast(_) => Ok(()),
                    PeerMessage::Choke => {
                        peer_choking = true;
                        if !in_flight.is_empty() {
                            let mut g = swarm.lock().await;
                            for active in in_flight.drain(..) {
                                g.store.mark_missing(active.idx);
                            }
                        }
                        Ok(())
                    }
                    PeerMessage::Unchoke => {
                        peer_choking = false;
                        Ok(())
                    }
                    PeerMessage::HaveNone => {
                        let mut g = swarm.lock().await;
                        for (i, has) in peer_have.iter_mut().enumerate() {
                            if *has && i < g.rarity.len() {
                                g.rarity[i] = g.rarity[i].saturating_sub(1);
                                *has = false;
                            }
                        }
                        drop(g);
                        refresh_interest_if_satisfied(&swarm, &peer_have, &mut am_interested, &mut writer).await
                    }
                    PeerMessage::HaveAll => {
                        mark_peer_pieces_and_interest(
                            &swarm,
                            &mut peer_have,
                            0..num_pieces,
                            &mut am_interested,
                            &mut writer,
                        )
                        .await
                    }
                    PeerMessage::RejectRequest { index, .. } => {
                        if let Some(pos) = in_flight.iter().position(|p| p.idx == index as usize) {
                            let rejected = in_flight.swap_remove(pos);
                            swarm.lock().await.store.mark_missing(rejected.idx);
                        }
                        Ok(())
                    }
                    PeerMessage::Have(idx) => {
                        mark_peer_pieces_and_interest(
                            &swarm,
                            &mut peer_have,
                            std::iter::once(idx as usize),
                            &mut am_interested,
                            &mut writer,
                        )
                        .await
                    }
                    PeerMessage::Bitfield(bytes) => {
                        let decoded = decode_bitfield(&bytes, num_pieces);
                        mark_peer_pieces_and_interest(
                            &swarm,
                            &mut peer_have,
                            decoded.into_iter().enumerate().filter_map(|(i, has)| has.then_some(i)),
                            &mut am_interested,
                            &mut writer,
                        )
                        .await
                    }
                    PeerMessage::Piece { index, begin, data } => {
                        handle_piece_block(
                            &swarm,
                            &mut in_flight,
                            &dl_limiter,
                            index,
                            begin,
                            &data,
                            &mut session_dl_bytes,
                        )
                        .await?;
                        refresh_interest_if_satisfied(&swarm, &peer_have, &mut am_interested, &mut writer).await
                    }
                    PeerMessage::Request { index, begin, length } => {
                        serve_piece_request(
                            &swarm,
                            &mut writer,
                            &ul_limiter,
                            am_choking,
                            remote_hs.supports_fast,
                            BlockReq {
                                index,
                                begin,
                                length,
                            },
                        )
                        .await
                    }
                    PeerMessage::Extended { ext_id, payload } => {
                        handle_extended_msg(
                            &swarm,
                            &mut writer,
                            ext_id,
                            &payload,
                            &mut ext_ids,
                            private_torrent,
                            pex_tx.as_ref(),
                        )
                        .await
                    }
                };
                if let Err(e) = step_res {
                    break Err(e);
                }
            }
        }
    };

    {
        let mut g = swarm.lock().await;
        for p in in_flight {
            g.store.mark_missing(p.idx);
        }
        for (i, &has) in peer_have.iter().enumerate() {
            if has && i < g.rarity.len() {
                g.rarity[i] = g.rarity[i].saturating_sub(1);
            }
        }
    }
    loop_res
}

struct PeerDisconnectGuard {
    active_peers: Arc<AtomicUsize>,
    peer_slot_freed: Arc<Notify>,
    progress: ProgressHandle,
}

impl Drop for PeerDisconnectGuard {
    fn drop(&mut self) {
        let prev = self.active_peers.fetch_sub(1, Ordering::Relaxed);
        self.progress.set_connections(prev.saturating_sub(1));
        self.peer_slot_freed.notify_one();
    }
}
