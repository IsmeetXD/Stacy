use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rand::RngExt;
use stacy_core::{BtEncryptionMode, Result, StacyError};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, mpsc};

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
    have_rx: tokio::sync::broadcast::Receiver<u32>,
    private_torrent: bool,
}

async fn negotiate_peer_extensions(
    swarm: &Arc<Mutex<SwarmState>>,
    stream: &mut PeerStream,
    outbound: bool,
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
        have_rx,
        private_torrent,
    })
}

const MAX_IN_FLIGHT_PIECES: usize = 3;

async fn claim_and_request_piece<W: tokio::io::AsyncWrite + Unpin>(
    swarm: &Arc<Mutex<SwarmState>>,
    peer_have: &[bool],
    in_flight: &[ActivePiece],
    writer: &mut W,
) -> Result<Option<ActivePiece>> {
    let claim = {
        let mut g = swarm.lock().await;
        let missing_cnt = (0..g.store.num_pieces())
            .filter(|&i| {
                g.store.is_wanted(i) && g.store.status(i) == stacy_core::PieceStatus::Missing
            })
            .count();
        let SwarmState { store, rarity, .. } = &mut *g;
        let candidate = store.claim_for_peer(peer_have, rarity, missing_cnt == 0);
        candidate.filter(|(idx, _, _)| !in_flight.iter().any(|p| p.idx == *idx))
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

async fn handle_piece_block(
    swarm: &Arc<Mutex<SwarmState>>,
    in_flight: &mut Vec<ActivePiece>,
    index: u32,
    begin: u32,
    data: &[u8],
    session_dl_bytes: &mut u64,
) -> Result<()> {
    let Some(pos) = in_flight.iter().position(|p| p.idx == index as usize) else {
        return Ok(());
    };

    let b_idx = begin / BLOCK_SIZE;
    let start = begin as usize;
    let is_complete = {
        let active = &mut in_flight[pos];
        if let Some(end) = start.checked_add(data.len())
            && end <= active.buf.len()
        {
            let dl_lim = swarm.lock().await.dl_limiter.clone();
            dl_lim.acquire(data.len()).await;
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

async fn serve_piece_request<W: tokio::io::AsyncWrite + Unpin>(
    swarm: &Arc<Mutex<SwarmState>>,
    writer: &mut W,
    am_choking: bool,
    supports_fast: bool,
    index: u32,
    begin: u32,
    length: u32,
) -> Result<()> {
    if am_choking {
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
    if length > 128 * 1024 {
        return Ok(());
    }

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
        let block = disk.read_at_async(abs_off, length as usize).await?;
        ul_lim.acquire(block.len()).await;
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
    pex_tx: Option<mpsc::Sender<SocketAddr>>,
) -> Result<()> {
    {
        let mut g = swarm.lock().await;
        g.active_peers += 1;
        g.progress.set_connections(g.active_peers);
    }
    let _guard = PeerDisconnectGuard {
        swarm: Arc::clone(&swarm),
    };

    let PeerSessionInit {
        remote_hs,
        num_pieces,
        mut have_rx,
        private_torrent,
    } = negotiate_peer_extensions(&swarm, &mut stream, outbound).await?;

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
    let mut in_flight: Vec<ActivePiece> = Vec::with_capacity(MAX_IN_FLIGHT_PIECES);

    let (mut reader, mut writer) = tokio::io::split(stream);

    let loop_res: Result<()> = loop {
        while !peer_choking && in_flight.len() < MAX_IN_FLIGHT_PIECES {
            match claim_and_request_piece(&swarm, &peer_have, &in_flight, &mut writer).await {
                Ok(Some(piece)) => in_flight.push(piece),
                Ok(None) => break,
                Err(e) => {
                    for p in in_flight.drain(..) {
                        swarm.lock().await.store.mark_missing(p.idx);
                    }
                    return Err(e);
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
            Ok(have_idx) = have_rx.recv() => {
                if let Some(pos) = in_flight.iter().position(|p| p.idx == have_idx as usize) {
                    let completed_elsewhere = in_flight.swap_remove(pos);
                    if let Err(e) = cancel_unreceived_blocks(&completed_elsewhere, &mut writer).await {
                        break Err(e);
                    }
                }
                if let Err(e) = write_message(&mut writer, &PeerMessage::Have(have_idx)).await {
                    break Err(e);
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
                        peer_have.fill(false);
                        Ok(())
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
                            index,
                            begin,
                            &data,
                            &mut session_dl_bytes,
                        )
                        .await
                    }
                    PeerMessage::Request { index, begin, length } => {
                        serve_piece_request(
                            &swarm,
                            &mut writer,
                            am_choking,
                            remote_hs.supports_fast,
                            index,
                            begin,
                            length,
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

    if !in_flight.is_empty() {
        let mut g = swarm.lock().await;
        for p in in_flight {
            g.store.mark_missing(p.idx);
        }
    }
    loop_res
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
