use std::collections::BTreeMap;
use std::net::SocketAddr;

use stacy_core::{Result, StacyError};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::bencode::{BVal, decode, decode_prefix};
use crate::tracker::parse_compact_peers_v4;

pub const BT_PSTR: &[u8; 19] = b"BitTorrent protocol";
pub const BLOCK_SIZE: u32 = 16 * 1024;
pub const METADATA_PIECE_SIZE: usize = 16 * 1024;

#[derive(Debug, Clone)]
pub struct Handshake {
    pub info_hash: [u8; 20],
    pub peer_id: [u8; 20],
    pub supports_extension: bool,
    pub supports_dht: bool,
    pub supports_fast: bool,
}

impl Handshake {
    pub fn new(info_hash: [u8; 20], peer_id: [u8; 20]) -> Self {
        Self {
            info_hash,
            peer_id,
            supports_extension: true,
            supports_dht: true,
            supports_fast: true,
        }
    }

    pub fn encode(&self) -> [u8; 68] {
        let mut buf = [0u8; 68];
        buf[0] = 19;
        buf[1..20].copy_from_slice(BT_PSTR);
        if self.supports_extension {
            buf[25] |= 0x10;
        }
        if self.supports_dht {
            buf[27] |= 0x01;
        }
        if self.supports_fast {
            buf[27] |= 0x04;
        }
        buf[28..48].copy_from_slice(&self.info_hash);
        buf[48..68].copy_from_slice(&self.peer_id);
        buf
    }

    pub fn decode(buf: &[u8; 68]) -> Result<Self> {
        if buf[0] != 19 || &buf[1..20] != BT_PSTR {
            return Err(StacyError::Protocol(
                "Invalid BitTorrent protocol handshake".to_string(),
            ));
        }
        let mut info_hash = [0u8; 20];
        info_hash.copy_from_slice(&buf[28..48]);
        let mut peer_id = [0u8; 20];
        peer_id.copy_from_slice(&buf[48..68]);
        Ok(Self {
            info_hash,
            peer_id,
            supports_extension: (buf[25] & 0x10) != 0,
            supports_dht: (buf[27] & 0x01) != 0,
            supports_fast: (buf[27] & 0x04) != 0,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerMessage {
    KeepAlive,
    Choke,
    Unchoke,
    Interested,
    NotInterested,
    Have(u32),
    Bitfield(Vec<u8>),
    Request {
        index: u32,
        begin: u32,
        length: u32,
    },
    Piece {
        index: u32,
        begin: u32,
        data: Vec<u8>,
    },
    Cancel {
        index: u32,
        begin: u32,
        length: u32,
    },
    Port(u16),
    SuggestPiece(u32),
    HaveAll,
    HaveNone,
    RejectRequest {
        index: u32,
        begin: u32,
        length: u32,
    },
    AllowedFast(u32),
    Extended {
        ext_id: u8,
        payload: Vec<u8>,
    },
}

impl PeerMessage {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::KeepAlive => 0u32.to_be_bytes().to_vec(),
            Self::Choke => frame_simple(0, &[]),
            Self::Unchoke => frame_simple(1, &[]),
            Self::Interested => frame_simple(2, &[]),
            Self::NotInterested => frame_simple(3, &[]),
            Self::Have(idx) => frame_simple(4, &idx.to_be_bytes()),
            Self::Bitfield(bf) => frame_simple(5, bf),
            Self::Request {
                index,
                begin,
                length,
            } => {
                let mut body = Vec::with_capacity(12);
                body.extend_from_slice(&index.to_be_bytes());
                body.extend_from_slice(&begin.to_be_bytes());
                body.extend_from_slice(&length.to_be_bytes());
                frame_simple(6, &body)
            }
            Self::Piece { index, begin, data } => {
                let mut body = Vec::with_capacity(8 + data.len());
                body.extend_from_slice(&index.to_be_bytes());
                body.extend_from_slice(&begin.to_be_bytes());
                body.extend_from_slice(data);
                frame_simple(7, &body)
            }
            Self::Cancel {
                index,
                begin,
                length,
            } => {
                let mut body = Vec::with_capacity(12);
                body.extend_from_slice(&index.to_be_bytes());
                body.extend_from_slice(&begin.to_be_bytes());
                body.extend_from_slice(&length.to_be_bytes());
                frame_simple(8, &body)
            }
            Self::Port(p) => frame_simple(9, &p.to_be_bytes()),
            Self::SuggestPiece(idx) => frame_simple(13, &idx.to_be_bytes()),
            Self::HaveAll => frame_simple(14, &[]),
            Self::HaveNone => frame_simple(15, &[]),
            Self::RejectRequest {
                index,
                begin,
                length,
            } => {
                let mut body = Vec::with_capacity(12);
                body.extend_from_slice(&index.to_be_bytes());
                body.extend_from_slice(&begin.to_be_bytes());
                body.extend_from_slice(&length.to_be_bytes());
                frame_simple(16, &body)
            }
            Self::AllowedFast(idx) => frame_simple(17, &idx.to_be_bytes()),
            Self::Extended { ext_id, payload } => {
                let mut body = Vec::with_capacity(1 + payload.len());
                body.push(*ext_id);
                body.extend_from_slice(payload);
                frame_simple(20, &body)
            }
        }
    }
}

fn frame_simple(id: u8, body: &[u8]) -> Vec<u8> {
    let len = (1 + body.len()) as u32;
    let mut out = Vec::with_capacity(4 + 1 + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.push(id);
    out.extend_from_slice(body);
    out
}

pub async fn write_handshake<W: AsyncWrite + Unpin>(w: &mut W, hs: &Handshake) -> Result<()> {
    w.write_all(&hs.encode()).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_handshake<R: AsyncRead + Unpin>(r: &mut R) -> Result<Handshake> {
    let mut buf = [0u8; 68];
    r.read_exact(&mut buf).await?;
    Handshake::decode(&buf)
}

pub async fn write_message<W: AsyncWrite + Unpin>(w: &mut W, msg: &PeerMessage) -> Result<()> {
    w.write_all(&msg.encode()).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_message<R: AsyncRead + Unpin>(r: &mut R) -> Result<PeerMessage> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Ok(PeerMessage::KeepAlive);
    }
    if len > 4 * 1024 * 1024 {
        return Err(StacyError::Protocol(format!(
            "Peer message too large: {len} bytes"
        )));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    PeerMessage::decode_frame(&payload)
}

impl PeerMessage {
    pub fn decode_frame(payload: &[u8]) -> Result<Self> {
        if payload.is_empty() {
            return Ok(PeerMessage::KeepAlive);
        }
        let len = payload.len();
        let id = payload[0];
        let body = &payload[1..];

        match id {
            0 => Ok(PeerMessage::Choke),
            1 => Ok(PeerMessage::Unchoke),
            2 => Ok(PeerMessage::Interested),
            3 => Ok(PeerMessage::NotInterested),
            4 if body.len() == 4 => Ok(PeerMessage::Have(read_be_u32(body)?)),
            5 => Ok(PeerMessage::Bitfield(body.to_vec())),
            6 if body.len() == 12 => Ok(PeerMessage::Request {
                index: read_be_u32(&body[0..4])?,
                begin: read_be_u32(&body[4..8])?,
                length: read_be_u32(&body[8..12])?,
            }),
            7 if body.len() >= 8 => Ok(PeerMessage::Piece {
                index: read_be_u32(&body[0..4])?,
                begin: read_be_u32(&body[4..8])?,
                data: body[8..].to_vec(),
            }),
            8 if body.len() == 12 => Ok(PeerMessage::Cancel {
                index: read_be_u32(&body[0..4])?,
                begin: read_be_u32(&body[4..8])?,
                length: read_be_u32(&body[8..12])?,
            }),
            9 if body.len() == 2 => Ok(PeerMessage::Port(read_be_u16(body)?)),
            13 if body.len() == 4 => Ok(PeerMessage::SuggestPiece(read_be_u32(body)?)),
            14 if body.is_empty() => Ok(PeerMessage::HaveAll),
            15 if body.is_empty() => Ok(PeerMessage::HaveNone),
            16 if body.len() == 12 => Ok(PeerMessage::RejectRequest {
                index: read_be_u32(&body[0..4])?,
                begin: read_be_u32(&body[4..8])?,
                length: read_be_u32(&body[8..12])?,
            }),
            17 if body.len() == 4 => Ok(PeerMessage::AllowedFast(read_be_u32(body)?)),
            20 if !body.is_empty() => Ok(PeerMessage::Extended {
                ext_id: body[0],
                payload: body[1..].to_vec(),
            }),
            other => Err(StacyError::Protocol(format!(
                "Malformed or unsupported peer message id={other} len={len}"
            ))),
        }
    }
}

fn read_be_u16(slice: &[u8]) -> Result<u16> {
    let bytes: [u8; 2] = slice
        .try_into()
        .map_err(|_| StacyError::Protocol("Malformed peer wire u16 field".to_string()))?;
    Ok(u16::from_be_bytes(bytes))
}

fn read_be_u32(slice: &[u8]) -> Result<u32> {
    let bytes: [u8; 4] = slice
        .try_into()
        .map_err(|_| StacyError::Protocol("Malformed peer wire u32 field".to_string()))?;
    Ok(u32::from_be_bytes(bytes))
}

pub fn encode_bitfield(bits: &[bool]) -> Vec<u8> {
    let byte_len = bits.len().div_ceil(8);
    let mut out = vec![0u8; byte_len];
    for (i, &has) in bits.iter().enumerate() {
        if has {
            out[i / 8] |= 1 << (7 - (i % 8));
        }
    }
    out
}

pub fn decode_bitfield(bytes: &[u8], num_pieces: usize) -> Vec<bool> {
    let mut out = vec![false; num_pieces];
    for (i, slot) in out.iter_mut().enumerate() {
        if let Some(&b) = bytes.get(i / 8) {
            *slot = (b & (1 << (7 - (i % 8)))) != 0;
        }
    }
    out
}

#[derive(Debug, Clone, Default)]
pub struct ExtHandshakeInfo {
    pub ut_metadata_id: Option<u8>,
    pub ut_pex_id: Option<u8>,
    pub metadata_size: Option<usize>,
}

pub fn encode_ext_handshake(metadata_size: Option<usize>) -> PeerMessage {
    let mut m = BTreeMap::new();
    m.insert(b"ut_metadata".to_vec(), BVal::Int(1));
    m.insert(b"ut_pex".to_vec(), BVal::Int(2));

    let mut root = BTreeMap::new();
    root.insert(b"m".to_vec(), BVal::Dict(m));
    root.insert(b"v".to_vec(), BVal::Bytes(b"stacy/0.1".to_vec()));
    if let Some(sz) = metadata_size {
        root.insert(b"metadata_size".to_vec(), BVal::Int(sz as i64));
    }
    PeerMessage::Extended {
        ext_id: 0,
        payload: BVal::Dict(root).encode(),
    }
}

pub fn decode_ext_handshake(payload: &[u8]) -> Result<ExtHandshakeInfo> {
    let root = decode(payload)?;
    let mut info = ExtHandshakeInfo::default();
    if let Some(m) = root.dict_get(b"m") {
        info.ut_metadata_id = m
            .dict_get(b"ut_metadata")
            .and_then(|v| v.as_int())
            .and_then(|v| u8::try_from(v).ok())
            .filter(|&v| v > 0);
        info.ut_pex_id = m
            .dict_get(b"ut_pex")
            .and_then(|v| v.as_int())
            .and_then(|v| u8::try_from(v).ok())
            .filter(|&v| v > 0);
    }
    info.metadata_size = root
        .dict_get(b"metadata_size")
        .and_then(|v| v.as_int())
        .and_then(|v| usize::try_from(v).ok());
    Ok(info)
}

#[derive(Debug)]
pub enum UtMetadataMsg {
    Request {
        piece: usize,
    },
    Data {
        piece: usize,
        total_size: usize,
        data: Vec<u8>,
    },
    Reject {
        piece: usize,
    },
}

pub fn encode_ut_metadata_request(peer_ext_id: u8, piece: usize) -> PeerMessage {
    let mut d = BTreeMap::new();
    d.insert(b"msg_type".to_vec(), BVal::Int(0));
    d.insert(b"piece".to_vec(), BVal::Int(piece as i64));
    PeerMessage::Extended {
        ext_id: peer_ext_id,
        payload: BVal::Dict(d).encode(),
    }
}

pub fn encode_ut_metadata_data(
    peer_ext_id: u8,
    piece: usize,
    total_size: usize,
    chunk: &[u8],
) -> PeerMessage {
    let mut d = BTreeMap::new();
    d.insert(b"msg_type".to_vec(), BVal::Int(1));
    d.insert(b"piece".to_vec(), BVal::Int(piece as i64));
    d.insert(b"total_size".to_vec(), BVal::Int(total_size as i64));
    let mut payload = BVal::Dict(d).encode();
    payload.extend_from_slice(chunk);
    PeerMessage::Extended {
        ext_id: peer_ext_id,
        payload,
    }
}

pub fn decode_ut_metadata_msg(payload: &[u8]) -> Result<UtMetadataMsg> {
    let (hdr, rest) = decode_prefix(payload)?;
    let msg_type = hdr
        .dict_get(b"msg_type")
        .and_then(|v| v.as_int())
        .ok_or_else(|| StacyError::Protocol("ut_metadata missing msg_type".to_string()))?;
    let piece = hdr
        .dict_get(b"piece")
        .and_then(|v| v.as_int())
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| StacyError::Protocol("ut_metadata missing piece".to_string()))?;

    match msg_type {
        0 => Ok(UtMetadataMsg::Request { piece }),
        1 => {
            let total_size = hdr
                .dict_get(b"total_size")
                .and_then(|v| v.as_int())
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(rest.len());
            Ok(UtMetadataMsg::Data {
                piece,
                total_size,
                data: rest.to_vec(),
            })
        }
        2 => Ok(UtMetadataMsg::Reject { piece }),
        other => Err(StacyError::Protocol(format!(
            "Unknown ut_metadata msg_type {other}"
        ))),
    }
}

pub fn encode_ut_pex_added(peer_ext_id: u8, peers: &[SocketAddr]) -> PeerMessage {
    let mut added = Vec::new();
    let mut added_f = Vec::new();
    let mut added6 = Vec::new();
    let mut added6_f = Vec::new();
    for addr in peers.iter().take(50) {
        match addr {
            SocketAddr::V4(v4) => {
                added.extend_from_slice(&v4.ip().octets());
                added.extend_from_slice(&v4.port().to_be_bytes());
                added_f.push(0);
            }
            SocketAddr::V6(v6) => {
                added6.extend_from_slice(&v6.ip().octets());
                added6.extend_from_slice(&v6.port().to_be_bytes());
                added6_f.push(0);
            }
        }
    }
    let mut d = BTreeMap::new();
    d.insert(b"added".to_vec(), BVal::Bytes(added));
    d.insert(b"added.f".to_vec(), BVal::Bytes(added_f));
    if !added6.is_empty() {
        d.insert(b"added6".to_vec(), BVal::Bytes(added6));
        d.insert(b"added6.f".to_vec(), BVal::Bytes(added6_f));
    }
    PeerMessage::Extended {
        ext_id: peer_ext_id,
        payload: BVal::Dict(d).encode(),
    }
}

pub fn decode_ut_pex_added(payload: &[u8]) -> Vec<SocketAddr> {
    let mut peers = Vec::new();
    if let Ok(root) = decode(payload) {
        if let Some(added) = root.dict_get(b"added").and_then(|v| v.as_bytes()) {
            parse_compact_peers_v4(added, &mut peers);
        }
        if let Some(added6) = root.dict_get(b"added6").and_then(|v| v.as_bytes()) {
            crate::tracker::parse_compact_peers_v6(added6, &mut peers);
        }
    }
    peers
}
