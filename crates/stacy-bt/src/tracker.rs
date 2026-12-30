use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use rand::RngExt;
use stacy_core::{Result, StacyError, TransferOptions};
use stacy_http::build_client_async;
use tokio::net::UdpSocket;
use url::Url;

use crate::bencode::{BVal, decode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackerEvent {
    None,
    Started,
    Completed,
    Stopped,
}

impl TrackerEvent {
    fn as_str(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Started => Some("started"),
            Self::Completed => Some("completed"),
            Self::Stopped => Some("stopped"),
        }
    }

    fn as_udp_id(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Completed => 1,
            Self::Started => 2,
            Self::Stopped => 3,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TrackerResponse {
    pub interval: u64,
    pub peers: Vec<SocketAddr>,
}

pub fn percent_encode_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub async fn announce_tracker(
    tracker_url: &str,
    info_hash: &[u8; 20],
    peer_id: &[u8; 20],
    port: u16,
    uploaded: u64,
    downloaded: u64,
    left: u64,
    event: TrackerEvent,
    options: &TransferOptions,
) -> Result<TrackerResponse> {
    let parsed = Url::parse(tracker_url)?;
    match parsed.scheme().to_ascii_lowercase().as_str() {
        "http" | "https" => {
            announce_http(
                &parsed, info_hash, peer_id, port, uploaded, downloaded, left, event, options,
            )
            .await
        }
        "udp" => {
            announce_udp(
                &parsed, info_hash, peer_id, port, uploaded, downloaded, left, event,
            )
            .await
        }
        other => Err(StacyError::Protocol(format!(
            "Unsupported tracker scheme: {other}"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
async fn announce_http(
    url: &Url,
    info_hash: &[u8; 20],
    peer_id: &[u8; 20],
    port: u16,
    uploaded: u64,
    downloaded: u64,
    left: u64,
    event: TrackerEvent,
    options: &TransferOptions,
) -> Result<TrackerResponse> {
    let client = build_client_async(&options.into()).await?;
    let sep = if url.query().is_some() { "&" } else { "?" };
    let mut full = format!(
        "{url}{sep}info_hash={}&peer_id={}&port={port}&uploaded={uploaded}&downloaded={downloaded}&left={left}&compact=1&numwant=80",
        percent_encode_bytes(info_hash),
        percent_encode_bytes(peer_id),
    );
    if let Some(ev) = event.as_str() {
        full.push_str("&event=");
        full.push_str(ev);
    }

    let resp = client
        .get(&full)
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .map_err(|e| StacyError::Protocol(format!("HTTP tracker request failed: {e}")))?;
    if !resp.status().is_success() {
        return Err(StacyError::Protocol(format!(
            "HTTP tracker returned status {}",
            resp.status()
        )));
    }
    const MAX_TRACKER_BODY: u64 = 2 * 1024 * 1024;
    if resp
        .content_length()
        .is_some_and(|cl| cl > MAX_TRACKER_BODY)
    {
        return Err(StacyError::Protocol(
            "HTTP tracker response exceeds 2 MiB limit".to_string(),
        ));
    }
    let body = resp
        .bytes()
        .await
        .map_err(|e| StacyError::Protocol(format!("Failed reading tracker response: {e}")))?;
    if body.len() as u64 > MAX_TRACKER_BODY {
        return Err(StacyError::Protocol(
            "HTTP tracker response exceeds 2 MiB limit".to_string(),
        ));
    }
    parse_http_tracker_response(&body)
}

pub fn parse_http_tracker_response(body: &[u8]) -> Result<TrackerResponse> {
    let root = decode(body)?;
    if let Some(reason) = root.dict_get(b"failure reason").and_then(|v| v.as_str()) {
        return Err(StacyError::Protocol(format!("Tracker failure: {reason}")));
    }
    let interval = root
        .dict_get(b"interval")
        .and_then(|v| v.as_int())
        .unwrap_or(1800)
        .max(30) as u64;

    let mut peers = Vec::new();
    if let Some(p_val) = root.dict_get(b"peers") {
        match p_val {
            BVal::Bytes(compact) => parse_compact_peers_v4(compact, &mut peers),
            BVal::List(items) => {
                for item in items {
                    if let (Some(ip_str), Some(port)) = (
                        item.dict_get(b"ip").and_then(|v| v.as_str()),
                        item.dict_get(b"port").and_then(|v| v.as_int()),
                    ) && let Ok(ip) = ip_str.parse::<IpAddr>()
                        && (1..=65535).contains(&port)
                    {
                        peers.push(SocketAddr::new(ip, port as u16));
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(p6_val) = root.dict_get(b"peers6").and_then(|v| v.as_bytes()) {
        parse_compact_peers_v6(p6_val, &mut peers);
    }

    Ok(TrackerResponse { interval, peers })
}

#[allow(clippy::too_many_arguments)]
async fn announce_udp(
    url: &Url,
    info_hash: &[u8; 20],
    peer_id: &[u8; 20],
    port: u16,
    uploaded: u64,
    downloaded: u64,
    left: u64,
    event: TrackerEvent,
) -> Result<TrackerResponse> {
    let host = url
        .host_str()
        .ok_or_else(|| StacyError::Protocol("UDP tracker missing host".to_string()))?;
    let tracker_port = url.port().unwrap_or(80);
    let target = tokio::net::lookup_host((host, tracker_port))
        .await?
        .next()
        .ok_or_else(|| StacyError::Protocol(format!("Could not resolve UDP tracker {host}")))?;

    let bind_addr = if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind_addr).await?;
    socket.connect(target).await?;

    let (tx_id, tx_id2, key): (u32, u32, u32) = {
        let mut rng = rand::rng();
        (rng.random(), rng.random(), rng.random())
    };
    let mut connect_req = Vec::with_capacity(16);
    connect_req.extend_from_slice(&0x41727101980u64.to_be_bytes());
    connect_req.extend_from_slice(&0u32.to_be_bytes()); // action = connect
    connect_req.extend_from_slice(&tx_id.to_be_bytes());

    let mut buf = [0u8; 2048];
    let mut conn_id = None;
    for attempt in 0..3u32 {
        socket.send(&connect_req).await?;
        let wait_secs = 3u64 << attempt;
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_secs(wait_secs), socket.recv(&mut buf)).await
        {
            if n < 8 {
                continue;
            }
            let action = read_u32_be(&buf[0..4])?;
            let resp_tx = read_u32_be(&buf[4..8])?;
            if resp_tx != tx_id {
                continue;
            }
            if action == 3 {
                let err_msg = String::from_utf8_lossy(&buf[8..n]).to_string();
                return Err(StacyError::Protocol(format!(
                    "UDP tracker error: {err_msg}"
                )));
            }
            if action == 0 && n >= 16 {
                conn_id = Some(read_u64_be(&buf[8..16])?);
                break;
            }
        }
    }
    let conn_id =
        conn_id.ok_or_else(|| StacyError::Protocol("UDP tracker connect timeout".to_string()))?;

    let mut ann_req = Vec::with_capacity(98);
    ann_req.extend_from_slice(&conn_id.to_be_bytes());
    ann_req.extend_from_slice(&1u32.to_be_bytes()); // action = announce
    ann_req.extend_from_slice(&tx_id2.to_be_bytes());
    ann_req.extend_from_slice(info_hash);
    ann_req.extend_from_slice(peer_id);
    ann_req.extend_from_slice(&downloaded.to_be_bytes());
    ann_req.extend_from_slice(&left.to_be_bytes());
    ann_req.extend_from_slice(&uploaded.to_be_bytes());
    ann_req.extend_from_slice(&event.as_udp_id().to_be_bytes());
    ann_req.extend_from_slice(&0u32.to_be_bytes()); // ip = default
    ann_req.extend_from_slice(&key.to_be_bytes());
    ann_req.extend_from_slice(&(-1i32).to_be_bytes()); // num_want = -1
    ann_req.extend_from_slice(&port.to_be_bytes());

    let mut n2 = 0usize;
    let mut got_ann = false;
    for attempt in 0..3u32 {
        socket.send(&ann_req).await?;
        let wait_secs = 3u64 << attempt;
        if let Ok(Ok(len)) =
            tokio::time::timeout(Duration::from_secs(wait_secs), socket.recv(&mut buf)).await
        {
            if len < 8 {
                continue;
            }
            let ann_action = read_u32_be(&buf[0..4])?;
            let ann_tx = read_u32_be(&buf[4..8])?;
            if ann_tx != tx_id2 {
                continue;
            }
            if ann_action == 3 {
                let err_msg = String::from_utf8_lossy(&buf[8..len]).to_string();
                return Err(StacyError::Protocol(format!(
                    "UDP tracker error: {err_msg}"
                )));
            }
            if ann_action == 1 && len >= 20 {
                n2 = len;
                got_ann = true;
                break;
            }
        }
    }
    if !got_ann {
        return Err(StacyError::Protocol(
            "UDP tracker announce timeout".to_string(),
        ));
    }
    let interval = read_u32_be(&buf[8..12])?.max(30) as u64;
    let mut peers = Vec::new();
    if target.is_ipv6() {
        parse_compact_peers_v6(&buf[20..n2], &mut peers);
    } else {
        parse_compact_peers_v4(&buf[20..n2], &mut peers);
    }
    Ok(TrackerResponse { interval, peers })
}

fn read_u32_be(slice: &[u8]) -> Result<u32> {
    let bytes: [u8; 4] = slice
        .try_into()
        .map_err(|_| StacyError::Protocol("Malformed UDP tracker u32 field".to_string()))?;
    Ok(u32::from_be_bytes(bytes))
}

fn read_u64_be(slice: &[u8]) -> Result<u64> {
    let bytes: [u8; 8] = slice
        .try_into()
        .map_err(|_| StacyError::Protocol("Malformed UDP tracker u64 field".to_string()))?;
    Ok(u64::from_be_bytes(bytes))
}

pub fn parse_compact_peers_v4(data: &[u8], out: &mut Vec<SocketAddr>) {
    for chunk in data.as_chunks::<6>().0 {
        let ip = Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]);
        let port = u16::from_be_bytes([chunk[4], chunk[5]]);
        if port > 0 {
            out.push(SocketAddr::new(IpAddr::V4(ip), port));
        }
    }
}

pub fn parse_compact_peers_v6(data: &[u8], out: &mut Vec<SocketAddr>) {
    for chunk in data.as_chunks::<18>().0 {
        let Ok(octets) = <[u8; 16]>::try_from(&chunk[..16]) else {
            continue;
        };
        let ip = Ipv6Addr::from(octets);
        let port = u16::from_be_bytes([chunk[16], chunk[17]]);
        if port > 0 {
            out.push(SocketAddr::new(IpAddr::V6(ip), port));
        }
    }
}
