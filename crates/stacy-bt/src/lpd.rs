use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};

const LPD_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(239, 192, 152, 143);
const LPD_PORT: u16 = 6771;

/// Runs Local Peer Discovery (BEP-14) multicast announces and listener.
/// Strictly skipped by the caller for private torrents (BEP-27).
pub async fn run_lpd_loop(
    info_hash: [u8; 20],
    listen_port: u16,
    peer_tx: mpsc::Sender<SocketAddr>,
    mut cancel_rx: watch::Receiver<bool>,
) {
    let Ok(socket) = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, LPD_PORT)).await
    else {
        // Port 6771 may already be bound; fall back to ephemeral UDP socket for announce-only.
        if let Ok(send_sock) = UdpSocket::bind("0.0.0.0:0").await {
            let msg = format_lpd_announce(&info_hash, listen_port);
            let target = SocketAddrV4::new(LPD_MULTICAST_V4, LPD_PORT);
            let _ = send_sock.send_to(msg.as_bytes(), target).await;
        }
        return;
    };

    let _ = socket.join_multicast_v4(LPD_MULTICAST_V4, Ipv4Addr::UNSPECIFIED);
    let info_hex = hex::encode(info_hash);
    let target = SocketAddrV4::new(LPD_MULTICAST_V4, LPD_PORT);
    let announce_msg = format_lpd_announce(&info_hash, listen_port);
    let _ = socket.send_to(announce_msg.as_bytes(), target).await;

    let mut ticker = tokio::time::interval(Duration::from_secs(300));
    ticker.tick().await;
    let mut buf = [0u8; 1024];

    loop {
        tokio::select! {
            _ = cancel_rx.changed() => break,
            _ = ticker.tick() => {
                let _ = socket.send_to(announce_msg.as_bytes(), target).await;
            }
            res = socket.recv_from(&mut buf) => {
                if let Ok((n, from)) = res
                    && let Some(peer_port) = parse_lpd_announce(&buf[..n], &info_hex)
                    && peer_port != listen_port
                {
                    let addr = SocketAddr::new(IpAddr::V4(match from.ip() {
                        IpAddr::V4(v4) => v4,
                        IpAddr::V6(_) => continue,
                    }), peer_port);
                    let _ = peer_tx.try_send(addr);
                }
            }
        }
    }
}

pub fn format_lpd_announce(info_hash: &[u8; 20], port: u16) -> String {
    let ih = hex::encode(info_hash);
    format!(
        "BT-SEARCH * HTTP/1.1\r\nHost: 239.192.152.143:6771\r\nPort: {port}\r\nInfohash: {ih}\r\n\r\n"
    )
}

pub fn parse_lpd_announce(data: &[u8], expected_info_hash_hex: &str) -> Option<u16> {
    let text = std::str::from_utf8(data).ok()?;
    if !text.starts_with("BT-SEARCH") {
        return None;
    }
    let mut port: Option<u16> = None;
    let mut matches_ih = false;
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("Port") {
                port = val.parse::<u16>().ok();
            } else if key.eq_ignore_ascii_case("Infohash") {
                matches_ih = val.eq_ignore_ascii_case(expected_info_hash_hex);
            }
        }
    }
    if matches_ih { port } else { None }
}
