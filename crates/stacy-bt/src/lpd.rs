use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use rand::RngExt;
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
    let cookie = format!("{:016x}", rand::rng().random::<u64>());
    let announce_msg = format_lpd_announce_with_cookie(&info_hash, listen_port, Some(&cookie));

    let Ok(socket) = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, LPD_PORT)).await
    else {
        // Port 6771 may already be bound; fall back to ephemeral UDP socket for announce-only.
        if let Ok(send_sock) = UdpSocket::bind("0.0.0.0:0").await {
            let target = SocketAddrV4::new(LPD_MULTICAST_V4, LPD_PORT);
            let _ = send_sock.send_to(announce_msg.as_bytes(), target).await;
        }
        return;
    };

    let _ = socket.join_multicast_v4(LPD_MULTICAST_V4, Ipv4Addr::UNSPECIFIED);
    let info_hex = hex::encode(info_hash);
    let target = SocketAddrV4::new(LPD_MULTICAST_V4, LPD_PORT);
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
                    && let Some((peer_port, peer_cookie)) = parse_lpd_announce_with_cookie(&buf[..n], &info_hex)
                    && peer_port > 0
                    && peer_cookie.as_deref() != Some(cookie.as_str())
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
    format_lpd_announce_with_cookie(info_hash, port, None)
}

fn format_lpd_announce_with_cookie(
    info_hash: &[u8; 20],
    port: u16,
    cookie: Option<&str>,
) -> String {
    let ih = hex::encode(info_hash);
    let mut msg = format!(
        "BT-SEARCH * HTTP/1.1\r\nHost: 239.192.152.143:6771\r\nPort: {port}\r\nInfohash: {ih}\r\n"
    );
    if let Some(c) = cookie {
        msg.push_str(&format!("cookie: {c}\r\n"));
    }
    msg.push_str("\r\n");
    msg
}

pub fn parse_lpd_announce(data: &[u8], expected_info_hash_hex: &str) -> Option<u16> {
    parse_lpd_announce_with_cookie(data, expected_info_hash_hex).map(|(port, _)| port)
}

fn parse_lpd_announce_with_cookie(
    data: &[u8],
    expected_info_hash_hex: &str,
) -> Option<(u16, Option<String>)> {
    let text = std::str::from_utf8(data).ok()?;
    if !text.starts_with("BT-SEARCH") {
        return None;
    }
    let mut port: Option<u16> = None;
    let mut matches_ih = false;
    let mut cookie: Option<String> = None;
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("Port") {
                port = val.parse::<u16>().ok();
            } else if key.eq_ignore_ascii_case("Infohash") {
                matches_ih = val.eq_ignore_ascii_case(expected_info_hash_hex);
            } else if key.eq_ignore_ascii_case("cookie") {
                cookie = Some(val.to_string());
            }
        }
    }
    if matches_ih {
        port.map(|p| (p, cookie))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lpd_cookie_roundtrip() {
        let ih = [0xAB; 20];
        let ih_hex = hex::encode(ih);
        let raw = format_lpd_announce_with_cookie(&ih, 6881, Some("deadbeef01234567"));
        assert_eq!(parse_lpd_announce(raw.as_bytes(), &ih_hex), Some(6881));
        assert_eq!(
            parse_lpd_announce_with_cookie(raw.as_bytes(), &ih_hex),
            Some((6881, Some("deadbeef01234567".to_string())))
        );
        let legacy = format_lpd_announce(&ih, 6881);
        assert_eq!(
            parse_lpd_announce_with_cookie(legacy.as_bytes(), &ih_hex),
            Some((6881, None))
        );
    }
}
