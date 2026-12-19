use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use stacy_bt::bencode::BVal;
use stacy_bt::lpd::{format_lpd_announce, parse_lpd_announce};
use stacy_bt::mse::{negotiate_inbound_mse, negotiate_outbound_mse};
use stacy_bt::wire::{
    Handshake, PeerMessage, decode_ext_handshake, decode_ut_metadata_msg, decode_ut_pex_added,
    encode_bitfield, encode_ext_handshake, encode_ut_metadata_data, encode_ut_pex_added,
    read_handshake, read_message, write_handshake, write_message,
};
use stacy_bt::{
    MagnetLink, TorrentMeta, TrackerEvent, announce_tracker, download_magnet, download_torrent,
};
use stacy_core::{BtEncryptionMode, ProgressHandle, TransferOptions, sha1_raw};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

fn build_synthetic_torrent(payload: &[u8], piece_len: usize, tracker_url: &str) -> Vec<u8> {
    let mut pieces_concat = Vec::new();
    for chunk in payload.chunks(piece_len) {
        pieces_concat.extend_from_slice(&sha1_raw(chunk));
    }

    let mut info = BTreeMap::new();
    info.insert(b"length".to_vec(), BVal::Int(payload.len() as i64));
    info.insert(b"name".to_vec(), BVal::Bytes(b"sample.bin".to_vec()));
    info.insert(b"piece length".to_vec(), BVal::Int(piece_len as i64));
    info.insert(b"pieces".to_vec(), BVal::Bytes(pieces_concat));

    let mut root = BTreeMap::new();
    root.insert(
        b"announce".to_vec(),
        BVal::Bytes(tracker_url.as_bytes().to_vec()),
    );
    root.insert(b"info".to_vec(), BVal::Dict(info));
    BVal::Dict(root).encode()
}

#[test]
fn test_bencode_and_magnet_parsing() {
    let magnet = MagnetLink::parse(
        "magnet:?xt=urn:btih:248D0A1CD08284299DE78D5C1ED359BB46717D8C&dn=aria2&tr=http%3A%2F%2Ftracker.example%2Fannounce",
    )
    .unwrap();
    assert_eq!(
        magnet.info_hash_hex(),
        "248d0a1cd08284299de78d5c1ed359bb46717d8c"
    );
    assert_eq!(magnet.display_name.as_deref(), Some("aria2"));
    assert_eq!(magnet.trackers.len(), 1);
}

#[tokio::test]
async fn test_torrent_swarm_download_from_local_peer_and_tracker() {
    let payload: Vec<u8> = (0..(48 * 1024)).map(|i| (i % 199) as u8).collect();
    let piece_len = 16 * 1024;

    // 1. Start mock seeder peer.
    let peer_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer_addr: SocketAddr = peer_listener.local_addr().unwrap();

    // 2. Start minimal HTTP tracker returning compact peer_addr.
    let tracker_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tracker_addr: SocketAddr = tracker_listener.local_addr().unwrap();
    let tracker_url = format!("http://{tracker_addr}/announce");

    let torrent_bytes = build_synthetic_torrent(&payload, piece_len, &tracker_url);
    let meta = TorrentMeta::from_bytes(&torrent_bytes).unwrap();
    let info_hash = meta.info_hash;
    let num_pieces = meta.pieces.len();

    let payload_arc = Arc::new(payload.clone());
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = peer_listener.accept().await {
            let remote_hs = read_handshake(&mut sock).await.unwrap();
            assert_eq!(remote_hs.info_hash, info_hash);
            let seeder_id = *b"-SEEDER-000000000001";
            write_handshake(&mut sock, &Handshake::new(info_hash, seeder_id))
                .await
                .unwrap();

            let bf = vec![true; num_pieces];
            write_message(&mut sock, &PeerMessage::Bitfield(encode_bitfield(&bf)))
                .await
                .unwrap();
            write_message(&mut sock, &PeerMessage::Unchoke)
                .await
                .unwrap();

            while let Ok(msg) = read_message(&mut sock).await {
                if let PeerMessage::Request {
                    index,
                    begin,
                    length,
                } = msg
                {
                    let start = (index as usize) * piece_len + (begin as usize);
                    let end = start + (length as usize);
                    write_message(
                        &mut sock,
                        &PeerMessage::Piece {
                            index,
                            begin,
                            data: payload_arc[start..end].to_vec(),
                        },
                    )
                    .await
                    .unwrap();
                }
            }
        }
    });

    tokio::spawn(async move {
        let mut compact = Vec::with_capacity(6);
        match peer_addr.ip() {
            std::net::IpAddr::V4(v4) => compact.extend_from_slice(&v4.octets()),
            std::net::IpAddr::V6(_) => unreachable!(),
        }
        compact.extend_from_slice(&peer_addr.port().to_be_bytes());

        let mut d = BTreeMap::new();
        d.insert(b"interval".to_vec(), BVal::Int(60));
        d.insert(b"peers".to_vec(), BVal::Bytes(compact));
        let body = BVal::Dict(d).encode();

        while let Ok((mut s, _)) = tracker_listener.accept().await {
            let body_c = body.clone();
            tokio::spawn(async move {
                let mut req_buf = [0u8; 2048];
                let _ = s.read(&mut req_buf).await;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body_c.len()
                );
                let _ = s.write_all(hdr.as_bytes()).await;
                let _ = s.write_all(&body_c).await;
                let _ = s.shutdown().await;
            });
        }
    });

    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("stacy_bt_test_{ns}"));
    std::fs::create_dir_all(&dir).unwrap();

    let options = TransferOptions {
        dir: dir.clone(),
        enable_dht: false,
        bt_listen_port: 0,
        seed_time_secs: Some(0),
        ..Default::default()
    };

    let (_tx, rx) = watch::channel(false);
    let progress = ProgressHandle::new(rx);

    tokio::time::timeout(
        std::time::Duration::from_secs(45),
        download_torrent(&meta, &options, &progress),
    )
    .await
    .expect("torrent download test timed out")
    .unwrap();
    assert_eq!(std::fs::read(dir.join("sample.bin")).unwrap(), payload);

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_magnet_ut_metadata_fetch_and_download() {
    let payload: Vec<u8> = (0..(32 * 1024)).map(|i| (i % 173) as u8).collect();
    let piece_len = 16 * 1024;
    let mut pieces_concat = Vec::new();
    for chunk in payload.chunks(piece_len) {
        pieces_concat.extend_from_slice(&sha1_raw(chunk));
    }
    let mut info = BTreeMap::new();
    info.insert(b"length".to_vec(), BVal::Int(payload.len() as i64));
    info.insert(b"name".to_vec(), BVal::Bytes(b"magnet.bin".to_vec()));
    info.insert(b"piece length".to_vec(), BVal::Int(piece_len as i64));
    info.insert(b"pieces".to_vec(), BVal::Bytes(pieces_concat));
    let raw_info = BVal::Dict(info).encode();
    let info_hash = sha1_raw(&raw_info);

    let peer_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer_listener.local_addr().unwrap();
    let tracker_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tracker_addr = tracker_listener.local_addr().unwrap();

    let payload_arc = Arc::new(payload.clone());
    let raw_info_arc = Arc::new(raw_info);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = peer_listener.accept().await {
            let payload_c = Arc::clone(&payload_arc);
            let raw_c = Arc::clone(&raw_info_arc);
            tokio::spawn(async move {
                let Ok(remote_hs) = read_handshake(&mut sock).await else {
                    return;
                };
                if remote_hs.info_hash != info_hash {
                    return;
                }
                let _ = write_handshake(
                    &mut sock,
                    &Handshake::new(info_hash, *b"-MAGSEED000000000001"),
                )
                .await;
                let _ = write_message(&mut sock, &encode_ext_handshake(Some(raw_c.len()))).await;
                let _ = write_message(&mut sock, &PeerMessage::HaveAll).await;
                let _ = write_message(&mut sock, &PeerMessage::Unchoke).await;

                let mut peer_ut_meta = 1u8;
                while let Ok(msg) = read_message(&mut sock).await {
                    match msg {
                        PeerMessage::Extended { ext_id: 0, payload } => {
                            if let Ok(ext) = decode_ext_handshake(&payload)
                                && let Some(mid) = ext.ut_metadata_id
                            {
                                peer_ut_meta = mid;
                            }
                        }
                        PeerMessage::Extended { ext_id: 1, payload } => {
                            if let Ok(stacy_bt::wire::UtMetadataMsg::Request { piece }) =
                                decode_ut_metadata_msg(&payload)
                            {
                                let start = piece * stacy_bt::wire::METADATA_PIECE_SIZE;
                                let end =
                                    (start + stacy_bt::wire::METADATA_PIECE_SIZE).min(raw_c.len());
                                let _ = write_message(
                                    &mut sock,
                                    &encode_ut_metadata_data(
                                        peer_ut_meta,
                                        piece,
                                        raw_c.len(),
                                        &raw_c[start..end],
                                    ),
                                )
                                .await;
                            }
                        }
                        PeerMessage::Request {
                            index,
                            begin,
                            length,
                        } => {
                            let s = (index as usize) * piece_len + (begin as usize);
                            let e = s + (length as usize);
                            let _ = write_message(
                                &mut sock,
                                &PeerMessage::Piece {
                                    index,
                                    begin,
                                    data: payload_c[s..e].to_vec(),
                                },
                            )
                            .await;
                        }
                        _ => {}
                    }
                }
            });
        }
    });

    tokio::spawn(async move {
        let mut compact = Vec::with_capacity(6);
        match peer_addr.ip() {
            std::net::IpAddr::V4(v4) => compact.extend_from_slice(&v4.octets()),
            _ => unreachable!(),
        }
        compact.extend_from_slice(&peer_addr.port().to_be_bytes());
        let mut d = BTreeMap::new();
        d.insert(b"interval".to_vec(), BVal::Int(60));
        d.insert(b"peers".to_vec(), BVal::Bytes(compact));
        let body = BVal::Dict(d).encode();
        while let Ok((mut s, _)) = tracker_listener.accept().await {
            let body_c = body.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body_c.len()
                );
                let _ = s.write_all(hdr.as_bytes()).await;
                let _ = s.write_all(&body_c).await;
                let _ = s.shutdown().await;
            });
        }
    });

    let magnet_uri = format!(
        "magnet:?xt=urn:btih:{}&dn=magnet.bin&tr=http%3A%2F%2F{}%2Fannounce",
        hex::encode(info_hash),
        tracker_addr
    );
    let magnet = MagnetLink::parse(&magnet_uri).unwrap();

    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("stacy_magnet_test_{ns}"));
    std::fs::create_dir_all(&dir).unwrap();

    let opts = TransferOptions {
        dir: dir.clone(),
        enable_dht: false,
        bt_enable_lpd: false,
        bt_listen_port: 0,
        seed_time_secs: Some(0),
        ..Default::default()
    };

    let (_tx, rx) = watch::channel(false);
    tokio::time::timeout(
        std::time::Duration::from_secs(45),
        download_magnet(&magnet, &opts, &ProgressHandle::new(rx)),
    )
    .await
    .expect("magnet download test timed out")
    .unwrap();
    assert_eq!(std::fs::read(dir.join("magnet.bin")).unwrap(), payload);

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_udp_tracker_mse_encryption_fast_ext_and_lpd() {
    // 1. UDP Tracker (BEP-15) round-trip
    let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_addr = udp_sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (n, from) = udp_sock.recv_from(&mut buf).await.unwrap();
        assert!(n >= 16);
        let tx1 = &buf[12..16];
        let mut resp1 = Vec::with_capacity(16);
        resp1.extend_from_slice(&0u32.to_be_bytes());
        resp1.extend_from_slice(tx1);
        resp1.extend_from_slice(&0x1122334455667788u64.to_be_bytes());
        udp_sock.send_to(&resp1, from).await.unwrap();

        let (n2, from2) = udp_sock.recv_from(&mut buf).await.unwrap();
        assert!(n2 >= 98);
        let tx2 = &buf[12..16];
        let mut resp2 = Vec::with_capacity(26);
        resp2.extend_from_slice(&1u32.to_be_bytes());
        resp2.extend_from_slice(tx2);
        resp2.extend_from_slice(&120u32.to_be_bytes());
        resp2.extend_from_slice(&1u32.to_be_bytes());
        resp2.extend_from_slice(&1u32.to_be_bytes());
        resp2.extend_from_slice(&[127, 0, 0, 1]);
        resp2.extend_from_slice(&6889u16.to_be_bytes());
        udp_sock.send_to(&resp2, from2).await.unwrap();
    });

    let ih = [0xABu8; 20];
    let pid = *b"-ST0001-000000000001";
    let ann = announce_tracker(
        &format!("udp://{udp_addr}/announce"),
        &ih,
        &pid,
        6881,
        0,
        0,
        1024,
        TrackerEvent::Started,
        &TransferOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(ann.interval, 120);
    assert_eq!(ann.peers, vec!["127.0.0.1:6889".parse().unwrap()]);

    // 2. MSE/PSE encrypted handshake + BEP-6 Fast Extension messages
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (s, _) = l.accept().await.unwrap();
        let mut ps = negotiate_inbound_mse(s, &ih).await.unwrap();
        write_message(&mut ps, &PeerMessage::HaveAll).await.unwrap();
        let msg = read_message(&mut ps).await.unwrap();
        assert_eq!(
            msg,
            PeerMessage::RejectRequest {
                index: 1,
                begin: 0,
                length: 16384
            }
        );
    });
    let cs = TcpStream::connect(a).await.unwrap();
    let mut cli_ps = negotiate_outbound_mse(cs, &ih).await.unwrap();
    assert_eq!(
        read_message(&mut cli_ps).await.unwrap(),
        PeerMessage::HaveAll
    );
    write_message(
        &mut cli_ps,
        &PeerMessage::RejectRequest {
            index: 1,
            begin: 0,
            length: 16384,
        },
    )
    .await
    .unwrap();
    srv.await.unwrap();

    // 3. LPD format/parse check
    let pkt = format_lpd_announce(&ih, 6885);
    assert_eq!(
        parse_lpd_announce(pkt.as_bytes(), &hex::encode(ih)),
        Some(6885)
    );

    // 4. Multi-file selective download + --index-out mapping
    let file_a = b"AAAA".repeat(1024);
    let file_b = b"BBBB".repeat(1024);
    let mut joined = Vec::new();
    joined.extend_from_slice(&file_a);
    joined.extend_from_slice(&file_b);
    let mut pieces = Vec::new();
    for ch in joined.chunks(4096) {
        pieces.extend_from_slice(&sha1_raw(ch));
    }
    let mut fa_dict = BTreeMap::new();
    fa_dict.insert(b"length".to_vec(), BVal::Int(file_a.len() as i64));
    fa_dict.insert(
        b"path".to_vec(),
        BVal::List(vec![BVal::Bytes(b"a.bin".to_vec())]),
    );
    let mut fb_dict = BTreeMap::new();
    fb_dict.insert(b"length".to_vec(), BVal::Int(file_b.len() as i64));
    fb_dict.insert(
        b"path".to_vec(),
        BVal::List(vec![BVal::Bytes(b"b.bin".to_vec())]),
    );

    let mut multi_info = BTreeMap::new();
    multi_info.insert(b"name".to_vec(), BVal::Bytes(b"bundle".to_vec()));
    multi_info.insert(b"piece length".to_vec(), BVal::Int(4096));
    multi_info.insert(b"pieces".to_vec(), BVal::Bytes(pieces));
    multi_info.insert(
        b"files".to_vec(),
        BVal::List(vec![BVal::Dict(fa_dict), BVal::Dict(fb_dict)]),
    );
    multi_info.insert(b"private".to_vec(), BVal::Int(1));
    let mut multi_root = BTreeMap::new();
    multi_root.insert(b"info".to_vec(), BVal::Dict(multi_info));
    let meta = TorrentMeta::from_bytes(&BVal::Dict(multi_root).encode()).unwrap();
    assert!(meta.private);
    let mut idx_out = HashMap::new();
    idx_out.insert(2usize, "renamed/custom_b.bin".to_string());
    let layout = meta.to_piece_layout(&[2], &idx_out).unwrap();
    assert!(!layout.files[0].selected);
    assert!(layout.files[1].selected);
    assert_eq!(
        layout.files[1].relative_path,
        std::path::PathBuf::from("renamed/custom_b.bin")
    );
    let _ = BtEncryptionMode::Auto;
}

#[test]
fn test_bencode_rejects_excessive_nesting_depth() {
    let mut deeply_nested = vec![b'l'; 200];
    deeply_nested.extend(vec![b'e'; 200]);
    let err = stacy_bt::decode(&deeply_nested).unwrap_err();
    assert!(err.to_string().contains("depth"));
}

#[test]
fn test_ut_pex_roundtrip_v4_and_v6() {
    let addrs: Vec<SocketAddr> = vec![
        "203.0.113.10:6881".parse().unwrap(),
        "[2001:db8::1]:51413".parse().unwrap(),
    ];
    let msg = encode_ut_pex_added(2, &addrs);
    match msg {
        PeerMessage::Extended { ext_id, payload } => {
            assert_eq!(ext_id, 2);
            let decoded = decode_ut_pex_added(&payload);
            assert_eq!(decoded, addrs);
        }
        _ => panic!("expected Extended message"),
    }
}

#[test]
fn test_metainfo_rejects_truncated_pieces_traversal_and_duplicates() {
    // 1. Truncated pieces hash count (length needs 2 pieces, only 1 hash provided)
    let mut bad_pieces_info = BTreeMap::new();
    bad_pieces_info.insert(b"length".to_vec(), BVal::Int(32 * 1024));
    bad_pieces_info.insert(b"name".to_vec(), BVal::Bytes(b"bad.bin".to_vec()));
    bad_pieces_info.insert(b"piece length".to_vec(), BVal::Int(16 * 1024));
    bad_pieces_info.insert(b"pieces".to_vec(), BVal::Bytes(vec![0u8; 20]));
    let mut bad_root = BTreeMap::new();
    bad_root.insert(b"info".to_vec(), BVal::Dict(bad_pieces_info));
    assert!(TorrentMeta::from_bytes(&BVal::Dict(bad_root).encode()).is_err());

    // 2. Path traversal segment in multi-file torrent
    let mut trav_file = BTreeMap::new();
    trav_file.insert(b"length".to_vec(), BVal::Int(10));
    trav_file.insert(
        b"path".to_vec(),
        BVal::List(vec![BVal::Bytes(b"../evil".to_vec())]),
    );
    let mut trav_info = BTreeMap::new();
    trav_info.insert(b"name".to_vec(), BVal::Bytes(b"bundle".to_vec()));
    trav_info.insert(b"piece length".to_vec(), BVal::Int(16 * 1024));
    trav_info.insert(b"pieces".to_vec(), BVal::Bytes(vec![0u8; 20]));
    trav_info.insert(b"files".to_vec(), BVal::List(vec![BVal::Dict(trav_file)]));
    let mut trav_root = BTreeMap::new();
    trav_root.insert(b"info".to_vec(), BVal::Dict(trav_info));
    assert!(TorrentMeta::from_bytes(&BVal::Dict(trav_root).encode()).is_err());

    // 3. Duplicate file path in multi-file torrent
    let mut f1 = BTreeMap::new();
    f1.insert(b"length".to_vec(), BVal::Int(5));
    f1.insert(
        b"path".to_vec(),
        BVal::List(vec![BVal::Bytes(b"dup.bin".to_vec())]),
    );
    let mut dup_info = BTreeMap::new();
    dup_info.insert(b"name".to_vec(), BVal::Bytes(b"bundle".to_vec()));
    dup_info.insert(b"piece length".to_vec(), BVal::Int(16 * 1024));
    dup_info.insert(b"pieces".to_vec(), BVal::Bytes(vec![0u8; 20]));
    dup_info.insert(
        b"files".to_vec(),
        BVal::List(vec![BVal::Dict(f1.clone()), BVal::Dict(f1)]),
    );
    let mut dup_root = BTreeMap::new();
    dup_root.insert(b"info".to_vec(), BVal::Dict(dup_info));
    assert!(TorrentMeta::from_bytes(&BVal::Dict(dup_root).encode()).is_err());

    // 4. Non-canonical bencode length prefix rejected
    assert!(stacy_bt::decode(b"+3:abc").is_err());
    assert!(stacy_bt::decode(b"03:abc").is_err());
}
