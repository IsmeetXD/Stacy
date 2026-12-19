use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use rand::RngExt;
use serde::{Deserialize, Serialize};
use stacy_core::{Result, home_dir};
use tokio::net::UdpSocket;

use crate::bencode::{BVal, decode};
use crate::tracker::{parse_compact_peers_v4, parse_compact_peers_v6};

const DEFAULT_BOOTSTRAP_NODES: &[(&str, u16)] = &[
    ("router.bittorrent.com", 6881),
    ("dht.transmissionbt.com", 6881),
    ("router.utorrent.com", 6881),
];

#[derive(Debug, Serialize, Deserialize)]
struct PersistedDhtState {
    node_id_hex: String,
    nodes: Vec<String>,
}

pub struct DhtDiscovery {
    node_id: [u8; 20],
    known_nodes: Vec<SocketAddr>,
}

impl DhtDiscovery {
    pub async fn load_or_new_async() -> Self {
        if let Some(path) = dht_cache_path()
            && let Ok(raw) = tokio::fs::read(&path).await
            && let Ok(state) = serde_json::from_slice::<PersistedDhtState>(&raw)
            && let Ok(id_bytes) = hex::decode(&state.node_id_hex)
            && id_bytes.len() == 20
        {
            let mut node_id = [0u8; 20];
            node_id.copy_from_slice(&id_bytes);
            let known_nodes = state
                .nodes
                .into_iter()
                .filter_map(|s| s.parse::<SocketAddr>().ok())
                .collect();
            return Self {
                node_id,
                known_nodes,
            };
        }
        let mut node_id = [0u8; 20];
        rand::rng().fill(&mut node_id);
        Self {
            node_id,
            known_nodes: Vec::new(),
        }
    }

    pub fn load_or_new() -> Self {
        if let Some(path) = dht_cache_path()
            && let Ok(raw) = std::fs::read(&path)
            && let Ok(state) = serde_json::from_slice::<PersistedDhtState>(&raw)
            && let Ok(id_bytes) = hex::decode(&state.node_id_hex)
            && id_bytes.len() == 20
        {
            let mut node_id = [0u8; 20];
            node_id.copy_from_slice(&id_bytes);
            let known_nodes = state
                .nodes
                .into_iter()
                .filter_map(|s| s.parse::<SocketAddr>().ok())
                .collect();
            return Self {
                node_id,
                known_nodes,
            };
        }
        let mut node_id = [0u8; 20];
        rand::rng().fill(&mut node_id);
        Self {
            node_id,
            known_nodes: Vec::new(),
        }
    }

    pub async fn save_async(&self) {
        let Some(path) = dht_cache_path() else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        let state = PersistedDhtState {
            node_id_hex: hex::encode(self.node_id),
            nodes: self
                .known_nodes
                .iter()
                .take(128)
                .map(ToString::to_string)
                .collect(),
        };
        if let Ok(json) = serde_json::to_vec(&state) {
            let tmp = path.with_file_name(format!(".dht.{}.json.tmp", std::process::id()));
            if tokio::fs::write(&tmp, json).await.is_ok()
                && tokio::fs::rename(&tmp, &path).await.is_err()
            {
                let _ = tokio::fs::remove_file(&tmp).await;
            }
        }
    }

    pub fn save(&self) {
        let Some(path) = dht_cache_path() else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let state = PersistedDhtState {
            node_id_hex: hex::encode(self.node_id),
            nodes: self
                .known_nodes
                .iter()
                .take(128)
                .map(ToString::to_string)
                .collect(),
        };
        if let Ok(json) = serde_json::to_vec(&state) {
            let tmp = path.with_file_name(format!(".dht.{}.json.tmp", std::process::id()));
            if std::fs::write(&tmp, json).is_ok() && std::fs::rename(&tmp, &path).is_err() {
                let _ = std::fs::remove_file(&tmp);
            }
        }
    }

    /// Queries IPv4 & IPv6 Kademlia DHT nodes (BEP-5 / BEP-32) with `get_peers` for `info_hash`.
    pub async fn find_peers(
        &mut self,
        info_hash: &[u8; 20],
        extra_nodes: &[(String, u16)],
        listen_port: u16,
    ) -> Result<Vec<SocketAddr>> {
        let sock_v4 = match UdpSocket::bind(("0.0.0.0", listen_port)).await {
            Ok(s) => s,
            Err(_) => UdpSocket::bind("0.0.0.0:0").await?,
        };
        let sock_v6 = UdpSocket::bind("[::]:0").await.ok();

        let mut frontier: Vec<SocketAddr> = self.known_nodes.clone();
        let hosts: Vec<(String, u16)> = extra_nodes
            .iter()
            .cloned()
            .chain(
                DEFAULT_BOOTSTRAP_NODES
                    .iter()
                    .map(|(h, p)| (h.to_string(), *p)),
            )
            .collect();
        let lookups = futures::future::join_all(hosts.into_iter().map(|(host, port)| async move {
            tokio::time::timeout(Duration::from_secs(2), async move {
                tokio::net::lookup_host((host.as_str(), port))
                    .await
                    .map(|it| it.collect::<Vec<_>>())
            })
            .await
        }))
        .await;
        for addrs in lookups.into_iter().flatten().flatten() {
            for addr in addrs {
                if (addr.is_ipv4() || sock_v6.is_some()) && !frontier.contains(&addr) {
                    frontier.push(addr);
                }
            }
        }

        let mut queried = HashSet::new();
        let mut peers = Vec::new();
        let mut peer_set = HashSet::new();
        let mut rounds = 0usize;

        while !frontier.is_empty() && rounds < 3 && peers.len() < 60 {
            rounds += 1;
            let batch: Vec<SocketAddr> = frontier
                .drain(..frontier.len().min(16))
                .filter(|a| queried.insert(*a))
                .collect();

            let mut expected_tx = HashSet::new();
            for (idx, addr) in batch.iter().enumerate() {
                let tx = [rounds as u8, idx as u8];
                expected_tx.insert(tx);
                let pkt = build_get_peers_query(&tx, &self.node_id, info_hash);
                if addr.is_ipv4() {
                    let _ = sock_v4.send_to(&pkt, addr).await;
                } else if let Some(ref s6) = sock_v6 {
                    let _ = s6.send_to(&pkt, addr).await;
                }
            }

            let deadline = tokio::time::Instant::now() + Duration::from_millis(1200);
            let mut buf4 = [0u8; 2048];
            let mut buf6 = [0u8; 2048];
            while tokio::time::Instant::now() < deadline {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                let recv_res = if let Some(ref s6) = sock_v6 {
                    tokio::select! {
                        r4 = tokio::time::timeout(rem, sock_v4.recv_from(&mut buf4)) => r4.map(|inner| inner.map(|(n, f)| (buf4[..n].to_vec(), f))),
                        r6 = tokio::time::timeout(rem, s6.recv_from(&mut buf6)) => r6.map(|inner| inner.map(|(n, f)| (buf6[..n].to_vec(), f))),
                    }
                } else {
                    tokio::time::timeout(rem, sock_v4.recv_from(&mut buf4))
                        .await
                        .map(|inner| inner.map(|(n, f)| (buf4[..n].to_vec(), f)))
                };

                match recv_res {
                    Ok(Ok((pkt, from))) => {
                        if let Ok(root) = decode(&pkt)
                            && let Some(t) = root.dict_get(b"t").and_then(|v| v.as_bytes())
                            && t.len() == 2
                            && expected_tx.contains(&[t[0], t[1]])
                            && let Some(r) = root.dict_get(b"r")
                        {
                            if !self.known_nodes.contains(&from) && self.known_nodes.len() < 256 {
                                self.known_nodes.push(from);
                            }
                            if let Some(vals) = r.dict_get(b"values").and_then(|v| v.as_list()) {
                                for val in vals {
                                    if let Some(b) = val.as_bytes() {
                                        let mut tmp = Vec::new();
                                        if b.len() == 6 {
                                            parse_compact_peers_v4(b, &mut tmp);
                                        } else if b.len() == 18 {
                                            parse_compact_peers_v6(b, &mut tmp);
                                        }
                                        for p in tmp {
                                            if peer_set.insert(p) {
                                                peers.push(p);
                                            }
                                        }
                                    }
                                }
                            }
                            if let Some(nodes_bytes) =
                                r.dict_get(b"nodes").and_then(|v| v.as_bytes())
                            {
                                for chunk in nodes_bytes.as_chunks::<26>().0 {
                                    let ip =
                                        Ipv4Addr::new(chunk[20], chunk[21], chunk[22], chunk[23]);
                                    let port = u16::from_be_bytes([chunk[24], chunk[25]]);
                                    if port > 0 {
                                        let sa = SocketAddr::new(IpAddr::V4(ip), port);
                                        if !queried.contains(&sa) && !frontier.contains(&sa) {
                                            frontier.push(sa);
                                        }
                                        if !self.known_nodes.contains(&sa)
                                            && self.known_nodes.len() < 256
                                        {
                                            self.known_nodes.push(sa);
                                        }
                                    }
                                }
                            }
                            if let Some(nodes6_bytes) =
                                r.dict_get(b"nodes6").and_then(|v| v.as_bytes())
                            {
                                for chunk in nodes6_bytes.as_chunks::<38>().0 {
                                    let Ok(octets) = <[u8; 16]>::try_from(&chunk[20..36]) else {
                                        continue;
                                    };
                                    let ip = Ipv6Addr::from(octets);
                                    let port = u16::from_be_bytes([chunk[36], chunk[37]]);
                                    if port > 0 {
                                        let sa = SocketAddr::new(IpAddr::V6(ip), port);
                                        if !queried.contains(&sa) && !frontier.contains(&sa) {
                                            frontier.push(sa);
                                        }
                                        if !self.known_nodes.contains(&sa)
                                            && self.known_nodes.len() < 256
                                        {
                                            self.known_nodes.push(sa);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    _ => break,
                }
            }
        }

        self.save_async().await;
        Ok(peers)
    }
}

fn build_get_peers_query(tx: &[u8], node_id: &[u8; 20], info_hash: &[u8; 20]) -> Vec<u8> {
    let mut a = BTreeMap::new();
    a.insert(b"id".to_vec(), BVal::Bytes(node_id.to_vec()));
    a.insert(b"info_hash".to_vec(), BVal::Bytes(info_hash.to_vec()));
    a.insert(
        b"want".to_vec(),
        BVal::List(vec![
            BVal::Bytes(b"n4".to_vec()),
            BVal::Bytes(b"n6".to_vec()),
        ]),
    );

    let mut root = BTreeMap::new();
    root.insert(b"t".to_vec(), BVal::Bytes(tx.to_vec()));
    root.insert(b"y".to_vec(), BVal::Bytes(b"q".to_vec()));
    root.insert(b"q".to_vec(), BVal::Bytes(b"get_peers".to_vec()));
    root.insert(b"a".to_vec(), BVal::Dict(a));
    BVal::Dict(root).encode()
}

fn dht_cache_path() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME") {
        return Some(PathBuf::from(xdg).join("stacy").join("dht.json"));
    }
    #[cfg(windows)]
    if let Some(local) = std::env::var_os("LOCALAPPDATA").or_else(|| std::env::var_os("APPDATA")) {
        return Some(PathBuf::from(local).join("stacy").join("dht.json"));
    }
    home_dir().map(|h| h.join(".cache").join("stacy").join("dht.json"))
}
