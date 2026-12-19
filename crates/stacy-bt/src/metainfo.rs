use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use stacy_core::{
    Checksum, FileSpan, HashAlgorithm, PieceLayout, Result, StacyError, sanitize_path_segment,
    sanitize_relative_path, sha1_raw,
};

use crate::bencode::{BVal, decode, decode_torrent_with_raw_info};

#[derive(Debug, Clone)]
pub struct TorrentFileEntry {
    pub index: usize,
    pub relative_path: PathBuf,
    pub length: u64,
    pub offset: u64,
}

#[derive(Debug, Clone)]
pub struct TorrentMeta {
    pub info_hash: [u8; 20],
    pub name: String,
    pub piece_length: u64,
    pub pieces: Vec<[u8; 20]>,
    pub total_length: u64,
    pub files: Vec<TorrentFileEntry>,
    pub announce_tiers: Vec<Vec<String>>,
    pub url_list: Vec<String>,
    pub dht_nodes: Vec<(String, u16)>,
    pub private: bool,
    pub raw_info: Vec<u8>,
}

impl TorrentMeta {
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let (root, raw_info) = decode_torrent_with_raw_info(data)?;
        let info_hash = sha1_raw(&raw_info);
        let info = root
            .dict_get(b"info")
            .ok_or_else(|| StacyError::Bencode("Missing 'info' dictionary".to_string()))?;

        let mut announce_tiers = Vec::new();
        if let Some(list) = root.dict_get(b"announce-list").and_then(|v| v.as_list()) {
            for tier in list {
                if let Some(urls) = tier.as_list() {
                    let tier_urls: Vec<String> = urls
                        .iter()
                        .filter_map(|u| u.as_str().map(ToString::to_string))
                        .collect();
                    if !tier_urls.is_empty() {
                        announce_tiers.push(tier_urls);
                    }
                }
            }
        }
        if announce_tiers.is_empty()
            && let Some(single) = root.dict_get(b"announce").and_then(|v| v.as_str())
        {
            announce_tiers.push(vec![single.to_string()]);
        }

        let mut url_list = Vec::new();
        if let Some(ul) = root.dict_get(b"url-list") {
            match ul {
                BVal::Bytes(_) => {
                    if let Some(s) = ul.as_str() {
                        url_list.push(s.to_string());
                    }
                }
                BVal::List(items) => {
                    for item in items {
                        if let Some(s) = item.as_str() {
                            url_list.push(s.to_string());
                        }
                    }
                }
                _ => {}
            }
        }

        let mut dht_nodes = Vec::new();
        if let Some(nodes) = root.dict_get(b"nodes").and_then(|v| v.as_list()) {
            for node in nodes {
                if let Some(pair) = node.as_list()
                    && pair.len() >= 2
                    && let (Some(host), Some(port)) = (pair[0].as_str(), pair[1].as_int())
                    && (1..=65535).contains(&port)
                {
                    dht_nodes.push((host.to_string(), port as u16));
                }
            }
        }

        parse_from_info(
            info,
            info_hash,
            raw_info,
            announce_tiers,
            url_list,
            dht_nodes,
        )
    }

    pub fn from_info_bytes(
        raw_info: &[u8],
        expected_hash: [u8; 20],
        trackers: Vec<String>,
        web_seeds: Vec<String>,
    ) -> Result<Self> {
        let actual = sha1_raw(raw_info);
        if actual != expected_hash {
            return Err(StacyError::ChecksumMismatch {
                expected: hex::encode(expected_hash),
                actual: hex::encode(actual),
            });
        }
        let info = decode(raw_info)?;
        let announce_tiers = if trackers.is_empty() {
            Vec::new()
        } else {
            vec![trackers]
        };
        parse_from_info(
            &info,
            expected_hash,
            raw_info.to_vec(),
            announce_tiers,
            web_seeds,
            Vec::new(),
        )
    }

    pub fn info_hash_hex(&self) -> String {
        hex::encode(self.info_hash)
    }

    pub fn to_piece_layout(
        &self,
        select_files: &[usize],
        index_out: &HashMap<usize, String>,
    ) -> Result<PieceLayout> {
        let piece_hashes = self
            .pieces
            .iter()
            .map(|h| Checksum::new(HashAlgorithm::Sha1, hex::encode(h)))
            .collect();

        let files = self
            .files
            .iter()
            .map(|f| {
                let selected = select_files.is_empty() || select_files.contains(&f.index);
                let rel = if let Some(custom) = index_out.get(&f.index) {
                    sanitize_relative_path(custom)?
                } else {
                    f.relative_path.clone()
                };
                Ok(FileSpan {
                    relative_path: rel,
                    length: f.length,
                    offset: f.offset,
                    selected,
                })
            })
            .collect::<Result<Vec<FileSpan>>>()?;

        Ok(PieceLayout {
            total_length: self.total_length,
            piece_length: self.piece_length,
            piece_hashes,
            files,
        })
    }
}

fn parse_from_info(
    info: &BVal,
    info_hash: [u8; 20],
    raw_info: Vec<u8>,
    announce_tiers: Vec<Vec<String>>,
    url_list: Vec<String>,
    dht_nodes: Vec<(String, u16)>,
) -> Result<TorrentMeta> {
    let raw_name = info
        .dict_get(b"name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| StacyError::Bencode("Torrent info missing 'name'".to_string()))?;
    let name = sanitize_path_segment(raw_name)?;

    let piece_length = info
        .dict_get(b"piece length")
        .and_then(|v| v.as_int())
        .filter(|&v| v > 0)
        .ok_or_else(|| {
            StacyError::Bencode("Torrent info missing valid 'piece length'".to_string())
        })? as u64;

    let pieces_raw = info
        .dict_get(b"pieces")
        .and_then(|v| v.as_bytes())
        .ok_or_else(|| StacyError::Bencode("Torrent info missing 'pieces'".to_string()))?;
    if pieces_raw.len() % 20 != 0 {
        return Err(StacyError::Bencode(
            "Torrent 'pieces' length is not a multiple of 20".to_string(),
        ));
    }
    let pieces: Vec<[u8; 20]> = pieces_raw.as_chunks::<20>().0.to_vec();

    let private = info
        .dict_get(b"private")
        .and_then(|v| v.as_int())
        .is_some_and(|v| v == 1);

    let mut files = Vec::new();
    let mut total_length = 0u64;
    let mut seen_paths = HashSet::new();

    if let Some(file_list) = info.dict_get(b"files").and_then(|v| v.as_list()) {
        if file_list.is_empty() {
            return Err(StacyError::Bencode(
                "Multi-file torrent has empty 'files' list".to_string(),
            ));
        }
        for (idx, entry) in file_list.iter().enumerate() {
            let len = entry
                .dict_get(b"length")
                .and_then(|v| v.as_int())
                .filter(|&v| v >= 0)
                .ok_or_else(|| StacyError::Bencode("File entry missing length".to_string()))?
                as u64;
            let path_parts = entry
                .dict_get(b"path")
                .and_then(|v| v.as_list())
                .ok_or_else(|| StacyError::Bencode("File entry missing path".to_string()))?;
            if path_parts.is_empty() {
                return Err(StacyError::Bencode(
                    "File entry has empty path list".to_string(),
                ));
            }
            let mut joined = PathBuf::from(&name);
            for part in path_parts {
                let s = part
                    .as_str()
                    .ok_or_else(|| StacyError::Bencode("Non-UTF8 path segment".to_string()))?;
                joined.push(sanitize_path_segment(s)?);
            }
            let safe_rel = sanitize_relative_path(&joined.to_string_lossy())?;
            if !seen_paths.insert(safe_rel.clone()) {
                return Err(StacyError::InvalidPath(format!(
                    "Duplicate file path in torrent: {}",
                    safe_rel.display()
                )));
            }
            files.push(TorrentFileEntry {
                index: idx + 1,
                relative_path: safe_rel,
                length: len,
                offset: total_length,
            });
            total_length = total_length
                .checked_add(len)
                .ok_or_else(|| StacyError::Bencode("Torrent total length overflow".to_string()))?;
        }
    } else {
        let len = info
            .dict_get(b"length")
            .and_then(|v| v.as_int())
            .filter(|&v| v >= 0)
            .ok_or_else(|| StacyError::Bencode("Single-file torrent missing length".to_string()))?
            as u64;
        files.push(TorrentFileEntry {
            index: 1,
            relative_path: PathBuf::from(&name),
            length: len,
            offset: 0,
        });
        total_length = len;
    }

    let expected_pieces = if total_length == 0 {
        0
    } else {
        usize::try_from(total_length.div_ceil(piece_length))
            .map_err(|_| StacyError::Bencode("Torrent piece count overflow".to_string()))?
    };
    if pieces.len() != expected_pieces {
        return Err(StacyError::Bencode(format!(
            "Torrent 'pieces' hash count mismatch: expected {expected_pieces}, got {}",
            pieces.len()
        )));
    }

    Ok(TorrentMeta {
        info_hash,
        name,
        piece_length,
        pieces,
        total_length,
        files,
        announce_tiers,
        url_list,
        dht_nodes,
        private,
        raw_info,
    })
}
