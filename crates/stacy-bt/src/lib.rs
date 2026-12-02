#![forbid(unsafe_code)]

pub mod bencode;
pub mod dht;
pub mod engine;
pub mod lpd;
pub mod magnet;
pub mod metainfo;
pub mod mse;
pub mod tracker;
pub mod wire;

pub use bencode::{BVal, decode, decode_prefix, decode_torrent_with_raw_info};
pub use dht::DhtDiscovery;
pub use engine::{download_magnet, download_torrent, fetch_magnet_metadata, generate_peer_id};
pub use magnet::MagnetLink;
pub use metainfo::{TorrentFileEntry, TorrentMeta};
pub use tracker::{TrackerEvent, TrackerResponse, announce_tracker, parse_http_tracker_response};
