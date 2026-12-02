use std::collections::HashMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::checksum::Checksum;
use crate::disk::AllocationMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FollowTorrentMode {
    #[default]
    True,
    Mem,
    False,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BtEncryptionMode {
    #[default]
    Auto,
    Require,
    Disable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferOptions {
    pub dir: PathBuf,
    pub out: Option<String>,
    pub split: usize,
    pub max_connection_per_server: usize,
    pub min_split_size: u64,
    pub max_concurrent_downloads: usize,
    pub max_download_limit: u64,
    pub max_upload_limit: u64,
    pub allow_overwrite: bool,
    pub auto_continue: bool,
    pub check_certificate: bool,
    pub ca_certificate: Option<PathBuf>,
    pub client_cert: Option<PathBuf>,
    pub headers: Vec<String>,
    pub user_agent: String,
    pub proxy: Option<String>,
    pub load_cookies: Option<PathBuf>,
    pub save_cookies: Option<PathBuf>,
    pub use_netrc: bool,
    pub netrc_path: Option<PathBuf>,
    pub checksum: Option<Checksum>,
    pub allocation_mode: AllocationMode,
    pub disk_cache_bytes: usize,
    pub max_open_files: usize,
    pub retries: usize,
    pub timeout_secs: u64,
    // FTP
    pub ftp_pasv: bool,
    pub ftps_implicit: bool,
    // SSH / SFTP
    pub ssh_key: Option<PathBuf>,
    pub ssh_strict_host_key: bool,
    // BitTorrent
    pub follow_torrent: FollowTorrentMode,
    pub bt_listen_port: u16,
    pub bt_max_peers: usize,
    pub enable_dht: bool,
    pub dht_listen_port: u16,
    pub bt_enable_lpd: bool,
    pub bt_encryption: BtEncryptionMode,
    pub seed_time_secs: Option<u64>,
    pub seed_ratio: Option<f64>,
    pub bt_seed_unverified: bool,
    pub select_files: Vec<usize>,
    pub index_out: HashMap<usize, String>,
    // Metalink
    pub metalink_location: Vec<String>,
    pub metalink_preferred_protocol: Option<String>,
    pub metalink_os: Option<String>,
    pub metalink_language: Option<String>,
}

impl Default for TransferOptions {
    fn default() -> Self {
        Self {
            dir: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            out: None,
            split: 4,
            max_connection_per_server: 4,
            min_split_size: 1024 * 1024, // 1 MiB
            max_concurrent_downloads: 5,
            max_download_limit: 0,
            max_upload_limit: 0,
            allow_overwrite: false,
            auto_continue: true,
            check_certificate: true,
            ca_certificate: None,
            client_cert: None,
            headers: Vec::new(),
            user_agent: concat!("stacy/", env!("CARGO_PKG_VERSION")).to_string(),
            proxy: None,
            load_cookies: None,
            save_cookies: None,
            use_netrc: true,
            netrc_path: None,
            checksum: None,
            allocation_mode: AllocationMode::Trunc,
            disk_cache_bytes: 0,
            max_open_files: 100,
            retries: 5,
            timeout_secs: 30,
            ftp_pasv: true,
            ftps_implicit: false,
            ssh_key: None,
            ssh_strict_host_key: true,
            follow_torrent: FollowTorrentMode::True,
            bt_listen_port: 6881,
            bt_max_peers: 55,
            enable_dht: true,
            dht_listen_port: 6881,
            bt_enable_lpd: true,
            bt_encryption: BtEncryptionMode::Auto,
            seed_time_secs: Some(0),
            seed_ratio: None,
            bt_seed_unverified: false,
            select_files: Vec::new(),
            index_out: HashMap::new(),
            metalink_location: Vec::new(),
            metalink_preferred_protocol: None,
            metalink_os: None,
            metalink_language: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum JobSpec {
    Uris { uris: Vec<String> },
    TorrentFile { path: PathBuf },
    TorrentBytes { data_base64: String },
    Magnet { uri: String },
    MetalinkFile { path: PathBuf },
    MetalinkBytes { data_base64: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JobStatus {
    Waiting,
    Active,
    Paused,
    Complete,
    Error,
    Removed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JobSnapshot {
    pub gid: String,
    pub status: JobStatus,
    pub total_length: u64,
    pub completed_length: u64,
    pub download_speed: u64,
    pub upload_speed: u64,
    pub upload_length: u64,
    pub connections: usize,
    pub error_message: Option<String>,
    pub files: Vec<String>,
    pub info_hash: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GlobalStats {
    pub download_speed: u64,
    pub upload_speed: u64,
    pub num_active: usize,
    pub num_waiting: usize,
    pub num_stopped: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcEvent {
    pub method: String,
    pub gid: String,
}
