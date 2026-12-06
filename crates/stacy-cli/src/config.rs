use std::path::{Path, PathBuf};

use serde::Deserialize;
use stacy_core::{
    BtEncryptionMode, FollowTorrentMode, Result, StacyError, TransferOptions, home_dir,
    parse_speed_limit,
};

#[derive(Debug, Default, Deserialize)]
pub struct FileConfig {
    pub dir: Option<PathBuf>,
    pub split: Option<usize>,
    pub max_connection_per_server: Option<usize>,
    pub max_concurrent_downloads: Option<usize>,
    pub max_download_limit: Option<String>,
    pub max_upload_limit: Option<String>,
    pub disk_cache: Option<String>,
    pub check_certificate: Option<bool>,
    pub client_cert: Option<PathBuf>,
    pub user_agent: Option<String>,
    pub proxy: Option<String>,
    pub save_cookies: Option<PathBuf>,
    pub ftp_pasv: Option<bool>,
    pub ftps_implicit: Option<bool>,
    pub enable_dht: Option<bool>,
    pub bt_listen_port: Option<u16>,
    pub bt_max_peers: Option<usize>,
    pub dht_listen_port: Option<u16>,
    pub bt_enable_lpd: Option<bool>,
    pub bt_encryption: Option<BtEncryptionMode>,
    pub seed_time: Option<u64>,
    pub seed_ratio: Option<f64>,
    pub follow_torrent: Option<FollowTorrentMode>,
    pub metalink_os: Option<String>,
    pub metalink_language: Option<String>,
    pub rpc_listen_port: Option<u16>,
    pub rpc_secret: Option<String>,
    pub rpc_allow_origin_all: Option<bool>,
}

pub fn default_config_path() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        return Some(PathBuf::from(xdg).join("stacy").join("stacy.toml"));
    }
    #[cfg(windows)]
    {
        if let Some(home) = home_dir() {
            let dot_cfg = home.join(".config").join("stacy").join("stacy.toml");
            if dot_cfg.exists() {
                return Some(dot_cfg);
            }
        }
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return Some(PathBuf::from(appdata).join("stacy").join("stacy.toml"));
        }
    }
    home_dir().map(|h| h.join(".config").join("stacy").join("stacy.toml"))
}

pub fn load_file_config(path: &Path) -> Result<FileConfig> {
    if !path.exists() {
        return Ok(FileConfig::default());
    }
    let raw = std::fs::read_to_string(path)?;
    toml::from_str(&raw)
        .map_err(|e| StacyError::Config(format!("Invalid config {}: {e}", path.display())))
}

pub fn apply_file_config(opts: &mut TransferOptions, cfg: &FileConfig) {
    if let Some(ref d) = cfg.dir {
        opts.dir = d.clone();
    }
    if let Some(s) = cfg.split {
        opts.split = s;
    }
    if let Some(x) = cfg.max_connection_per_server {
        opts.max_connection_per_server = x;
    }
    if let Some(j) = cfg.max_concurrent_downloads {
        opts.max_concurrent_downloads = j;
    }
    if let Some(ref dl) = cfg.max_download_limit
        && let Some(val) = parse_speed_limit(dl)
    {
        opts.max_download_limit = val;
    }
    if let Some(ref ul) = cfg.max_upload_limit
        && let Some(val) = parse_speed_limit(ul)
    {
        opts.max_upload_limit = val;
    }
    if let Some(ref dc) = cfg.disk_cache
        && let Some(val) = parse_speed_limit(dc)
    {
        opts.disk_cache_bytes = val as usize;
    }
    if let Some(cc) = cfg.check_certificate {
        opts.check_certificate = cc;
    }
    if let Some(ref cert) = cfg.client_cert {
        opts.client_cert = Some(cert.clone());
    }
    if let Some(ref ua) = cfg.user_agent {
        opts.user_agent = ua.clone();
    }
    if let Some(ref p) = cfg.proxy {
        opts.proxy = Some(p.clone());
    }
    if let Some(ref sc) = cfg.save_cookies {
        opts.save_cookies = Some(sc.clone());
    }
    if let Some(pasv) = cfg.ftp_pasv {
        opts.ftp_pasv = pasv;
    }
    if let Some(imp) = cfg.ftps_implicit {
        opts.ftps_implicit = imp;
    }
    if let Some(d) = cfg.enable_dht {
        opts.enable_dht = d;
    }
    if let Some(p) = cfg.bt_listen_port {
        opts.bt_listen_port = p;
    }
    if let Some(m) = cfg.bt_max_peers {
        opts.bt_max_peers = m;
    }
    if let Some(p) = cfg.dht_listen_port {
        opts.dht_listen_port = p;
    }
    if let Some(lpd) = cfg.bt_enable_lpd {
        opts.bt_enable_lpd = lpd;
    }
    if let Some(enc) = cfg.bt_encryption {
        opts.bt_encryption = enc;
    }
    if let Some(st) = cfg.seed_time {
        opts.seed_time_secs = Some(st);
    }
    if let Some(sr) = cfg.seed_ratio {
        opts.seed_ratio = Some(sr);
    }
    if let Some(ft) = cfg.follow_torrent {
        opts.follow_torrent = ft;
    }
    if let Some(ref os) = cfg.metalink_os {
        opts.metalink_os = Some(os.clone());
    }
    if let Some(ref lang) = cfg.metalink_language {
        opts.metalink_language = Some(lang.clone());
    }
}
