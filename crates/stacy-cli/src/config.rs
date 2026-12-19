use std::path::{Path, PathBuf};

use serde::Deserialize;
use stacy_core::{
    AllocationMode, BtEncryptionMode, FollowTorrentMode, Result, StacyError, TransferOptions,
    home_dir, parse_speed_limit,
};

use crate::overrides::expand_tilde;

#[derive(Debug, Default, Deserialize)]
pub struct FileConfig {
    pub dir: Option<PathBuf>,
    pub split: Option<usize>,
    pub max_connection_per_server: Option<usize>,
    pub max_concurrent_downloads: Option<usize>,
    pub max_download_limit: Option<String>,
    pub max_upload_limit: Option<String>,
    pub disk_cache: Option<String>,
    pub allocation_mode: Option<AllocationMode>,
    pub auto_continue: Option<bool>,
    pub allow_overwrite: Option<bool>,
    pub retries: Option<usize>,
    pub timeout_secs: Option<u64>,
    pub check_certificate: Option<bool>,
    pub ca_certificate: Option<PathBuf>,
    pub client_cert: Option<PathBuf>,
    pub user_agent: Option<String>,
    pub proxy: Option<String>,
    pub load_cookies: Option<PathBuf>,
    pub save_cookies: Option<PathBuf>,
    pub use_netrc: Option<bool>,
    pub netrc_path: Option<PathBuf>,
    pub ftp_pasv: Option<bool>,
    pub ftps_implicit: Option<bool>,
    pub ssh_key: Option<PathBuf>,
    pub ssh_strict_host_key: Option<bool>,
    pub enable_dht: Option<bool>,
    pub bt_listen_port: Option<u16>,
    pub bt_max_peers: Option<usize>,
    pub dht_listen_port: Option<u16>,
    pub bt_enable_lpd: Option<bool>,
    pub bt_encryption: Option<BtEncryptionMode>,
    pub seed_time: Option<u64>,
    pub seed_ratio: Option<f64>,
    pub follow_torrent: Option<FollowTorrentMode>,
    pub metalink_location: Option<Vec<String>>,
    pub metalink_preferred_protocol: Option<String>,
    pub metalink_os: Option<String>,
    pub metalink_language: Option<String>,
    pub rpc_listen_port: Option<u16>,
    pub rpc_listen_all: Option<bool>,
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

pub fn apply_file_config(opts: &mut TransferOptions, cfg: &FileConfig) -> Result<()> {
    if let Some(ref d) = cfg.dir {
        opts.dir = expand_tilde(d);
    }
    if let Some(s) = cfg.split {
        opts.split = s.clamp(1, 64);
    }
    if let Some(x) = cfg.max_connection_per_server {
        opts.max_connection_per_server = x.clamp(1, 64);
    }
    if let Some(j) = cfg.max_concurrent_downloads {
        opts.max_concurrent_downloads = j.max(1);
    }
    if let Some(ref dl) = cfg.max_download_limit {
        opts.max_download_limit = parse_speed_limit(dl)
            .ok_or_else(|| StacyError::Config(format!("Invalid max_download_limit: {dl}")))?;
    }
    if let Some(ref ul) = cfg.max_upload_limit {
        opts.max_upload_limit = parse_speed_limit(ul)
            .ok_or_else(|| StacyError::Config(format!("Invalid max_upload_limit: {ul}")))?;
    }
    if let Some(ref dc) = cfg.disk_cache {
        opts.disk_cache_bytes = parse_speed_limit(dc)
            .ok_or_else(|| StacyError::Config(format!("Invalid disk_cache: {dc}")))?
            as usize;
    }
    if let Some(am) = cfg.allocation_mode {
        opts.allocation_mode = am;
    }
    if let Some(ac) = cfg.auto_continue {
        opts.auto_continue = ac;
    }
    if let Some(ao) = cfg.allow_overwrite {
        opts.allow_overwrite = ao;
    }
    if let Some(r) = cfg.retries {
        opts.retries = r;
    }
    if let Some(t) = cfg.timeout_secs {
        opts.timeout_secs = t.max(1);
    }
    if let Some(cc) = cfg.check_certificate {
        opts.check_certificate = cc;
    }
    if let Some(ref ca) = cfg.ca_certificate {
        opts.ca_certificate = Some(expand_tilde(ca));
    }
    if let Some(ref cert) = cfg.client_cert {
        opts.client_cert = Some(expand_tilde(cert));
    }
    if let Some(ref ua) = cfg.user_agent {
        opts.user_agent = ua.clone();
    }
    if let Some(ref p) = cfg.proxy {
        opts.proxy = Some(p.clone());
    }
    if let Some(ref lc) = cfg.load_cookies {
        opts.load_cookies = Some(expand_tilde(lc));
    }
    if let Some(ref sc) = cfg.save_cookies {
        opts.save_cookies = Some(expand_tilde(sc));
    }
    if let Some(un) = cfg.use_netrc {
        opts.use_netrc = un;
    }
    if let Some(ref np) = cfg.netrc_path {
        opts.netrc_path = Some(expand_tilde(np));
    }
    if let Some(pasv) = cfg.ftp_pasv {
        opts.ftp_pasv = pasv;
    }
    if let Some(imp) = cfg.ftps_implicit {
        opts.ftps_implicit = imp;
    }
    if let Some(ref sk) = cfg.ssh_key {
        opts.ssh_key = Some(expand_tilde(sk));
    }
    if let Some(strict) = cfg.ssh_strict_host_key {
        opts.ssh_strict_host_key = strict;
    }
    if let Some(d) = cfg.enable_dht {
        opts.enable_dht = d;
    }
    if let Some(p) = cfg.bt_listen_port {
        opts.bt_listen_port = p;
    }
    if let Some(m) = cfg.bt_max_peers {
        opts.bt_max_peers = m.max(1);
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
    if let Some(ref locs) = cfg.metalink_location {
        opts.metalink_location = locs.clone();
    }
    if let Some(ref mp) = cfg.metalink_preferred_protocol {
        opts.metalink_preferred_protocol = Some(mp.clone());
    }
    if let Some(ref os) = cfg.metalink_os {
        opts.metalink_os = Some(os.clone());
    }
    if let Some(ref lang) = cfg.metalink_language {
        opts.metalink_language = Some(lang.clone());
    }
    Ok(())
}
