use std::path::{Path, PathBuf};

use serde::Deserialize;
use stacy_core::{
    AllocationMode, BtEncryptionMode, FollowTorrentMode, Result, StacyError, TransferOptions,
    home_dir, parse_speed_limit,
};

use crate::overrides::expand_tilde;

#[derive(Debug, Default, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub dir: Option<PathBuf>,
    pub split: Option<usize>,
    pub max_connection_per_server: Option<usize>,
    pub min_split_size: Option<String>,
    pub max_concurrent_downloads: Option<usize>,
    pub max_download_limit: Option<String>,
    pub max_upload_limit: Option<String>,
    pub disk_cache: Option<String>,
    pub allocation_mode: Option<AllocationMode>,
    pub auto_continue: Option<bool>,
    pub allow_overwrite: Option<bool>,
    pub max_open_files: Option<usize>,
    pub retries: Option<usize>,
    pub timeout_secs: Option<u64>,
    pub check_certificate: Option<bool>,
    pub ca_certificate: Option<PathBuf>,
    pub client_cert: Option<PathBuf>,
    pub headers: Option<Vec<String>>,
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
    pub bt_seed_unverified: Option<bool>,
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
        let p = PathBuf::from(&xdg);
        if !xdg.is_empty() && p.is_absolute() {
            return Some(p.join("stacy").join("stacy.toml"));
        }
    }
    #[cfg(windows)]
    {
        if let Some(home) = home_dir() {
            let dot_cfg = home.join(".config").join("stacy").join("stacy.toml");
            if dot_cfg.exists() {
                return Some(dot_cfg);
            }
        }
        if let Some(appdata) = std::env::var_os("APPDATA")
            && !appdata.is_empty()
        {
            return Some(PathBuf::from(appdata).join("stacy").join("stacy.toml"));
        }
    }
    home_dir().map(|h| h.join(".config").join("stacy").join("stacy.toml"))
}

pub fn load_file_config(path: &Path, required: bool) -> Result<FileConfig> {
    match std::fs::read_to_string(path) {
        Ok(raw) => parse_file_config(path, &raw),
        Err(e) if !required && e.kind() == std::io::ErrorKind::NotFound => {
            Ok(FileConfig::default())
        }
        Err(e) => Err(StacyError::Config(format!(
            "Failed to read config {}: {e}",
            path.display()
        ))),
    }
}

pub async fn load_file_config_async(path: &Path, required: bool) -> Result<FileConfig> {
    match tokio::fs::read_to_string(path).await {
        Ok(raw) => parse_file_config(path, &raw),
        Err(e) if !required && e.kind() == std::io::ErrorKind::NotFound => {
            Ok(FileConfig::default())
        }
        Err(e) => Err(StacyError::Config(format!(
            "Failed to read config {}: {e}",
            path.display()
        ))),
    }
}

fn parse_file_config(path: &Path, raw: &str) -> Result<FileConfig> {
    toml::from_str(raw)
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
    if let Some(ref ms) = cfg.min_split_size {
        opts.min_split_size = parse_speed_limit(ms)
            .ok_or_else(|| StacyError::Config(format!("Invalid min_split_size: {ms}")))?;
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
        let bytes = parse_speed_limit(dc)
            .ok_or_else(|| StacyError::Config(format!("Invalid disk_cache: {dc}")))?;
        opts.disk_cache_bytes = usize::try_from(bytes)
            .map_err(|_| StacyError::Config(format!("disk_cache exceeds platform limit: {dc}")))?;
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
    if let Some(mof) = cfg.max_open_files {
        opts.max_open_files = mof.max(1);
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
    if let Some(ref hdrs) = cfg.headers {
        for raw in hdrs {
            if !raw.contains(':') {
                return Err(StacyError::Config(format!(
                    "Invalid header '{raw}' in stacy.toml, expected 'Name: Value'"
                )));
            }
        }
        opts.headers.extend(hdrs.clone());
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
        if !sr.is_finite() || sr < 0.0 {
            return Err(StacyError::Config(format!(
                "Invalid seed_ratio '{sr}': must be a finite non-negative number"
            )));
        }
        opts.seed_ratio = Some(sr);
    }
    if let Some(su) = cfg.bt_seed_unverified {
        opts.bt_seed_unverified = su;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denies_unknown_toml_keys_and_validates_seed_ratio_and_headers() {
        let dir = std::env::temp_dir().join(format!("stacy_cfg_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let unknown_path = dir.join("unknown.toml");
        std::fs::write(&unknown_path, "rpc_secrets = \"typo\"\n").unwrap();
        let err = load_file_config(&unknown_path, true).unwrap_err();
        assert!(matches!(err, StacyError::Config(_)));

        let missing_req = dir.join("missing.toml");
        assert!(matches!(
            load_file_config(&missing_req, true).unwrap_err(),
            StacyError::Config(_)
        ));
        assert_eq!(
            load_file_config(&missing_req, false).unwrap(),
            FileConfig::default()
        );

        let bad_ratio = FileConfig {
            seed_ratio: Some(-0.5),
            ..Default::default()
        };
        assert!(apply_file_config(&mut TransferOptions::default(), &bad_ratio).is_err());

        let bad_hdr = FileConfig {
            headers: Some(vec!["MissingColon".to_string()]),
            ..Default::default()
        };
        assert!(apply_file_config(&mut TransferOptions::default(), &bad_hdr).is_err());

        let valid_path = dir.join("valid.toml");
        std::fs::write(
            &valid_path,
            "min_split_size = \"2M\"\nmax_open_files = 250\nbt_seed_unverified = true\nheaders = [\"X-Test: 1\"]\n",
        )
        .unwrap();
        let cfg = load_file_config(&valid_path, true).unwrap();
        let mut opts = TransferOptions::default();
        apply_file_config(&mut opts, &cfg).unwrap();
        assert_eq!(opts.min_split_size, 2 * 1024 * 1024);
        assert_eq!(opts.max_open_files, 250);
        assert!(opts.bt_seed_unverified);
        assert_eq!(opts.headers, vec!["X-Test: 1".to_string()]);

        let _ = std::fs::remove_dir_all(dir);
    }
}
