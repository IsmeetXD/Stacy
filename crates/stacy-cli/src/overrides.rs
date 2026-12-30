use std::io::BufRead;
use std::path::{Path, PathBuf};

use stacy_core::{Checksum, JobSpec, TransferOptions, parse_speed_limit};

use crate::cli::Cli;

pub(crate) fn classify_target(target: &str) -> JobSpec {
    if target.contains('\t') {
        let uris: Vec<String> = target
            .split('\t')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        if uris.len() > 1 {
            return JobSpec::Uris { uris };
        }
    }
    let lower = target.to_ascii_lowercase();
    if lower.starts_with("magnet:") {
        return JobSpec::Magnet {
            uri: target.to_string(),
        };
    }
    let path = expand_tilde(Path::new(target));
    if path.exists() {
        if lower.ends_with(".torrent") {
            return JobSpec::TorrentFile { path };
        }
        if lower.ends_with(".metalink") || lower.ends_with(".meta4") {
            return JobSpec::MetalinkFile { path };
        }
    }
    JobSpec::Uris {
        uris: vec![target.to_string()],
    }
}

pub(crate) fn read_input_targets(source: &str) -> stacy_core::Result<Vec<String>> {
    let mut lines = Vec::new();
    if source == "-" {
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            let t = line?.trim().to_string();
            if !t.is_empty() && !t.starts_with('#') {
                lines.push(t);
            }
        }
    } else {
        let content = std::fs::read_to_string(source)?;
        for line in content.lines() {
            let t = line.trim();
            if !t.is_empty() && !t.starts_with('#') {
                lines.push(t.to_string());
            }
        }
    }
    Ok(lines)
}

pub(crate) fn expand_tilde(path: &Path) -> PathBuf {
    let Some(s) = path.to_str() else {
        return path.to_path_buf();
    };
    if s == "~" {
        return stacy_core::home_dir().unwrap_or_else(|| path.to_path_buf());
    }
    if let Some(rest) = s.strip_prefix("~/").or_else(|| s.strip_prefix("~\\"))
        && let Some(home) = stacy_core::home_dir()
    {
        return home.join(rest);
    }
    path.to_path_buf()
}

pub(crate) fn apply_cli_overrides(opts: &mut TransferOptions, cli: &Cli) -> stacy_core::Result<()> {
    if let Some(ref d) = cli.dir {
        opts.dir = expand_tilde(d);
    }
    if let Some(ref o) = cli.out {
        opts.out = Some(o.clone());
    }
    if let Some(s) = cli.split {
        opts.split = s.clamp(1, 64);
    }
    if let Some(x) = cli.max_conn {
        opts.max_connection_per_server = x.clamp(1, 64);
    }
    if let Some(ref ms) = cli.min_split_size {
        opts.min_split_size = parse_speed_limit(ms).ok_or_else(|| {
            stacy_core::StacyError::Config(format!("Invalid min-split-size: {ms}"))
        })?;
    }
    if let Some(j) = cli.max_concurrent {
        opts.max_concurrent_downloads = j.max(1);
    }
    if let Some(ref dl) = cli.max_download_limit {
        opts.max_download_limit = parse_speed_limit(dl).ok_or_else(|| {
            stacy_core::StacyError::Config(format!("Invalid max-download-limit: {dl}"))
        })?;
    }
    if let Some(ref ul) = cli.max_upload_limit {
        opts.max_upload_limit = parse_speed_limit(ul).ok_or_else(|| {
            stacy_core::StacyError::Config(format!("Invalid max-upload-limit: {ul}"))
        })?;
    }
    if cli.allow_overwrite {
        opts.allow_overwrite = true;
    }
    if cli.no_continue {
        opts.auto_continue = false;
    }
    if cli.insecure {
        opts.check_certificate = false;
    }
    if let Some(ref ca) = cli.ca_certificate {
        opts.ca_certificate = Some(expand_tilde(ca));
    }
    if let Some(ref cert) = cli.client_cert {
        opts.client_cert = Some(expand_tilde(cert));
    }
    if !cli.headers.is_empty() {
        opts.headers.extend(cli.headers.clone());
    }
    if let Some(ref ua) = cli.user_agent {
        opts.user_agent = ua.clone();
    }
    if let Some(ref p) = cli.proxy {
        opts.proxy = Some(p.clone());
    }
    if let Some(ref c) = cli.load_cookies {
        opts.load_cookies = Some(expand_tilde(c));
    }
    if let Some(ref sc) = cli.save_cookies {
        opts.save_cookies = Some(expand_tilde(sc));
    }
    if cli.no_netrc {
        opts.use_netrc = false;
    }
    if let Some(ref np) = cli.netrc_path {
        opts.netrc_path = Some(expand_tilde(np));
    }
    if let Some(ref cs) = cli.checksum {
        opts.checksum = Some(Checksum::parse(cs)?);
    }
    if let Some(alloc) = cli.allocation {
        opts.allocation_mode = alloc.into();
    }
    if let Some(ref dc) = cli.disk_cache {
        let bytes = parse_speed_limit(dc)
            .ok_or_else(|| stacy_core::StacyError::Config(format!("Invalid disk-cache: {dc}")))?;
        opts.disk_cache_bytes = usize::try_from(bytes).map_err(|_| {
            stacy_core::StacyError::Config(format!("disk-cache exceeds platform limit: {dc}"))
        })?;
    }
    if cli.ftp_active {
        opts.ftp_pasv = false;
    }
    if cli.ftps_implicit {
        opts.ftps_implicit = true;
    }
    if let Some(ref k) = cli.ssh_key {
        opts.ssh_key = Some(expand_tilde(k));
    }
    if cli.no_ssh_strict_host_key {
        opts.ssh_strict_host_key = false;
    }
    if let Some(ref sel) = cli.select_file {
        opts.select_files = parse_index_ranges(sel)?;
    }
    for spec in &cli.index_out {
        let Some((idx_s, path_s)) = spec.split_once('=') else {
            return Err(stacy_core::StacyError::Config(format!(
                "Invalid --index-out '{spec}', expected <INDEX>=<PATH>"
            )));
        };
        let idx = idx_s.trim().parse::<usize>().map_err(|_| {
            stacy_core::StacyError::Config(format!("Invalid index in --index-out: {spec}"))
        })?;
        opts.index_out.insert(idx, path_s.trim().to_string());
    }
    if let Some(ft) = cli.follow_torrent {
        opts.follow_torrent = ft.into();
    }
    if let Some(p) = cli.bt_listen_port {
        opts.bt_listen_port = p;
    }
    if let Some(m) = cli.bt_max_peers {
        opts.bt_max_peers = m.max(1);
    }
    if cli.disable_dht {
        opts.enable_dht = false;
    }
    if cli.disable_lpd {
        opts.bt_enable_lpd = false;
    }
    if let Some(enc) = cli.bt_encryption {
        opts.bt_encryption = enc.into();
    }
    if let Some(dp) = cli.dht_listen_port {
        opts.dht_listen_port = dp;
    }
    if let Some(st) = cli.seed_time {
        opts.seed_time_secs = Some(st);
    }
    if let Some(sr) = cli.seed_ratio {
        if !sr.is_finite() || sr < 0.0 {
            return Err(stacy_core::StacyError::Config(format!(
                "Invalid --seed-ratio '{sr}': must be a finite non-negative number"
            )));
        }
        opts.seed_ratio = Some(sr);
    }
    if cli.bt_seed_unverified {
        opts.bt_seed_unverified = true;
    }
    if !cli.metalink_location.is_empty() {
        opts.metalink_location = cli.metalink_location.clone();
    }
    if let Some(ref mp) = cli.metalink_preferred_protocol {
        opts.metalink_preferred_protocol = Some(mp.clone());
    }
    if let Some(ref os) = cli.metalink_os {
        opts.metalink_os = Some(os.clone());
    }
    if let Some(ref lang) = cli.metalink_language {
        opts.metalink_language = Some(lang.clone());
    }
    Ok(())
}

fn parse_index_ranges(spec: &str) -> stacy_core::Result<Vec<usize>> {
    let mut out = Vec::new();
    for part in spec.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((a, b)) = p.split_once('-') {
            let start = a.trim().parse::<usize>().map_err(|_| {
                stacy_core::StacyError::Config(format!("Invalid range start in '{spec}'"))
            })?;
            let end = b.trim().parse::<usize>().map_err(|_| {
                stacy_core::StacyError::Config(format!("Invalid range end in '{spec}'"))
            })?;
            if start > end {
                return Err(stacy_core::StacyError::Config(format!(
                    "Invalid range '{p}' in --select-file"
                )));
            }
            out.extend(start..=end);
        } else {
            let idx = p.parse::<usize>().map_err(|_| {
                stacy_core::StacyError::Config(format!("Invalid file index in '{spec}'"))
            })?;
            out.push(idx);
        }
    }
    Ok(out)
}
