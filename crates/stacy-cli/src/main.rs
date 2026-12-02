mod config;
mod runner;

use std::io::{BufRead, IsTerminal};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use clap::{CommandFactory, Parser, ValueEnum};
use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use stacy_bt::TorrentMeta;
use stacy_core::{
    AllocationMode, BtEncryptionMode, Checksum, FollowTorrentMode, JobManager, JobSpec, JobStatus,
    TransferOptions, parse_speed_limit,
};
use stacy_metalink::parse_metalink;
use stacy_rpc::serve_rpc_with_shared_options;
use tracing_subscriber::EnvFilter;

use crate::config::{apply_file_config, default_config_path, load_file_config};
use crate::runner::StacyRunner;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FollowTorrentArg {
    True,
    Mem,
    False,
}

impl From<FollowTorrentArg> for FollowTorrentMode {
    fn from(v: FollowTorrentArg) -> Self {
        match v {
            FollowTorrentArg::True => Self::True,
            FollowTorrentArg::Mem => Self::Mem,
            FollowTorrentArg::False => Self::False,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum BtEncArg {
    Auto,
    Require,
    Disable,
}

impl From<BtEncArg> for BtEncryptionMode {
    fn from(v: BtEncArg) -> Self {
        match v {
            BtEncArg::Auto => Self::Auto,
            BtEncArg::Require => Self::Require,
            BtEncArg::Disable => Self::Disable,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CompletionShell {
    Bash,
    Zsh,
    Fish,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum AllocArg {
    None,
    Trunc,
    Prealloc,
}

impl From<AllocArg> for AllocationMode {
    fn from(v: AllocArg) -> Self {
        match v {
            AllocArg::None => Self::None,
            AllocArg::Trunc => Self::Trunc,
            AllocArg::Prealloc => Self::Prealloc,
        }
    }
}

#[derive(Debug, Clone, Parser)]
#[command(
    name = "stacy",
    version,
    about = "Fast, memory-safe Rust CLI & RPC download utility for HTTP(S), FTP, SFTP, BitTorrent, and Metalink"
)]
struct Cli {
    /// Target URIs, local .torrent files, .metalink/.meta4 files, or magnet: URIs
    #[arg(value_name = "TARGET")]
    targets: Vec<String>,

    /// Directory to store downloaded files
    #[arg(short = 'd', long = "dir")]
    dir: Option<PathBuf>,

    /// Output file name for single-file downloads
    #[arg(short = 'o', long = "out")]
    out: Option<String>,

    /// Split a download into N segments
    #[arg(short = 's', long = "split")]
    split: Option<usize>,

    /// Max connections per server
    #[arg(short = 'x', long = "max-connection-per-server")]
    max_conn: Option<usize>,

    /// Minimum size (e.g., 1M) before splitting
    #[arg(short = 'k', long = "min-split-size")]
    min_split_size: Option<String>,

    /// Max concurrent downloads
    #[arg(short = 'j', long = "max-concurrent-downloads")]
    max_concurrent: Option<usize>,

    /// Read targets from file (use '-' for stdin)
    #[arg(short = 'i', long = "input-file")]
    input_file: Option<String>,

    /// Max download speed per job (e.g., 500K, 2M, 0=unlimited)
    #[arg(long = "max-download-limit")]
    max_download_limit: Option<String>,

    /// Max upload speed per job (e.g., 100K, 0=unlimited)
    #[arg(long = "max-upload-limit")]
    max_upload_limit: Option<String>,

    /// Overwrite existing files instead of failing
    #[arg(long = "allow-overwrite")]
    allow_overwrite: bool,

    /// Disable automatic resume from .stacy state files
    #[arg(long = "no-continue")]
    no_continue: bool,

    /// Resume download (enabled by default)
    #[arg(short = 'c', long = "continue")]
    _continue_flag: bool,

    /// Disable TLS certificate verification (use with caution)
    #[arg(long = "insecure")]
    insecure: bool,

    /// Custom CA certificate PEM file
    #[arg(long = "ca-certificate")]
    ca_certificate: Option<PathBuf>,

    /// Client TLS certificate/key PEM file for HTTPS mutual auth
    #[arg(long = "certificate")]
    client_cert: Option<PathBuf>,

    /// Extra HTTP header (repeatable, e.g., "Authorization: Bearer ...")
    #[arg(short = 'H', long = "header")]
    headers: Vec<String>,

    /// Custom HTTP User-Agent
    #[arg(short = 'U', long = "user-agent")]
    user_agent: Option<String>,

    /// Proxy URL for all protocols (http://, socks5://)
    #[arg(long = "all-proxy")]
    proxy: Option<String>,

    /// Netscape/Mozilla cookies file
    #[arg(long = "load-cookies")]
    load_cookies: Option<PathBuf>,

    /// Save HTTP Set-Cookie values to Netscape cookies file
    #[arg(long = "save-cookies")]
    save_cookies: Option<PathBuf>,

    /// Disable ~/.netrc credential lookup
    #[arg(short = 'n', long = "no-netrc")]
    no_netrc: bool,

    /// Custom .netrc file path
    #[arg(long = "netrc-path")]
    netrc_path: Option<PathBuf>,

    /// Expected file checksum (e.g., sha-256=<hex>)
    #[arg(long = "checksum")]
    checksum: Option<String>,

    /// Disk allocation strategy
    #[arg(long = "file-allocation", value_enum)]
    allocation: Option<AllocArg>,

    /// In-memory write coalescing cache size (e.g., 16M, 0=disabled)
    #[arg(long = "disk-cache")]
    disk_cache: Option<String>,

    /// Use FTP active mode instead of passive PASV/EPSV
    #[arg(long = "ftp-active")]
    ftp_active: bool,

    /// Connect using implicit FTPS TLS before FTP banner
    #[arg(long = "ftps-implicit")]
    ftps_implicit: bool,

    /// SSH private key path for SFTP
    #[arg(long = "ssh-key")]
    ssh_key: Option<PathBuf>,

    /// Disable strict ~/.ssh/known_hosts checking for SFTP
    #[arg(long = "no-ssh-strict-host-key")]
    no_ssh_strict_host_key: bool,

    /// List files inside a .torrent or .metalink and exit
    #[arg(short = 'S', long = "show-files")]
    show_files: bool,

    /// Select specific file indices from multi-file torrent (e.g., 1-4,8)
    #[arg(long = "select-file")]
    select_file: Option<String>,

    /// Override output relative path for torrent file index (e.g., 1=iso/disk.iso)
    #[arg(long = "index-out")]
    index_out: Vec<String>,

    /// Local .torrent file for hybrid HTTP/FTP + BitTorrent downloading
    #[arg(short = 'T', long = "torrent-file")]
    torrent_file: Option<PathBuf>,

    /// How to handle remote .torrent URLs
    #[arg(long = "follow-torrent", value_enum)]
    follow_torrent: Option<FollowTorrentArg>,

    /// BitTorrent TCP listen port
    #[arg(long = "bt-listen-port")]
    bt_listen_port: Option<u16>,

    /// Maximum peers per torrent
    #[arg(long = "bt-max-peers")]
    bt_max_peers: Option<usize>,

    /// Disable Mainline DHT
    #[arg(long = "disable-dht")]
    disable_dht: bool,

    /// Disable BitTorrent Local Peer Discovery (LPD)
    #[arg(long = "disable-lpd")]
    disable_lpd: bool,

    /// BitTorrent Message Stream Encryption policy
    #[arg(long = "bt-encryption", value_enum)]
    bt_encryption: Option<BtEncArg>,

    /// DHT UDP listen port
    #[arg(long = "dht-listen-port")]
    dht_listen_port: Option<u16>,

    /// Seconds to seed after completion (default: 0)
    #[arg(long = "seed-time")]
    seed_time: Option<u64>,

    /// Share ratio to reach before stopping seeding
    #[arg(long = "seed-ratio")]
    seed_ratio: Option<f64>,

    /// Seed existing files without verifying piece hashes first
    #[arg(long = "bt-seed-unverified")]
    bt_seed_unverified: bool,

    /// Preferred Metalink mirror country/location codes
    #[arg(long = "metalink-location")]
    metalink_location: Vec<String>,

    /// Preferred Metalink protocol (https, http, ftp, sftp)
    #[arg(long = "metalink-preferred-protocol")]
    metalink_preferred_protocol: Option<String>,

    /// Preferred Metalink OS tag
    #[arg(long = "metalink-os")]
    metalink_os: Option<String>,

    /// Preferred Metalink language tag
    #[arg(long = "metalink-language")]
    metalink_language: Option<String>,

    /// Start JSON-RPC 2.0 HTTP/WebSocket daemon
    #[arg(long = "enable-rpc")]
    enable_rpc: bool,

    /// Bind RPC server to 0.0.0.0 instead of 127.0.0.1
    #[arg(long = "rpc-listen-all")]
    rpc_listen_all: bool,

    /// JSON-RPC listen port
    #[arg(long = "rpc-listen-port", default_value_t = 6800)]
    rpc_listen_port: u16,

    /// JSON-RPC bearer / token secret
    #[arg(long = "rpc-secret")]
    rpc_secret: Option<String>,

    /// Add Access-Control-Allow-Origin: * CORS headers to RPC responses (for AriaNg/WebUIs)
    #[arg(long = "rpc-allow-origin-all")]
    rpc_allow_origin_all: bool,

    /// Path to stacy.toml configuration file
    #[arg(long = "conf-path")]
    conf_path: Option<PathBuf>,

    /// Skip loading stacy.toml
    #[arg(long = "no-conf")]
    no_conf: bool,

    /// Emit JSON summary output
    #[arg(long = "json")]
    json_output: bool,

    /// Quiet mode (suppress progress bars)
    #[arg(short = 'q', long = "quiet")]
    quiet: bool,

    /// Generate shell completions script and exit
    #[arg(long = "generate-completions", value_enum)]
    generate_completions: Option<CompletionShell>,

    /// Generate troff man page (stacy.1) and exit
    #[arg(long = "generate-man")]
    generate_man: bool,
}

#[tokio::main]
async fn main() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    let cli = Cli::parse();
    let code = match run(cli).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("stacy error: {e}");
            1
        }
    };
    std::process::exit(code);
}

async fn run(cli: Cli) -> stacy_core::Result<i32> {
    if let Some(shell) = cli.generate_completions {
        print!("{}", render_completions(shell));
        return Ok(0);
    }
    if cli.generate_man {
        print!("{}", render_man_page());
        return Ok(0);
    }

    let mut options = TransferOptions::default();
    let mut rpc_port = cli.rpc_listen_port;
    let mut rpc_secret = cli.rpc_secret.clone();
    let mut rpc_allow_origin_all = cli.rpc_allow_origin_all;
    let cfg_path = if cli.no_conf {
        None
    } else {
        cli.conf_path.clone().or_else(default_config_path)
    };

    if let Some(ref cp) = cfg_path {
        let cfg = load_file_config(cp)?;
        apply_file_config(&mut options, &cfg);
        if rpc_port == 6800
            && let Some(p) = cfg.rpc_listen_port
        {
            rpc_port = p;
        }
        if rpc_secret.is_none() {
            rpc_secret = cfg.rpc_secret;
        }
        if !rpc_allow_origin_all
            && let Some(cors) = cfg.rpc_allow_origin_all
        {
            rpc_allow_origin_all = cors;
        }
    }

    apply_cli_overrides(&mut options, &cli)?;

    let mut targets = cli.targets.clone();
    if let Some(ref input) = cli.input_file {
        targets.extend(read_input_targets(input)?);
    }

    if cli.show_files {
        return handle_show_files(&targets);
    }

    if targets.is_empty() && !cli.enable_rpc {
        eprintln!("No targets specified. Run `stacy --help` for usage.");
        return Ok(2);
    }

    let hybrid_torrent = if let Some(ref tf) = cli.torrent_file {
        let bytes = std::fs::read(tf)?;
        Some(TorrentMeta::from_bytes(&bytes)?)
    } else {
        None
    };

    let runner = Arc::new(StacyRunner { hybrid_torrent });
    let manager = JobManager::new(runner, options.max_concurrent_downloads);

    // Install SIGINT / SIGTERM graceful shutdown handler so active .stacy resume state is flushed.
    install_shutdown_signals(Arc::clone(&manager));

    if cli.torrent_file.is_some() && !targets.is_empty() {
        manager.enqueue(JobSpec::Uris { uris: targets }, options.clone());
    } else {
        for target in targets {
            let spec = classify_target(&target);
            manager.enqueue(spec, options.clone());
        }
    }

    if cli.enable_rpc {
        let host = if cli.rpc_listen_all {
            "0.0.0.0"
        } else {
            "127.0.0.1"
        };
        let bind_addr: SocketAddr = format!("{host}:{rpc_port}")
            .parse()
            .map_err(|e| stacy_core::StacyError::Config(format!("Invalid RPC address: {e}")))?;
        let shared_opts = Arc::new(RwLock::new(options));
        install_sighup_reload(cfg_path, Arc::clone(&shared_opts), cli.clone());
        serve_rpc_with_shared_options(
            manager,
            bind_addr,
            rpc_secret,
            shared_opts,
            rpc_allow_origin_all,
        )
        .await?;
        return Ok(0);
    }

    let show_tty_progress = !cli.quiet && !cli.json_output && std::io::stdout().is_terminal();
    let results = if show_tty_progress {
        wait_with_progress(&manager).await
    } else {
        manager.wait_all().await
    };

    if cli.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&results).unwrap_or_else(|_| "[]".to_string())
        );
    }

    let mut had_error = false;
    for snap in &results {
        if snap.status == JobStatus::Error {
            had_error = true;
            if !cli.json_output {
                eprintln!(
                    "[{}] FAILED: {}",
                    snap.gid,
                    snap.error_message.as_deref().unwrap_or("unknown error")
                );
            }
        } else if snap.status == JobStatus::Complete && !cli.quiet && !cli.json_output {
            let files = if snap.files.is_empty() {
                snap.gid.clone()
            } else {
                snap.files.join(", ")
            };
            println!("Completed: {files} ({} bytes)", snap.completed_length);
        }
    }

    Ok(if had_error { 1 } else { 0 })
}

async fn wait_with_progress(manager: &JobManager) -> Vec<stacy_core::JobSnapshot> {
    let mp = MultiProgress::new();
    let mut bars: std::collections::HashMap<String, ProgressBar> = std::collections::HashMap::new();
    let mut eta_initialized: std::collections::HashSet<String> = std::collections::HashSet::new();
    let style = ProgressStyle::with_template(
        "{prefix:.cyan.bold} [{bar:28.green/dim}] {percent}% | {bytes}/{total_bytes} | {bytes_per_sec} | ETA {eta} | {msg}",
    )
    .unwrap()
    .progress_chars("=>-");

    loop {
        let snapshots = manager.list_by_status(None);
        let mut pending = false;

        for snap in &snapshots {
            if matches!(snap.status, JobStatus::Waiting | JobStatus::Active) {
                pending = true;
            }
            let bar = bars.entry(snap.gid.clone()).or_insert_with(|| {
                let pb = mp.add(ProgressBar::new(snap.total_length));
                pb.set_style(style.clone());
                pb.set_prefix(snap.gid[..8.min(snap.gid.len())].to_string());
                pb
            });
            if snap.total_length > 0 {
                bar.set_length(snap.total_length);
            }
            bar.set_position(snap.completed_length);
            if snap.completed_length > 0 && eta_initialized.insert(snap.gid.clone()) {
                bar.reset_eta();
            }
            bar.set_message(format!("{:?} {} conn", snap.status, snap.connections));

            if matches!(
                snap.status,
                JobStatus::Complete | JobStatus::Error | JobStatus::Paused | JobStatus::Removed
            ) && !bar.is_finished()
            {
                bar.finish();
            }
        }

        if !pending {
            return snapshots;
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
}

fn classify_target(target: &str) -> JobSpec {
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
    let path = Path::new(target);
    if path.exists() {
        if lower.ends_with(".torrent") {
            return JobSpec::TorrentFile {
                path: path.to_path_buf(),
            };
        }
        if lower.ends_with(".metalink") || lower.ends_with(".meta4") {
            return JobSpec::MetalinkFile {
                path: path.to_path_buf(),
            };
        }
    }
    JobSpec::Uris {
        uris: vec![target.to_string()],
    }
}

fn handle_show_files(targets: &[String]) -> stacy_core::Result<i32> {
    for target in targets {
        let lower = target.to_ascii_lowercase();
        let path = Path::new(target);
        if lower.ends_with(".torrent") && path.exists() {
            let bytes = std::fs::read(path)?;
            let meta = TorrentMeta::from_bytes(&bytes)?;
            println!("Torrent: {} (infohash: {})", meta.name, meta.info_hash_hex());
            for f in &meta.files {
                println!(
                    "  [{}] {} ({} bytes)",
                    f.index,
                    f.relative_path.display(),
                    f.length
                );
            }
        } else if (lower.ends_with(".metalink") || lower.ends_with(".meta4")) && path.exists() {
            let xml = std::fs::read_to_string(path)?;
            let doc = parse_metalink(&xml)?;
            for (idx, f) in doc.files.iter().enumerate() {
                println!(
                    "  [{}] {} ({:?} bytes, {} mirrors)",
                    idx + 1,
                    f.name,
                    f.size,
                    f.urls.len()
                );
            }
        } else {
            eprintln!("Cannot inspect '{target}': provide a local .torrent or .metalink file");
            return Ok(1);
        }
    }
    Ok(0)
}

fn read_input_targets(source: &str) -> stacy_core::Result<Vec<String>> {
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

fn apply_cli_overrides(opts: &mut TransferOptions, cli: &Cli) -> stacy_core::Result<()> {
    if let Some(ref d) = cli.dir {
        opts.dir = d.clone();
    }
    if let Some(ref o) = cli.out {
        opts.out = Some(o.clone());
    }
    if let Some(s) = cli.split {
        opts.split = s.max(1);
    }
    if let Some(x) = cli.max_conn {
        opts.max_connection_per_server = x.max(1);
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
        opts.ca_certificate = Some(ca.clone());
    }
    if let Some(ref cert) = cli.client_cert {
        opts.client_cert = Some(cert.clone());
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
        opts.load_cookies = Some(c.clone());
    }
    if let Some(ref sc) = cli.save_cookies {
        opts.save_cookies = Some(sc.clone());
    }
    if cli.no_netrc {
        opts.use_netrc = false;
    }
    if let Some(ref np) = cli.netrc_path {
        opts.netrc_path = Some(np.clone());
    }
    if let Some(ref cs) = cli.checksum {
        opts.checksum = Some(Checksum::parse(cs)?);
    }
    if let Some(alloc) = cli.allocation {
        opts.allocation_mode = alloc.into();
    }
    if let Some(ref dc) = cli.disk_cache {
        opts.disk_cache_bytes = parse_speed_limit(dc).ok_or_else(|| {
            stacy_core::StacyError::Config(format!("Invalid disk-cache: {dc}"))
        })? as usize;
    }
    if cli.ftp_active {
        opts.ftp_pasv = false;
    }
    if cli.ftps_implicit {
        opts.ftps_implicit = true;
    }
    if let Some(ref k) = cli.ssh_key {
        opts.ssh_key = Some(k.clone());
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

fn install_shutdown_signals(manager: Arc<JobManager>) {
    let ctrl_mgr = Arc::clone(&manager);
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        ctrl_mgr.trigger_shutdown();
    });

    #[cfg(unix)]
    tokio::spawn(async move {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            term.recv().await;
            manager.trigger_shutdown();
        }
    });
}

fn install_sighup_reload(
    cfg_path: Option<PathBuf>,
    shared_opts: Arc<RwLock<TransferOptions>>,
    cli: Cli,
) {
    #[cfg(unix)]
    if let Some(path) = cfg_path {
        tokio::spawn(async move {
            use tokio::signal::unix::{SignalKind, signal};
            if let Ok(mut hup) = signal(SignalKind::hangup()) {
                while hup.recv().await.is_some() {
                    if let Ok(cfg) = load_file_config(&path) {
                        let mut fresh = TransferOptions::default();
                        apply_file_config(&mut fresh, &cfg);
                        if apply_cli_overrides(&mut fresh, &cli).is_ok()
                            && let Ok(mut guard) = shared_opts.write()
                        {
                            *guard = fresh;
                            tracing::info!("Reloaded stacy configuration from {}", path.display());
                        }
                    }
                }
            }
        });
    }
    #[cfg(not(unix))]
    let _ = (cfg_path, shared_opts, cli);
}

fn render_completions(shell: CompletionShell) -> String {
    let cmd = Cli::command();
    let mut flags = Vec::new();
    for arg in cmd.get_arguments() {
        if let Some(short) = arg.get_short() {
            flags.push(format!("-{short}"));
        }
        if let Some(long) = arg.get_long() {
            flags.push(format!("--{long}"));
        }
    }
    let joined = flags.join(" ");
    match shell {
        CompletionShell::Bash => format!(
            "_stacy_completions() {{\n    local cur=\"${{COMP_WORDS[COMP_CWORD]}}\"\n    COMPREPLY=( $(compgen -W \"{joined}\" -- \"$cur\") )\n}}\ncomplete -F _stacy_completions -o default stacy\n"
        ),
        CompletionShell::Zsh => {
            let mut specs = String::new();
            for arg in cmd.get_arguments() {
                let help = arg
                    .get_help()
                    .map(|h| h.to_string().replace('\'', "'\\''").replace(['[', ']'], ""))
                    .unwrap_or_default();
                if let Some(long) = arg.get_long() {
                    specs.push_str(&format!("  '--{long}[{help}]' \\\n"));
                }
            }
            format!("#compdef stacy\n_arguments -s \\\n{specs}  '*:target:_files'\n")
        }
        CompletionShell::Fish => {
            let mut out = String::new();
            for arg in cmd.get_arguments() {
                if let Some(long) = arg.get_long() {
                    let desc = arg
                        .get_help()
                        .map(|h| h.to_string().replace('\'', "\\'"))
                        .unwrap_or_default();
                    let short_part = arg
                        .get_short()
                        .map(|s| format!(" -s {s}"))
                        .unwrap_or_default();
                    out.push_str(&format!(
                        "complete -c stacy{short_part} -l {long} -d '{desc}'\n"
                    ));
                }
            }
            out
        }
    }
}

fn render_man_page() -> String {
    let cmd = Cli::command();
    let version = cmd.get_version().unwrap_or("0.1.0");
    let mut out = format!(
        ".TH STACY 1 \"2026\" \"stacy {version}\" \"User Commands\"\n.SH NAME\nstacy \\- fast, memory-safe CLI & RPC download utility\n.SH SYNOPSIS\n.B stacy\n[\\fIOPTIONS\\fR] [\\fITARGET\\fR...]\n.SH DESCRIPTION\nUnified segmented downloader and JSON-RPC 2.0 daemon for HTTP(S), FTP(S), SFTP, BitTorrent, and Metalink.\n.SH OPTIONS\n"
    );
    for arg in cmd.get_arguments() {
        let mut names = Vec::new();
        if let Some(s) = arg.get_short() {
            names.push(format!("\\-{s}"));
        }
        if let Some(l) = arg.get_long() {
            names.push(format!("\\-\\-{l}"));
        }
        if names.is_empty() {
            continue;
        }
        let help = arg.get_help().map(|h| h.to_string()).unwrap_or_default();
        out.push_str(&format!(".TP\n.B {}\n{}\n", names.join(", "), help));
    }
    out
}
