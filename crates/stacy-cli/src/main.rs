mod config;
mod runner;
mod ui;

use std::io::{BufRead, IsTerminal};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use clap::builder::styling::{AnsiColor, Effects, Styles};
use clap::{CommandFactory, Parser, ValueEnum};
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
    Powershell,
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

include!(concat!(env!("OUT_DIR"), "/version_info.rs"));

fn cli_styles() -> Styles {
    Styles::styled()
        .header(AnsiColor::Cyan.on_default() | Effects::BOLD)
        .usage(AnsiColor::Cyan.on_default() | Effects::BOLD)
        .literal(AnsiColor::Green.on_default() | Effects::BOLD)
        .placeholder(AnsiColor::Yellow.on_default())
        .valid(AnsiColor::Green.on_default())
        .invalid(AnsiColor::Red.on_default() | Effects::BOLD)
        .error(AnsiColor::Red.on_default() | Effects::BOLD)
}

const LONG_ABOUT: &str = "\
Fast, memory-safe multi-protocol CLI downloader and aria2-compatible JSON-RPC 2.0 daemon.

Unifies HTTP(S), FTP/FTPS, SFTP, BitTorrent, and Metalink behind a segmented piece-oriented
transfer engine with atomic .stacy resume state, OS-native preallocation, checksum validation,
and multi-mirror failover.";

const AFTER_HELP: &str = "\
Examples:
  stacy -x 8 -s 8 \"https://example.com/archive.tar.zst\"
  stacy -d ~/Downloads -o distro.iso --checksum=\"sha-256=<hex>\" \"https://example.com/distro.iso\"
  stacy -j 4 -i urls.txt
  stacy --seed-time=0 \"magnet:?xt=urn:btih:...\"
  stacy --enable-rpc --rpc-listen-port=6800 --rpc-secret=mysecret

Configuration:
  Loads $XDG_CONFIG_HOME/stacy/stacy.toml or ~/.config/stacy/stacy.toml by default.
  Run `stacy --help` for full option details, config notes, and exit codes.";

const AFTER_LONG_HELP: &str = "\
Examples:
  Segmented HTTP(S) download with resume, write cache, and SHA-256 verification:
    stacy -x 8 -s 8 -d ~/Downloads -o distro.iso --disk-cache=4M \\
      --checksum=\"sha-256=<hex>\" \"https://example.com/distro.iso\"

  Batch queue from stdin (one target per line, or tab-separated mirror URLs):
    cat urls.txt | stacy -j 4 -x 4 -i -

  Inspect and selectively download files from a .torrent or Magnet URI:
    stacy -S path/to/multi.torrent
    stacy --select-file=1-3 --index-out=\"2=isos/custom.iso\" path/to/multi.torrent

  Hybrid HTTP mirror + BitTorrent swarm:
    stacy -T path/to/file.torrent \"https://mirror.example.com/file.iso\"

  SFTP transfer with explicit SSH private key (verifies ~/.ssh/known_hosts by default):
    stacy -s 4 --ssh-key=~/.ssh/id_ed25519 \"sftp://deploy@files.example.com/app.tar.gz\"

  Start aria2-compatible JSON-RPC 2.0 HTTP + WebSocket daemon:
    stacy --enable-rpc --rpc-listen-port=6800 --rpc-secret=mysecret --rpc-allow-origin-all

Configuration:
  Defaults are read from $XDG_CONFIG_HOME/stacy/stacy.toml or ~/.config/stacy/stacy.toml
  unless --conf-path or --no-conf is passed. CLI flags override stacy.toml values.
  In RPC daemon mode on Unix, sending SIGHUP reloads stacy.toml dynamically.

Exit Codes:
  0  All transfers completed (or utility command succeeded)
  1  One or more transfers failed or a runtime error occurred
  2  Invalid CLI usage or no targets specified";

#[derive(Debug, Clone, Parser)]
#[command(
    name = "stacy",
    version = env!("CARGO_PKG_VERSION"),
    long_version = LONG_VERSION,
    styles = cli_styles(),
    max_term_width = 104,
    override_usage = "stacy [OPTIONS] [TARGET]...",
    about = "Fast, memory-safe multi-protocol CLI downloader & JSON-RPC 2.0 daemon",
    long_about = LONG_ABOUT,
    after_help = AFTER_HELP,
    after_long_help = AFTER_LONG_HELP,
)]
struct Cli {
    /// Target URLs (http/https/ftp/ftps/sftp), magnet: URIs, or local .torrent/.metalink/.meta4 files
    #[arg(
        value_name = "TARGET",
        long_help = "One or more download targets: HTTP(S), FTP(S), or SFTP URLs; magnet: URIs; local .torrent, .metalink, or .meta4 files; or tab-separated mirror URLs."
    )]
    targets: Vec<String>,

    /// Output directory for downloaded files [default: current directory]
    #[arg(
        short = 'd',
        long = "dir",
        value_name = "PATH",
        help_heading = "Download & Transfer"
    )]
    dir: Option<PathBuf>,

    /// Output file name for single-file downloads
    #[arg(
        short = 'o',
        long = "out",
        value_name = "FILENAME",
        help_heading = "Download & Transfer"
    )]
    out: Option<String>,

    /// Split a transfer into N concurrent segments [default: 4]
    #[arg(
        short = 's',
        long = "split",
        value_name = "N",
        help_heading = "Download & Transfer"
    )]
    split: Option<usize>,

    /// Maximum concurrent connections per server [default: 4]
    #[arg(
        short = 'x',
        long = "max-connection-per-server",
        value_name = "N",
        help_heading = "Download & Transfer"
    )]
    max_conn: Option<usize>,

    /// Minimum size before splitting into segments, e.g. 512K, 1M [default: 1M]
    #[arg(
        short = 'k',
        long = "min-split-size",
        value_name = "SIZE",
        help_heading = "Download & Transfer"
    )]
    min_split_size: Option<String>,

    /// Maximum parallel queued download jobs [default: 5]
    #[arg(
        short = 'j',
        long = "max-concurrent-downloads",
        value_name = "N",
        help_heading = "Download & Transfer"
    )]
    max_concurrent: Option<usize>,

    /// Read targets from file ('-' for stdin)
    #[arg(
        short = 'i',
        long = "input-file",
        value_name = "FILE",
        help_heading = "Download & Transfer",
        long_help = "Read download targets from FILE (use '-' for stdin). Blank lines and '#' comments are ignored; tab-separated URLs on a single line are treated as mirrors for one job."
    )]
    input_file: Option<String>,

    /// Max download speed per job, e.g. 500K, 2M, 0=unlimited [default: 0]
    #[arg(
        long = "max-download-limit",
        value_name = "RATE",
        help_heading = "Download & Transfer"
    )]
    max_download_limit: Option<String>,

    /// Max upload speed per job, e.g. 100K, 0=unlimited [default: 0]
    #[arg(
        long = "max-upload-limit",
        value_name = "RATE",
        help_heading = "Download & Transfer"
    )]
    max_upload_limit: Option<String>,

    /// Resume partial downloads from .stacy state files [default: enabled]
    #[arg(
        short = 'c',
        long = "continue",
        help_heading = "Storage, Resume & Verification"
    )]
    _continue_flag: bool,

    /// Disable automatic resume from .stacy state files
    #[arg(long = "no-continue", help_heading = "Storage, Resume & Verification")]
    no_continue: bool,

    /// Overwrite existing destination files instead of failing
    #[arg(
        long = "allow-overwrite",
        help_heading = "Storage, Resume & Verification"
    )]
    allow_overwrite: bool,

    /// Verify completed file digest (sha-512, sha-256, sha-1, md5)
    #[arg(
        long = "checksum",
        value_name = "ALGO=HEX",
        help_heading = "Storage, Resume & Verification",
        long_help = "Verify the downloaded file against an expected digest. Accepts '<algo>=<hex>' or '<algo>:<hex>' with algorithms sha-512, sha-256, sha-1, or md5."
    )]
    checksum: Option<String>,

    /// Disk space preallocation strategy [default: trunc]
    #[arg(
        long = "file-allocation",
        value_enum,
        value_name = "MODE",
        help_heading = "Storage, Resume & Verification",
        long_help = "Choose how output files are allocated on disk: 'none' (grow on write), 'trunc' (set file length upfront), or 'prealloc' (OS fallocate/F_PREALLOCATE)."
    )]
    allocation: Option<AllocArg>,

    /// In-memory write-coalescing cache size, e.g. 4M, 16M, 0=disabled [default: 0]
    #[arg(
        long = "disk-cache",
        value_name = "SIZE",
        help_heading = "Storage, Resume & Verification"
    )]
    disk_cache: Option<String>,

    /// Extra HTTP header, repeatable (e.g. "Authorization: Bearer ...")
    #[arg(
        short = 'H',
        long = "header",
        value_name = "HEADER",
        help_heading = "HTTP(S), Proxy & Auth"
    )]
    headers: Vec<String>,

    /// Custom HTTP User-Agent string [default: stacy/<version>]
    #[arg(
        short = 'U',
        long = "user-agent",
        value_name = "STRING",
        help_heading = "HTTP(S), Proxy & Auth"
    )]
    user_agent: Option<String>,

    /// Proxy URL for transfers (http://... or socks5://...)
    #[arg(
        long = "all-proxy",
        value_name = "URL",
        help_heading = "HTTP(S), Proxy & Auth"
    )]
    proxy: Option<String>,

    /// Disable TLS certificate verification (use with caution)
    #[arg(long = "insecure", help_heading = "HTTP(S), Proxy & Auth")]
    insecure: bool,

    /// Custom CA certificate bundle (PEM)
    #[arg(
        long = "ca-certificate",
        value_name = "PATH",
        help_heading = "HTTP(S), Proxy & Auth"
    )]
    ca_certificate: Option<PathBuf>,

    /// Client TLS certificate/key PEM file for mutual TLS
    #[arg(
        long = "certificate",
        value_name = "PATH",
        help_heading = "HTTP(S), Proxy & Auth"
    )]
    client_cert: Option<PathBuf>,

    /// Load HTTP cookies from Netscape/Mozilla cookies.txt
    #[arg(
        long = "load-cookies",
        value_name = "PATH",
        help_heading = "HTTP(S), Proxy & Auth"
    )]
    load_cookies: Option<PathBuf>,

    /// Save HTTP Set-Cookie headers to Netscape cookies.txt
    #[arg(
        long = "save-cookies",
        value_name = "PATH",
        help_heading = "HTTP(S), Proxy & Auth"
    )]
    save_cookies: Option<PathBuf>,

    /// Disable ~/.netrc credential lookup
    #[arg(short = 'n', long = "no-netrc", help_heading = "HTTP(S), Proxy & Auth")]
    no_netrc: bool,

    /// Custom .netrc credentials file path
    #[arg(
        long = "netrc-path",
        value_name = "PATH",
        help_heading = "HTTP(S), Proxy & Auth"
    )]
    netrc_path: Option<PathBuf>,

    /// Use FTP active mode (PORT/EPRT) instead of passive PASV/EPSV
    #[arg(long = "ftp-active", help_heading = "FTP / FTPS & SFTP")]
    ftp_active: bool,

    /// Connect using implicit FTPS TLS before FTP banner
    #[arg(long = "ftps-implicit", help_heading = "FTP / FTPS & SFTP")]
    ftps_implicit: bool,

    /// SSH private key path for SFTP authentication
    #[arg(
        long = "ssh-key",
        value_name = "PATH",
        help_heading = "FTP / FTPS & SFTP"
    )]
    ssh_key: Option<PathBuf>,

    /// Disable strict ~/.ssh/known_hosts host key verification for SFTP
    #[arg(long = "no-ssh-strict-host-key", help_heading = "FTP / FTPS & SFTP")]
    no_ssh_strict_host_key: bool,

    /// List files inside a .torrent or .metalink/.meta4 and exit
    #[arg(short = 'S', long = "show-files", help_heading = "BitTorrent")]
    show_files: bool,

    /// Select specific file indices from a multi-file torrent (e.g. 1-4,8)
    #[arg(
        long = "select-file",
        value_name = "INDICES",
        help_heading = "BitTorrent",
        long_help = "Download only selected file indices from a multi-file torrent (comma-separated indices or inclusive ranges, e.g. '1-4,8'). Inspect indices first with -S/--show-files."
    )]
    select_file: Option<String>,

    /// Remap output relative path for torrent file index (e.g. 2=isos/custom.iso)
    #[arg(
        long = "index-out",
        value_name = "IDX=PATH",
        help_heading = "BitTorrent",
        long_help = "Override the relative output path for a file inside a multi-file torrent using '<INDEX>=<PATH>'. Repeatable."
    )]
    index_out: Vec<String>,

    /// Local .torrent file for hybrid HTTP/FTP + BitTorrent swarming
    #[arg(
        short = 'T',
        long = "torrent-file",
        value_name = "PATH",
        help_heading = "BitTorrent"
    )]
    torrent_file: Option<PathBuf>,

    /// How to handle remote .torrent URLs [default: true]
    #[arg(
        long = "follow-torrent",
        value_enum,
        value_name = "MODE",
        help_heading = "BitTorrent",
        long_help = "Control behavior when a downloaded URL is a .torrent file: 'true' (save and start BitTorrent), 'mem' (parse in memory without saving .torrent), or 'false' (download file only)."
    )]
    follow_torrent: Option<FollowTorrentArg>,

    /// BitTorrent TCP peer listen port [default: 6881]
    #[arg(
        long = "bt-listen-port",
        value_name = "PORT",
        help_heading = "BitTorrent"
    )]
    bt_listen_port: Option<u16>,

    /// Maximum peers per torrent [default: 55]
    #[arg(long = "bt-max-peers", value_name = "N", help_heading = "BitTorrent")]
    bt_max_peers: Option<usize>,

    /// BitTorrent Message Stream Encryption policy [default: auto]
    #[arg(
        long = "bt-encryption",
        value_enum,
        value_name = "MODE",
        help_heading = "BitTorrent"
    )]
    bt_encryption: Option<BtEncArg>,

    /// Mainline DHT UDP listen port [default: 6881]
    #[arg(
        long = "dht-listen-port",
        value_name = "PORT",
        help_heading = "BitTorrent"
    )]
    dht_listen_port: Option<u16>,

    /// Disable Mainline DHT (BEP-5/32)
    #[arg(long = "disable-dht", help_heading = "BitTorrent")]
    disable_dht: bool,

    /// Disable Local Peer Discovery (LPD)
    #[arg(long = "disable-lpd", help_heading = "BitTorrent")]
    disable_lpd: bool,

    /// Seconds to seed after completion [default: 0]
    #[arg(long = "seed-time", value_name = "SECS", help_heading = "BitTorrent")]
    seed_time: Option<u64>,

    /// Share ratio to reach before stopping seeding
    #[arg(long = "seed-ratio", value_name = "RATIO", help_heading = "BitTorrent")]
    seed_ratio: Option<f64>,

    /// Seed existing files without verifying piece hashes first
    #[arg(long = "bt-seed-unverified", help_heading = "BitTorrent")]
    bt_seed_unverified: bool,

    /// Preferred Metalink mirror country/location codes (comma-separated or repeatable, e.g. us,de)
    #[arg(
        long = "metalink-location",
        value_name = "CC",
        value_delimiter = ',',
        help_heading = "Metalink"
    )]
    metalink_location: Vec<String>,

    /// Preferred Metalink mirror protocol (https, http, ftp, sftp)
    #[arg(
        long = "metalink-preferred-protocol",
        value_name = "PROTO",
        help_heading = "Metalink"
    )]
    metalink_preferred_protocol: Option<String>,

    /// Preferred Metalink OS tag for mirror ranking
    #[arg(long = "metalink-os", value_name = "OS", help_heading = "Metalink")]
    metalink_os: Option<String>,

    /// Preferred Metalink language tag for mirror ranking
    #[arg(
        long = "metalink-language",
        value_name = "LANG",
        help_heading = "Metalink"
    )]
    metalink_language: Option<String>,

    /// Start aria2-compatible JSON-RPC 2.0 HTTP & WebSocket daemon
    #[arg(long = "enable-rpc", help_heading = "JSON-RPC 2.0 Daemon")]
    enable_rpc: bool,

    /// JSON-RPC listen port
    #[arg(
        long = "rpc-listen-port",
        value_name = "PORT",
        default_value_t = 6800,
        help_heading = "JSON-RPC 2.0 Daemon"
    )]
    rpc_listen_port: u16,

    /// Bind RPC server to 0.0.0.0 instead of 127.0.0.1
    #[arg(long = "rpc-listen-all", help_heading = "JSON-RPC 2.0 Daemon")]
    rpc_listen_all: bool,

    /// Bearer / token secret required for RPC requests
    #[arg(
        long = "rpc-secret",
        value_name = "TOKEN",
        help_heading = "JSON-RPC 2.0 Daemon"
    )]
    rpc_secret: Option<String>,

    /// Add Access-Control-Allow-Origin: * CORS headers to RPC responses (for AriaNg/WebUIs)
    #[arg(long = "rpc-allow-origin-all", help_heading = "JSON-RPC 2.0 Daemon")]
    rpc_allow_origin_all: bool,

    /// Path to stacy.toml configuration file
    #[arg(
        long = "conf-path",
        value_name = "PATH",
        help_heading = "Config, Output & Utilities"
    )]
    conf_path: Option<PathBuf>,

    /// Skip loading stacy.toml configuration file
    #[arg(long = "no-conf", help_heading = "Config, Output & Utilities")]
    no_conf: bool,

    /// Emit machine-readable JSON summary to stdout
    #[arg(long = "json", help_heading = "Config, Output & Utilities")]
    json_output: bool,

    /// Quiet mode (suppress progress bars and completion summaries)
    #[arg(
        short = 'q',
        long = "quiet",
        help_heading = "Config, Output & Utilities"
    )]
    quiet: bool,

    /// Print categorized command & usage examples and exit (alias: -commands)
    #[arg(long = "commands", help_heading = "Config, Output & Utilities")]
    commands: bool,

    /// Print shell completion script and exit
    #[arg(
        long = "generate-completions",
        value_enum,
        value_name = "SHELL",
        help_heading = "Config, Output & Utilities"
    )]
    generate_completions: Option<CompletionShell>,

    /// Print troff man page (stacy.1) and exit
    #[arg(long = "generate-man", help_heading = "Config, Output & Utilities")]
    generate_man: bool,

    /// Probe local JSON-RPC /healthz endpoint and exit 0 if healthy (for Docker/systemd)
    #[arg(long = "healthcheck", help_heading = "Config, Output & Utilities")]
    healthcheck: bool,
}

#[tokio::main]
async fn main() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    let cli = Cli::parse_from(normalize_cli_args(std::env::args_os()));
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
    if cli.commands {
        print!("{}", render_commands());
        return Ok(0);
    }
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
        cli.conf_path
            .as_deref()
            .map(expand_tilde)
            .or_else(default_config_path)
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
        if !rpc_allow_origin_all && let Some(cors) = cfg.rpc_allow_origin_all {
            rpc_allow_origin_all = cors;
        }
    }

    if cli.healthcheck {
        return Ok(run_healthcheck(rpc_port).await);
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
        let bytes = std::fs::read(expand_tilde(tf))?;
        Some(TorrentMeta::from_bytes(&bytes)?)
    } else {
        None
    };

    let runner = Arc::new(StacyRunner { hybrid_torrent });
    let manager = JobManager::new(runner, options.max_concurrent_downloads);

    // Install SIGINT / SIGTERM graceful shutdown handler so active .stacy resume state is flushed.
    install_shutdown_signals(Arc::clone(&manager));

    let initial_labels = targets.clone();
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
    let started = Instant::now();
    let (results, elapsed) = if show_tty_progress {
        ui::wait_with_progress(&manager, &options, &initial_labels).await
    } else {
        (manager.wait_all().await, started.elapsed())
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
            if !cli.json_output && !show_tty_progress {
                eprintln!(
                    "[{}] FAILED: {}",
                    snap.gid,
                    snap.error_message.as_deref().unwrap_or("unknown error")
                );
            }
        } else if snap.status == JobStatus::Complete
            && !cli.quiet
            && !cli.json_output
            && !show_tty_progress
        {
            let files = if snap.files.is_empty() {
                snap.gid.clone()
            } else {
                snap.files.join(", ")
            };
            println!("Completed: {files} ({} bytes)", snap.completed_length);
        }
    }

    if show_tty_progress && !results.is_empty() {
        let color = std::env::var_os("NO_COLOR").is_none();
        println!(
            "\n{}",
            ui::render_transfer_summary(&results, &options, elapsed, color)
        );
    }

    Ok(if had_error { 1 } else { 0 })
}

async fn run_healthcheck(port: u16) -> i32 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let timeout = std::time::Duration::from_secs(2);
    let Ok(Ok(mut stream)) =
        tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr)).await
    else {
        return 1;
    };
    let req =
        format!("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).await.is_err() {
        return 1;
    }
    let mut buf = [0u8; 256];
    match tokio::time::timeout(timeout, stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            let head = String::from_utf8_lossy(&buf[..n]);
            if head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200") {
                0
            } else {
                1
            }
        }
        _ => 1,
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
            println!(
                "Torrent: {} (infohash: {})",
                meta.name,
                meta.info_hash_hex()
            );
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

fn normalize_cli_args<I, S>(args: I) -> Vec<std::ffi::OsString>
where
    I: IntoIterator<Item = S>,
    S: Into<std::ffi::OsString>,
{
    args.into_iter()
        .map(|arg| {
            let os: std::ffi::OsString = arg.into();
            if os == "-commands" {
                std::ffi::OsString::from("--commands")
            } else {
                os
            }
        })
        .collect()
}

fn expand_tilde(path: &Path) -> PathBuf {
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

fn apply_cli_overrides(opts: &mut TransferOptions, cli: &Cli) -> stacy_core::Result<()> {
    if let Some(ref d) = cli.dir {
        opts.dir = expand_tilde(d);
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
        opts.disk_cache_bytes = parse_speed_limit(dc)
            .ok_or_else(|| stacy_core::StacyError::Config(format!("Invalid disk-cache: {dc}")))?
            as usize;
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

fn render_commands() -> &'static str {
    "\
stacy Commands & Usage Examples
===============================

HTTP(S), Checksums & Resume:
  # Segmented 8-connection download with automatic resume (.stacy state file)
  stacy -x 8 -s 8 -c \"https://example.com/archive.tar.zst\"

  # Download to a custom directory/filename with SHA-256 verification and 4 MiB write cache
  stacy -d ~/Downloads -o distro.iso --disk-cache=4M \\
    --checksum=\"sha-256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\" \\
    \"https://example.com/distro.iso\"

  # Machine-readable JSON summary output (ideal for CI/CD)
  stacy --json -q \"https://example.com/artifact.tar.gz\"

Batch Downloads & Mirrors:
  # Read targets from a file (one URL per line, or tab-separated mirror URLs on the same line)
  stacy -j 4 -x 4 -i urls.txt

  # Or pipe targets via stdin
  cat urls.txt | stacy -i -

BitTorrent & Magnet URIs:
  # Download a .torrent file or Magnet URI and stop seeding immediately on completion
  stacy --seed-time=0 path/to/file.torrent
  stacy --seed-time=0 \"magnet:?xt=urn:btih:248D0A1CD08284299DE78D5C1ED359BB46717D8C&dn=aria2\"

  # Inspect files inside a .torrent or .meta4 before downloading
  stacy -S path/to/multi.torrent

  # Download only file indices 1-3 and remap index 2's output path
  stacy --select-file=1-3 --index-out=\"2=isos/custom.iso\" path/to/multi.torrent

  # Hybrid HTTP mirror + BitTorrent swarm
  stacy -T path/to/file.torrent \"https://mirror.example.com/file.iso\"

FTP / FTPS, SFTP & Metalink:
  # FTP / FTPS (uses ~/.netrc automatically if credentials are omitted from the URI)
  stacy \"ftp://user:pass@ftp.example.com/pub/release.tar.gz\"
  stacy \"ftps://ftp.example.com/pub/release.tar.gz\"

  # SFTP with SSH key or ssh-agent (strict ~/.ssh/known_hosts enabled by default)
  stacy -s 4 --ssh-key=~/.ssh/id_ed25519 \"sftp://deploy@files.example.com/releases/app.tar.gz\"

  # Metalink with preferred country and protocol
  stacy --metalink-location=us,de --metalink-preferred-protocol=https release.meta4

JSON-RPC 2.0 Daemon:
  # Start HTTP + WebSocket JSON-RPC server (aria2.* & stacy.* compatible)
  stacy --enable-rpc --rpc-listen-port=6800 --rpc-secret=mysecret --rpc-allow-origin-all

Shell Completions & Man Page:
  # Generate shell completions (bash, zsh, fish)
  stacy --generate-completions zsh > _stacy

  # Generate troff man page
  stacy --generate-man > stacy.1

More:
  stacy -h         Categorized CLI flags & quick summary
  stacy --help     Full flag documentation & exit codes
  stacy --version  Build, protocol, security & daemon capabilities
"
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
        CompletionShell::Powershell => {
            let quoted: Vec<String> = flags.iter().map(|f| format!("'{f}'")).collect();
            format!(
                "Register-ArgumentCompleter -Native -CommandName stacy -ScriptBlock {{\n    param($wordToComplete, $commandAst, $cursorPosition)\n    @({}) | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{\n        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterName', $_)\n    }}\n}}\n",
                quoted.join(", ")
            )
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_cli_definition() {
        Cli::command().debug_assert();
    }

    #[test]
    fn short_help_is_grouped_and_includes_examples() {
        let mut cmd = Cli::command();
        let short_help = cmd.render_help().to_string();
        for heading in [
            "Download & Transfer:",
            "Storage, Resume & Verification:",
            "HTTP(S), Proxy & Auth:",
            "FTP / FTPS & SFTP:",
            "BitTorrent:",
            "Metalink:",
            "JSON-RPC 2.0 Daemon:",
            "Config, Output & Utilities:",
            "Examples:",
            "Configuration:",
        ] {
            assert!(
                short_help.contains(heading),
                "short help missing heading '{heading}'"
            );
        }
    }

    #[test]
    fn long_help_includes_extended_sections() {
        let mut cmd = Cli::command();
        let long_help = cmd.render_long_help().to_string();
        assert!(long_help.contains("Exit Codes:"));
        assert!(long_help.contains("SIGHUP"));
        assert!(long_help.contains("--select-file"));
    }

    #[test]
    fn version_and_long_version_output() {
        let cmd = Cli::command();
        let short_ver = cmd.render_version();
        assert_eq!(
            short_ver.trim(),
            format!("stacy {}", env!("CARGO_PKG_VERSION"))
        );

        let long_ver = cmd.render_long_version();
        assert!(long_ver.starts_with(&format!("stacy {}", env!("CARGO_PKG_VERSION"))));
        for needle in [
            "compiler:",
            "protocols:",
            "security:",
            "checksums:",
            "daemon:",
            "license:",
        ] {
            assert!(
                long_ver.contains(needle),
                "long version missing field '{needle}':\n{long_ver}"
            );
        }
    }

    #[test]
    fn commands_flag_and_alias_work() {
        let cli_single = Cli::try_parse_from(normalize_cli_args(["stacy", "-commands"])).unwrap();
        assert!(cli_single.commands);

        let cli_double = Cli::try_parse_from(normalize_cli_args(["stacy", "--commands"])).unwrap();
        assert!(cli_double.commands);

        let out = render_commands();
        for section in [
            "HTTP(S), Checksums & Resume:",
            "Batch Downloads & Mirrors:",
            "BitTorrent & Magnet URIs:",
            "FTP / FTPS, SFTP & Metalink:",
            "JSON-RPC 2.0 Daemon:",
            "Shell Completions & Man Page:",
        ] {
            assert!(out.contains(section), "commands output missing '{section}'");
        }
    }

    #[test]
    fn readme_usage_examples_parse_and_override_correctly() {
        // Segmented HTTP + resume
        let c1 = Cli::try_parse_from([
            "stacy",
            "-x",
            "8",
            "-s",
            "8",
            "-c",
            "https://example.com/archive.tar.zst",
        ])
        .unwrap();
        let mut o1 = TransferOptions::default();
        apply_cli_overrides(&mut o1, &c1).unwrap();
        assert_eq!(o1.max_connection_per_server, 8);
        assert_eq!(o1.split, 8);
        assert!(o1.auto_continue);

        // Dir, out, disk-cache, checksum
        let c2 = Cli::try_parse_from([
            "stacy",
            "-d",
            "~/Downloads",
            "-o",
            "distro.iso",
            "--disk-cache=4M",
            "--checksum=sha-256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "https://example.com/distro.iso",
        ])
        .unwrap();
        let mut o2 = TransferOptions::default();
        apply_cli_overrides(&mut o2, &c2).unwrap();
        assert_eq!(o2.out.as_deref(), Some("distro.iso"));
        assert_eq!(o2.disk_cache_bytes, 4 * 1024 * 1024);
        assert!(o2.checksum.is_some());
        if let Some(home) = stacy_core::home_dir() {
            assert_eq!(o2.dir, home.join("Downloads"));
        }

        // JSON + quiet
        let c3 = Cli::try_parse_from([
            "stacy",
            "--json",
            "-q",
            "https://example.com/artifact.tar.gz",
        ])
        .unwrap();
        assert!(c3.json_output && c3.quiet);

        // Batch file & stdin
        let c4 = Cli::try_parse_from(["stacy", "-j", "4", "-x", "4", "-i", "urls.txt"]).unwrap();
        assert_eq!(c4.max_concurrent, Some(4));
        assert_eq!(c4.input_file.as_deref(), Some("urls.txt"));
        let c5 = Cli::try_parse_from(["stacy", "-i", "-"]).unwrap();
        assert_eq!(c5.input_file.as_deref(), Some("-"));

        // BitTorrent & Magnet
        let c6 = Cli::try_parse_from([
            "stacy",
            "--seed-time=0",
            "magnet:?xt=urn:btih:248D0A1CD08284299DE78D5C1ED359BB46717D8C&dn=aria2",
        ])
        .unwrap();
        assert_eq!(c6.seed_time, Some(0));
        assert!(matches!(
            classify_target(&c6.targets[0]),
            JobSpec::Magnet { .. }
        ));

        let c7 = Cli::try_parse_from(["stacy", "-S", "path/to/multi.torrent"]).unwrap();
        assert!(c7.show_files);

        let c8 = Cli::try_parse_from([
            "stacy",
            "--select-file=1-3",
            "--index-out=2=isos/custom.iso",
            "path/to/multi.torrent",
        ])
        .unwrap();
        let mut o8 = TransferOptions::default();
        apply_cli_overrides(&mut o8, &c8).unwrap();
        assert_eq!(o8.select_files, vec![1, 2, 3]);
        assert_eq!(
            o8.index_out.get(&2).map(String::as_str),
            Some("isos/custom.iso")
        );

        let c9 = Cli::try_parse_from([
            "stacy",
            "-T",
            "path/to/file.torrent",
            "https://mirror.example.com/file.iso",
        ])
        .unwrap();
        assert_eq!(
            c9.torrent_file.as_deref(),
            Some(Path::new("path/to/file.torrent"))
        );

        // FTP / FTPS / SFTP
        let c10 = Cli::try_parse_from([
            "stacy",
            "-s",
            "4",
            "--ssh-key=~/.ssh/id_ed25519",
            "sftp://deploy@files.example.com/releases/app.tar.gz",
        ])
        .unwrap();
        let mut o10 = TransferOptions::default();
        apply_cli_overrides(&mut o10, &c10).unwrap();
        if let Some(home) = stacy_core::home_dir() {
            assert_eq!(o10.ssh_key, Some(home.join(".ssh/id_ed25519")));
        }

        // Metalink comma-delimited locations & preferred protocol
        let c11 = Cli::try_parse_from([
            "stacy",
            "--metalink-location=us,de",
            "--metalink-preferred-protocol=https",
            "release.meta4",
        ])
        .unwrap();
        let mut o11 = TransferOptions::default();
        apply_cli_overrides(&mut o11, &c11).unwrap();
        assert_eq!(o11.metalink_location, vec!["us", "de"]);
        assert_eq!(o11.metalink_preferred_protocol.as_deref(), Some("https"));

        // Completions & man page
        let c12 = Cli::try_parse_from(["stacy", "--generate-completions", "zsh"]).unwrap();
        assert!(matches!(
            c12.generate_completions,
            Some(CompletionShell::Zsh)
        ));
        assert!(!render_completions(CompletionShell::Zsh).is_empty());
        assert!(
            render_completions(CompletionShell::Powershell).contains("Register-ArgumentCompleter")
        );

        let c13 = Cli::try_parse_from(["stacy", "--generate-man"]).unwrap();
        assert!(c13.generate_man);
        assert!(render_man_page().contains(".TH STACY 1"));

        let c14 =
            Cli::try_parse_from(["stacy", "--healthcheck", "--rpc-listen-port", "6805"]).unwrap();
        assert!(c14.healthcheck);
        assert_eq!(c14.rpc_listen_port, 6805);
    }
}
