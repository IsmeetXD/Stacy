use std::path::PathBuf;

use clap::builder::styling::{AnsiColor, Effects, Styles};
use clap::{Parser, ValueEnum};
use stacy_core::{AllocationMode, BtEncryptionMode, FollowTorrentMode};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum FollowTorrentArg {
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
pub(crate) enum BtEncArg {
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
pub(crate) enum CompletionShell {
    Bash,
    Zsh,
    Fish,
    Powershell,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum AllocArg {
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
pub(crate) struct Cli {
    /// Target URLs (http/https/ftp/ftps/sftp), magnet: URIs, or local .torrent/.metalink/.meta4 files
    #[arg(
        value_name = "TARGET",
        long_help = "One or more download targets: HTTP(S), FTP(S), or SFTP URLs; magnet: URIs; local .torrent, .metalink, or .meta4 files; or tab-separated mirror URLs."
    )]
    pub(crate) targets: Vec<String>,

    /// Output directory for downloaded files [default: current directory]
    #[arg(
        short = 'd',
        long = "dir",
        value_name = "PATH",
        help_heading = "Download & Transfer"
    )]
    pub(crate) dir: Option<PathBuf>,

    /// Output file name for single-file downloads
    #[arg(
        short = 'o',
        long = "out",
        value_name = "FILENAME",
        help_heading = "Download & Transfer"
    )]
    pub(crate) out: Option<String>,

    /// Split a transfer into N concurrent segments [default: 4]
    #[arg(
        short = 's',
        long = "split",
        value_name = "N",
        help_heading = "Download & Transfer"
    )]
    pub(crate) split: Option<usize>,

    /// Maximum concurrent connections per server [default: 4]
    #[arg(
        short = 'x',
        long = "max-connection-per-server",
        value_name = "N",
        help_heading = "Download & Transfer"
    )]
    pub(crate) max_conn: Option<usize>,

    /// Minimum size before splitting into segments, e.g. 512K, 1M [default: 1M]
    #[arg(
        short = 'k',
        long = "min-split-size",
        value_name = "SIZE",
        help_heading = "Download & Transfer"
    )]
    pub(crate) min_split_size: Option<String>,

    /// Maximum parallel queued download jobs [default: 5]
    #[arg(
        short = 'j',
        long = "max-concurrent-downloads",
        value_name = "N",
        help_heading = "Download & Transfer"
    )]
    pub(crate) max_concurrent: Option<usize>,

    /// Read targets from file ('-' for stdin)
    #[arg(
        short = 'i',
        long = "input-file",
        value_name = "FILE",
        help_heading = "Download & Transfer",
        long_help = "Read download targets from FILE (use '-' for stdin). Blank lines and '#' comments are ignored; tab-separated URLs on a single line are treated as mirrors for one job."
    )]
    pub(crate) input_file: Option<String>,

    /// Max download speed per job, e.g. 500K, 2M, 0=unlimited [default: 0]
    #[arg(
        long = "max-download-limit",
        value_name = "RATE",
        help_heading = "Download & Transfer"
    )]
    pub(crate) max_download_limit: Option<String>,

    /// Max upload speed per job, e.g. 100K, 0=unlimited [default: 0]
    #[arg(
        long = "max-upload-limit",
        value_name = "RATE",
        help_heading = "Download & Transfer"
    )]
    pub(crate) max_upload_limit: Option<String>,

    /// Resume partial downloads from .stacy state files [default: enabled]
    #[arg(
        short = 'c',
        long = "continue",
        help_heading = "Storage, Resume & Verification"
    )]
    pub(crate) _continue_flag: bool,

    /// Disable automatic resume from .stacy state files
    #[arg(long = "no-continue", help_heading = "Storage, Resume & Verification")]
    pub(crate) no_continue: bool,

    /// Overwrite existing destination files instead of failing
    #[arg(
        long = "allow-overwrite",
        help_heading = "Storage, Resume & Verification"
    )]
    pub(crate) allow_overwrite: bool,

    /// Verify completed file digest (sha-512, sha-256, sha-1, md5)
    #[arg(
        long = "checksum",
        value_name = "ALGO=HEX",
        help_heading = "Storage, Resume & Verification",
        long_help = "Verify the downloaded file against an expected digest. Accepts '<algo>=<hex>' or '<algo>:<hex>' with algorithms sha-512, sha-256, sha-1, or md5."
    )]
    pub(crate) checksum: Option<String>,

    /// Disk space preallocation strategy [default: trunc]
    #[arg(
        long = "file-allocation",
        value_enum,
        value_name = "MODE",
        help_heading = "Storage, Resume & Verification",
        long_help = "Choose how output files are allocated on disk: 'none' (grow on write), 'trunc' (set file length upfront), or 'prealloc' (OS fallocate/F_PREALLOCATE)."
    )]
    pub(crate) allocation: Option<AllocArg>,

    /// In-memory write-coalescing cache size, e.g. 4M, 16M, 0=disabled [default: 0]
    #[arg(
        long = "disk-cache",
        value_name = "SIZE",
        help_heading = "Storage, Resume & Verification"
    )]
    pub(crate) disk_cache: Option<String>,

    /// Extra HTTP header, repeatable (e.g. "Authorization: Bearer ...")
    #[arg(
        short = 'H',
        long = "header",
        value_name = "HEADER",
        help_heading = "HTTP(S), Proxy & Auth"
    )]
    pub(crate) headers: Vec<String>,

    /// Custom HTTP User-Agent string [default: stacy/<version>]
    #[arg(
        short = 'U',
        long = "user-agent",
        value_name = "STRING",
        help_heading = "HTTP(S), Proxy & Auth"
    )]
    pub(crate) user_agent: Option<String>,

    /// Proxy URL for transfers (http://... or socks5://...)
    #[arg(
        long = "all-proxy",
        value_name = "URL",
        help_heading = "HTTP(S), Proxy & Auth"
    )]
    pub(crate) proxy: Option<String>,

    /// Disable TLS certificate verification (use with caution)
    #[arg(long = "insecure", help_heading = "HTTP(S), Proxy & Auth")]
    pub(crate) insecure: bool,

    /// Custom CA certificate bundle (PEM)
    #[arg(
        long = "ca-certificate",
        value_name = "PATH",
        help_heading = "HTTP(S), Proxy & Auth"
    )]
    pub(crate) ca_certificate: Option<PathBuf>,

    /// Client TLS certificate/key PEM file for mutual TLS
    #[arg(
        long = "certificate",
        value_name = "PATH",
        help_heading = "HTTP(S), Proxy & Auth"
    )]
    pub(crate) client_cert: Option<PathBuf>,

    /// Load HTTP cookies from Netscape/Mozilla cookies.txt
    #[arg(
        long = "load-cookies",
        value_name = "PATH",
        help_heading = "HTTP(S), Proxy & Auth"
    )]
    pub(crate) load_cookies: Option<PathBuf>,

    /// Save HTTP Set-Cookie headers to Netscape cookies.txt
    #[arg(
        long = "save-cookies",
        value_name = "PATH",
        help_heading = "HTTP(S), Proxy & Auth"
    )]
    pub(crate) save_cookies: Option<PathBuf>,

    /// Disable ~/.netrc credential lookup
    #[arg(short = 'n', long = "no-netrc", help_heading = "HTTP(S), Proxy & Auth")]
    pub(crate) no_netrc: bool,

    /// Custom .netrc credentials file path
    #[arg(
        long = "netrc-path",
        value_name = "PATH",
        help_heading = "HTTP(S), Proxy & Auth"
    )]
    pub(crate) netrc_path: Option<PathBuf>,

    /// Use FTP active mode (PORT/EPRT) instead of passive PASV/EPSV
    #[arg(long = "ftp-active", help_heading = "FTP / FTPS & SFTP")]
    pub(crate) ftp_active: bool,

    /// Connect using implicit FTPS TLS before FTP banner
    #[arg(long = "ftps-implicit", help_heading = "FTP / FTPS & SFTP")]
    pub(crate) ftps_implicit: bool,

    /// SSH private key path for SFTP authentication
    #[arg(
        long = "ssh-key",
        value_name = "PATH",
        help_heading = "FTP / FTPS & SFTP"
    )]
    pub(crate) ssh_key: Option<PathBuf>,

    /// Disable strict ~/.ssh/known_hosts host key verification for SFTP
    #[arg(long = "no-ssh-strict-host-key", help_heading = "FTP / FTPS & SFTP")]
    pub(crate) no_ssh_strict_host_key: bool,

    /// List files inside a .torrent or .metalink/.meta4 and exit
    #[arg(short = 'S', long = "show-files", help_heading = "BitTorrent")]
    pub(crate) show_files: bool,

    /// Select specific file indices from a multi-file torrent (e.g. 1-4,8)
    #[arg(
        long = "select-file",
        value_name = "INDICES",
        help_heading = "BitTorrent",
        long_help = "Download only selected file indices from a multi-file torrent (comma-separated indices or inclusive ranges, e.g. '1-4,8'). Inspect indices first with -S/--show-files."
    )]
    pub(crate) select_file: Option<String>,

    /// Remap output relative path for torrent file index (e.g. 2=isos/custom.iso)
    #[arg(
        long = "index-out",
        value_name = "IDX=PATH",
        help_heading = "BitTorrent",
        long_help = "Override the relative output path for a file inside a multi-file torrent using '<INDEX>=<PATH>'. Repeatable."
    )]
    pub(crate) index_out: Vec<String>,

    /// Local .torrent file for hybrid HTTP/FTP + BitTorrent swarming
    #[arg(
        short = 'T',
        long = "torrent-file",
        value_name = "PATH",
        help_heading = "BitTorrent"
    )]
    pub(crate) torrent_file: Option<PathBuf>,

    /// How to handle remote .torrent URLs [default: true]
    #[arg(
        long = "follow-torrent",
        value_enum,
        value_name = "MODE",
        help_heading = "BitTorrent",
        long_help = "Control behavior when a downloaded URL is a .torrent file: 'true' (save and start BitTorrent), 'mem' (parse in memory without saving .torrent), or 'false' (download file only)."
    )]
    pub(crate) follow_torrent: Option<FollowTorrentArg>,

    /// BitTorrent TCP peer listen port [default: 6881]
    #[arg(
        long = "bt-listen-port",
        value_name = "PORT",
        help_heading = "BitTorrent"
    )]
    pub(crate) bt_listen_port: Option<u16>,

    /// Maximum peers per torrent [default: 55]
    #[arg(long = "bt-max-peers", value_name = "N", help_heading = "BitTorrent")]
    pub(crate) bt_max_peers: Option<usize>,

    /// BitTorrent Message Stream Encryption policy [default: auto]
    #[arg(
        long = "bt-encryption",
        value_enum,
        value_name = "MODE",
        help_heading = "BitTorrent"
    )]
    pub(crate) bt_encryption: Option<BtEncArg>,

    /// Mainline DHT UDP listen port [default: 6881]
    #[arg(
        long = "dht-listen-port",
        value_name = "PORT",
        help_heading = "BitTorrent"
    )]
    pub(crate) dht_listen_port: Option<u16>,

    /// Disable Mainline DHT (BEP-5/32)
    #[arg(long = "disable-dht", help_heading = "BitTorrent")]
    pub(crate) disable_dht: bool,

    /// Disable Local Peer Discovery (LPD)
    #[arg(long = "disable-lpd", help_heading = "BitTorrent")]
    pub(crate) disable_lpd: bool,

    /// Seconds to seed after completion [default: 0]
    #[arg(long = "seed-time", value_name = "SECS", help_heading = "BitTorrent")]
    pub(crate) seed_time: Option<u64>,

    /// Share ratio to reach before stopping seeding
    #[arg(long = "seed-ratio", value_name = "RATIO", help_heading = "BitTorrent")]
    pub(crate) seed_ratio: Option<f64>,

    /// Seed existing files without verifying piece hashes first
    #[arg(long = "bt-seed-unverified", help_heading = "BitTorrent")]
    pub(crate) bt_seed_unverified: bool,

    /// Preferred Metalink mirror country/location codes (comma-separated or repeatable, e.g. us,de)
    #[arg(
        long = "metalink-location",
        value_name = "CC",
        value_delimiter = ',',
        help_heading = "Metalink"
    )]
    pub(crate) metalink_location: Vec<String>,

    /// Preferred Metalink mirror protocol (https, http, ftp, sftp)
    #[arg(
        long = "metalink-preferred-protocol",
        value_name = "PROTO",
        help_heading = "Metalink"
    )]
    pub(crate) metalink_preferred_protocol: Option<String>,

    /// Preferred Metalink OS tag for mirror ranking
    #[arg(long = "metalink-os", value_name = "OS", help_heading = "Metalink")]
    pub(crate) metalink_os: Option<String>,

    /// Preferred Metalink language tag for mirror ranking
    #[arg(
        long = "metalink-language",
        value_name = "LANG",
        help_heading = "Metalink"
    )]
    pub(crate) metalink_language: Option<String>,

    /// Start aria2-compatible JSON-RPC 2.0 HTTP & WebSocket daemon
    #[arg(long = "enable-rpc", help_heading = "JSON-RPC 2.0 Daemon")]
    pub(crate) enable_rpc: bool,

    /// JSON-RPC listen port
    #[arg(
        long = "rpc-listen-port",
        value_name = "PORT",
        default_value_t = 6800,
        help_heading = "JSON-RPC 2.0 Daemon"
    )]
    pub(crate) rpc_listen_port: u16,

    /// Bind RPC server to 0.0.0.0 instead of 127.0.0.1
    #[arg(long = "rpc-listen-all", help_heading = "JSON-RPC 2.0 Daemon")]
    pub(crate) rpc_listen_all: bool,

    /// Bearer / token secret required for RPC requests
    #[arg(
        long = "rpc-secret",
        value_name = "TOKEN",
        help_heading = "JSON-RPC 2.0 Daemon"
    )]
    pub(crate) rpc_secret: Option<String>,

    /// Add Access-Control-Allow-Origin: * CORS headers to RPC responses (for AriaNg/WebUIs)
    #[arg(long = "rpc-allow-origin-all", help_heading = "JSON-RPC 2.0 Daemon")]
    pub(crate) rpc_allow_origin_all: bool,

    /// Path to stacy.toml configuration file
    #[arg(
        long = "conf-path",
        value_name = "PATH",
        help_heading = "Config, Output & Utilities"
    )]
    pub(crate) conf_path: Option<PathBuf>,

    /// Skip loading stacy.toml configuration file
    #[arg(long = "no-conf", help_heading = "Config, Output & Utilities")]
    pub(crate) no_conf: bool,

    /// Emit machine-readable JSON summary to stdout
    #[arg(long = "json", help_heading = "Config, Output & Utilities")]
    pub(crate) json_output: bool,

    /// Quiet mode (suppress progress bars and completion summaries)
    #[arg(
        short = 'q',
        long = "quiet",
        help_heading = "Config, Output & Utilities"
    )]
    pub(crate) quiet: bool,

    /// Print categorized command & usage examples and exit (alias: -commands)
    #[arg(long = "commands", help_heading = "Config, Output & Utilities")]
    pub(crate) commands: bool,

    /// Print shell completion script and exit
    #[arg(
        long = "generate-completions",
        value_enum,
        value_name = "SHELL",
        help_heading = "Config, Output & Utilities"
    )]
    pub(crate) generate_completions: Option<CompletionShell>,

    /// Print troff man page (stacy.1) and exit
    #[arg(long = "generate-man", help_heading = "Config, Output & Utilities")]
    pub(crate) generate_man: bool,

    /// Probe local JSON-RPC /healthz endpoint and exit 0 if healthy (for Docker/systemd)
    #[arg(long = "healthcheck", help_heading = "Config, Output & Utilities")]
    pub(crate) healthcheck: bool,
}

pub(crate) fn normalize_cli_args<I, S>(args: I) -> Vec<std::ffi::OsString>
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
