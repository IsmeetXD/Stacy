#![forbid(unsafe_code)]

mod cli;
mod config;
mod docs;
mod overrides;
mod runner;
mod signals;
mod ui;

use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use clap::Parser;
use stacy_bt::TorrentMeta;
use stacy_core::{JobManager, JobSpec, JobStatus, TransferOptions};
use stacy_metalink::parse_metalink;
use stacy_rpc::serve_rpc_with_shared_options;
use tracing_subscriber::EnvFilter;

use crate::cli::{Cli, normalize_cli_args};
use crate::config::{apply_file_config, default_config_path, load_file_config};
use crate::docs::{render_commands, render_completions, render_man_page};
use crate::overrides::{apply_cli_overrides, classify_target, expand_tilde, read_input_targets};
use crate::runner::StacyRunner;
use crate::signals::{RpcDaemonStaticConfig, install_shutdown_signals, install_sighup_reload};

#[tokio::main]
async fn main() -> ExitCode {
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
    ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1))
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

    if cli.healthcheck
        && let Some(port) = cli.rpc_listen_port
    {
        return Ok(run_healthcheck(port).await);
    }

    let mut options = TransferOptions::default();
    let mut cfg_rpc_port = None;
    let mut rpc_listen_all = cli.rpc_listen_all;
    let mut rpc_secret = cli.rpc_secret.clone();
    let mut rpc_allow_origin_all = cli.rpc_allow_origin_all;
    let explicit_conf = cli.conf_path.is_some();
    let cfg_path = if cli.no_conf {
        None
    } else {
        cli.conf_path
            .as_deref()
            .map(expand_tilde)
            .or_else(default_config_path)
    };

    let mut initial_rpc_cfg = RpcDaemonStaticConfig {
        rpc_listen_port: None,
        rpc_listen_all: None,
        rpc_secret: None,
        rpc_allow_origin_all: None,
    };
    if let Some(ref cp) = cfg_path {
        let cfg = load_file_config(cp, explicit_conf)?;
        initial_rpc_cfg = RpcDaemonStaticConfig::from(&cfg);
        apply_file_config(&mut options, &cfg)?;
        cfg_rpc_port = cfg.rpc_listen_port;
        if !rpc_listen_all && let Some(all) = cfg.rpc_listen_all {
            rpc_listen_all = all;
        }
        if rpc_secret.is_none() {
            rpc_secret = cfg.rpc_secret;
        }
        if !rpc_allow_origin_all && let Some(cors) = cfg.rpc_allow_origin_all {
            rpc_allow_origin_all = cors;
        }
    }
    let rpc_port = cli.rpc_listen_port.or(cfg_rpc_port).unwrap_or(6800);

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

    if targets.is_empty() && cli.torrent_file.is_none() && !cli.enable_rpc {
        eprintln!("No targets specified. Run `stacy --help` for usage.");
        return Ok(2);
    }

    let hybrid_torrent = if let Some(ref tf) = cli.torrent_file {
        let bytes = tokio::fs::read(expand_tilde(tf)).await?;
        Some(TorrentMeta::from_bytes(&bytes)?)
    } else {
        None
    };

    let runner = Arc::new(StacyRunner {
        hybrid_torrent: if targets.is_empty() {
            None
        } else {
            hybrid_torrent.clone()
        },
    });
    let manager = JobManager::new(runner, options.max_concurrent_downloads);
    manager.set_global_limits(options.max_download_limit, options.max_upload_limit);

    // Install SIGINT / SIGTERM graceful shutdown handler so active .stacy resume state is flushed.
    install_shutdown_signals(Arc::clone(&manager));

    let initial_labels = targets.clone();
    if targets.is_empty()
        && let Some(ref tf) = cli.torrent_file
    {
        manager.enqueue(
            JobSpec::TorrentFile {
                path: expand_tilde(tf),
            },
            options.clone(),
        );
    } else if cli.torrent_file.is_some() && !targets.is_empty() {
        manager.enqueue(JobSpec::Uris { uris: targets }, options.clone());
    } else {
        for target in targets {
            let spec = classify_target(&target);
            manager.enqueue(spec, options.clone());
        }
    }

    if cli.enable_rpc {
        let host = if rpc_listen_all {
            "0.0.0.0"
        } else {
            "127.0.0.1"
        };
        let bind_addr: SocketAddr = format!("{host}:{rpc_port}")
            .parse()
            .map_err(|e| stacy_core::StacyError::Config(format!("Invalid RPC address: {e}")))?;
        let shared_opts = Arc::new(RwLock::new(options));
        install_sighup_reload(
            cfg_path,
            Arc::clone(&shared_opts),
            Arc::clone(&manager),
            cli.clone(),
            initial_rpc_cfg,
        );
        serve_rpc_with_shared_options(
            Arc::clone(&manager),
            bind_addr,
            rpc_secret,
            shared_opts,
            rpc_allow_origin_all,
        )
        .await?;
        // Wait for active jobs to finish flushing disk cache & .stacy resume state before exiting.
        let _ = tokio::time::timeout(Duration::from_secs(10), manager.wait_all()).await;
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
        } else if matches!(snap.status, JobStatus::Paused | JobStatus::Removed) {
            had_error = true;
            if !cli.json_output && !show_tty_progress {
                eprintln!("[{}] INTERRUPTED (resume state saved)", snap.gid);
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
    let addrs = [
        SocketAddr::from(([127, 0, 0, 1], port)),
        SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port)),
    ];
    for addr in addrs {
        if probe_healthz(addr, Duration::from_secs(2)).await {
            return 0;
        }
    }
    1
}

async fn probe_healthz(addr: SocketAddr, timeout: Duration) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let deadline = tokio::time::Instant::now() + timeout;
    let Ok(Ok(mut stream)) =
        tokio::time::timeout_at(deadline, tokio::net::TcpStream::connect(addr)).await
    else {
        return false;
    };
    let host_hdr = if addr.is_ipv6() {
        format!("[{}]:{}", addr.ip(), addr.port())
    } else {
        addr.to_string()
    };
    let req = format!("GET /healthz HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n");
    if tokio::time::timeout_at(deadline, stream.write_all(req.as_bytes()))
        .await
        .is_err()
    {
        return false;
    }

    const MAX_HEALTHZ_RESP: usize = 4096;
    let mut resp = Vec::with_capacity(512);
    let mut buf = [0u8; 512];
    loop {
        let Ok(read_res) = tokio::time::timeout_at(deadline, stream.read(&mut buf)).await else {
            return is_healthz_response_ok(&resp).unwrap_or(false);
        };
        match read_res {
            Ok(0) => return is_healthz_response_ok(&resp).unwrap_or(false),
            Ok(n) => {
                let take = n.min(MAX_HEALTHZ_RESP - resp.len());
                resp.extend_from_slice(&buf[..take]);
                if let Some(valid) = is_healthz_response_ok(&resp) {
                    return valid;
                }
                if resp.len() >= MAX_HEALTHZ_RESP {
                    return false;
                }
            }
            Err(_) => return is_healthz_response_ok(&resp).unwrap_or(false),
        }
    }
}

fn is_healthz_response_ok(resp: &[u8]) -> Option<bool> {
    let text = std::str::from_utf8(resp).ok()?;
    let (head, body) = text.split_once("\r\n\r\n")?;
    let status_line = head.lines().next().unwrap_or("");
    if !status_line.starts_with("HTTP/1.1 200") && !status_line.starts_with("HTTP/1.0 200") {
        return Some(false);
    }
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return None;
    }
    serde_json::from_str::<serde_json::Value>(trimmed)
        .ok()
        .and_then(|v| v.get("status").and_then(|s| s.as_str()).map(|s| s == "ok"))
}

fn handle_show_files(targets: &[String]) -> stacy_core::Result<i32> {
    for target in targets {
        let lower = target.to_ascii_lowercase();
        let path = expand_tilde(Path::new(target));
        if lower.ends_with(".torrent") && path.exists() {
            let bytes = std::fs::read(&path)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::CompletionShell;
    use clap::CommandFactory;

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
        assert_eq!(c14.rpc_listen_port, Some(6805));

        // Explicit --rpc-listen-port=6800 overrides stacy.toml rpc_listen_port=7777
        let c15 =
            Cli::try_parse_from(["stacy", "--rpc-listen-port", "6800", "--enable-rpc"]).unwrap();
        assert_eq!(c15.rpc_listen_port.or(Some(7777)).unwrap_or(6800), 6800);
        let c16 = Cli::try_parse_from(["stacy", "--enable-rpc"]).unwrap();
        assert_eq!(c16.rpc_listen_port.or(Some(7777)).unwrap_or(6800), 7777);

        let cfg = crate::config::FileConfig {
            dir: Some(std::path::PathBuf::from("~/Downloads")),
            split: Some(0),
            ..Default::default()
        };
        let mut opts = TransferOptions::default();
        crate::config::apply_file_config(&mut opts, &cfg).unwrap();
        assert_eq!(opts.split, 1);
        if let Some(home) = stacy_core::home_dir() {
            assert_eq!(opts.dir, home.join("Downloads"));
        }
    }

    #[tokio::test]
    async fn healthcheck_verifies_ok_json_and_rejects_unhealthy_responses() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 256];
            let _ = sock.read(&mut req_buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":\"ok\"}",
                )
                .await;
            let _ = sock.shutdown().await;
        });
        assert!(probe_healthz(addr, Duration::from_secs(2)).await);

        let bad_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_addr = bad_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = bad_listener.accept().await.unwrap();
            let mut req_buf = [0u8; 256];
            let _ = sock.read(&mut req_buf).await;
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n\r\nnot-stacy").await;
            let _ = sock.shutdown().await;
        });
        assert!(!probe_healthz(bad_addr, Duration::from_secs(2)).await);
    }
}
