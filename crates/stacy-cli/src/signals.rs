use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use stacy_core::{JobManager, TransferOptions};

use crate::cli::Cli;
use crate::config::{FileConfig, apply_file_config, load_file_config_async};
use crate::overrides::apply_cli_overrides;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RpcDaemonStaticConfig {
    pub(crate) rpc_listen_port: Option<u16>,
    pub(crate) rpc_listen_all: Option<bool>,
    pub(crate) rpc_secret: Option<String>,
    pub(crate) rpc_allow_origin_all: Option<bool>,
}

impl From<&FileConfig> for RpcDaemonStaticConfig {
    fn from(cfg: &FileConfig) -> Self {
        Self {
            rpc_listen_port: cfg.rpc_listen_port,
            rpc_listen_all: cfg.rpc_listen_all,
            rpc_secret: cfg.rpc_secret.clone(),
            rpc_allow_origin_all: cfg.rpc_allow_origin_all,
        }
    }
}

pub(crate) fn install_shutdown_signals(manager: Arc<JobManager>) {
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

pub(crate) async fn reload_config_from_path(
    path: &Path,
    shared_opts: &RwLock<TransferOptions>,
    manager: &JobManager,
    cli: &Cli,
    initial_rpc_cfg: Option<&RpcDaemonStaticConfig>,
) -> bool {
    let cfg = match load_file_config_async(path, false).await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(
                "SIGHUP reload skipped; failed loading {}: {e}",
                path.display()
            );
            return false;
        }
    };

    if let Some(initial) = initial_rpc_cfg {
        let reloaded_rpc = RpcDaemonStaticConfig::from(&cfg);
        if &reloaded_rpc != initial {
            tracing::warn!(
                "SIGHUP reload: RPC bind/auth settings (rpc_listen_port, rpc_listen_all, rpc_secret, rpc_allow_origin_all) in {} require restarting the daemon to take effect",
                path.display()
            );
        }
    }

    let mut fresh = TransferOptions::default();
    if let Err(e) = apply_file_config(&mut fresh, &cfg) {
        tracing::warn!(
            "SIGHUP reload skipped; invalid config in {}: {e}",
            path.display()
        );
        return false;
    }
    if let Err(e) = apply_cli_overrides(&mut fresh, cli) {
        tracing::warn!("SIGHUP reload skipped; failed applying CLI overrides: {e}");
        return false;
    }

    manager.set_global_limits(fresh.max_download_limit, fresh.max_upload_limit);
    let mut guard = shared_opts.write().unwrap_or_else(|e| e.into_inner());
    *guard = fresh;
    tracing::info!("Reloaded stacy configuration from {}", path.display());
    true
}

pub(crate) fn install_sighup_reload(
    cfg_path: Option<PathBuf>,
    shared_opts: Arc<RwLock<TransferOptions>>,
    manager: Arc<JobManager>,
    cli: Cli,
    initial_rpc_cfg: RpcDaemonStaticConfig,
) {
    #[cfg(unix)]
    if let Some(path) = cfg_path {
        tokio::spawn(async move {
            use tokio::signal::unix::{SignalKind, signal};
            match signal(SignalKind::hangup()) {
                Ok(mut hup) => {
                    while hup.recv().await.is_some() {
                        reload_config_from_path(
                            &path,
                            &shared_opts,
                            &manager,
                            &cli,
                            Some(&initial_rpc_cfg),
                        )
                        .await;
                    }
                }
                Err(e) => {
                    tracing::warn!("Failed to install SIGHUP config reload handler: {e}");
                }
            }
        });
    }
    #[cfg(not(unix))]
    let _ = (cfg_path, shared_opts, manager, cli, initial_rpc_cfg);
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use stacy_core::{BoxFuture, JobRunner, JobSpec, ProgressHandle, Result};

    struct NoopRunner;
    impl JobRunner for NoopRunner {
        fn run_job(
            &self,
            _spec: JobSpec,
            _options: TransferOptions,
            _progress: ProgressHandle,
        ) -> BoxFuture<'static, Result<()>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn sighup_reload_updates_valid_config_and_preserves_state_on_invalid_toml() {
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("stacy_sighup_test_{ns}"));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("stacy.toml");
        std::fs::write(&cfg_path, "split = 6\nmax_download_limit = \"1M\"\n").unwrap();

        let cli = Cli::try_parse_from(["stacy", "--enable-rpc", "-x", "12"]).unwrap();
        let shared = Arc::new(RwLock::new(TransferOptions::default()));
        let manager = JobManager::new(Arc::new(NoopRunner), 2);

        assert!(reload_config_from_path(&cfg_path, &shared, &manager, &cli, None).await);
        {
            let opts = shared.read().unwrap();
            assert_eq!(opts.split, 6);
            assert_eq!(opts.max_download_limit, 1024 * 1024);
            // CLI override (-x 12) takes precedence over stacy.toml
            assert_eq!(opts.max_connection_per_server, 12);
        }

        // Write broken TOML; reload must fail safely and keep previous valid settings
        std::fs::write(&cfg_path, "split = \"not-a-number\"\n").unwrap();
        assert!(!reload_config_from_path(&cfg_path, &shared, &manager, &cli, None).await);
        {
            let opts = shared.read().unwrap();
            assert_eq!(opts.split, 6);
            assert_eq!(opts.max_download_limit, 1024 * 1024);
            assert_eq!(opts.max_connection_per_server, 12);
        }

        let _ = std::fs::remove_dir_all(dir);
    }
}
