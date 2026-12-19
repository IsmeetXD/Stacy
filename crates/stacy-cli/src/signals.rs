use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use stacy_core::{JobManager, TransferOptions};

use crate::cli::Cli;
use crate::config::{apply_file_config, load_file_config};
use crate::overrides::apply_cli_overrides;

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

pub(crate) fn install_sighup_reload(
    cfg_path: Option<PathBuf>,
    shared_opts: Arc<RwLock<TransferOptions>>,
    manager: Arc<JobManager>,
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
                        if apply_file_config(&mut fresh, &cfg).is_ok()
                            && apply_cli_overrides(&mut fresh, &cli).is_ok()
                        {
                            manager.set_global_limits(
                                fresh.max_download_limit,
                                fresh.max_upload_limit,
                            );
                            if let Ok(mut guard) = shared_opts.write() {
                                *guard = fresh;
                                tracing::info!(
                                    "Reloaded stacy configuration from {}",
                                    path.display()
                                );
                            }
                        }
                    }
                }
            }
        });
    }
    #[cfg(not(unix))]
    let _ = (cfg_path, shared_opts, manager, cli);
}
