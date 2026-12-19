use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::sync::{Notify, Semaphore, broadcast, watch};

use crate::config::{GlobalStats, JobSnapshot, JobSpec, JobStatus, RpcEvent, TransferOptions};
use crate::error::{Result, StacyError};
use crate::rate_limit::RateLimiter;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Live progress tracker passed to protocol workers so CLI/RPC stay updated in real time.
#[derive(Clone)]
pub struct ProgressHandle {
    inner: Arc<RwLock<ProgressInner>>,
    cancel_rx: watch::Receiver<bool>,
    dl_limiter: RateLimiter,
    ul_limiter: RateLimiter,
}

struct ProgressInner {
    total_length: u64,
    completed_length: u64,
    upload_length: u64,
    connections: usize,
    files: Vec<String>,
    info_hash: Option<String>,
    is_bt: bool,
    last_sample_at: Instant,
    last_dl_bytes: u64,
    last_ul_bytes: u64,
    dl_speed: u64,
    ul_speed: u64,
}

impl ProgressHandle {
    pub fn new(cancel_rx: watch::Receiver<bool>) -> Self {
        Self::with_limits(cancel_rx, 0, 0)
    }

    pub fn with_limits(cancel_rx: watch::Receiver<bool>, max_dl: u64, max_ul: u64) -> Self {
        Self::with_global_limits(cancel_rx, max_dl, max_ul, None, None)
    }

    pub fn with_global_limits(
        cancel_rx: watch::Receiver<bool>,
        max_dl: u64,
        max_ul: u64,
        global_dl: Option<RateLimiter>,
        global_ul: Option<RateLimiter>,
    ) -> Self {
        let dl_limiter = match global_dl {
            Some(p) => RateLimiter::with_parent(max_dl, p),
            None => RateLimiter::new(max_dl),
        };
        let ul_limiter = match global_ul {
            Some(p) => RateLimiter::with_parent(max_ul, p),
            None => RateLimiter::new(max_ul),
        };
        Self {
            inner: Arc::new(RwLock::new(ProgressInner {
                total_length: 0,
                completed_length: 0,
                upload_length: 0,
                connections: 0,
                files: Vec::new(),
                info_hash: None,
                is_bt: false,
                last_sample_at: Instant::now(),
                last_dl_bytes: 0,
                last_ul_bytes: 0,
                dl_speed: 0,
                ul_speed: 0,
            })),
            cancel_rx,
            dl_limiter,
            ul_limiter,
        }
    }

    pub fn dl_limiter(&self) -> RateLimiter {
        self.dl_limiter.clone()
    }

    pub fn ul_limiter(&self) -> RateLimiter {
        self.ul_limiter.clone()
    }

    pub fn is_cancelled(&self) -> bool {
        *self.cancel_rx.borrow()
    }

    pub fn cancel_receiver(&self) -> watch::Receiver<bool> {
        self.cancel_rx.clone()
    }

    pub fn set_total_length(&self, len: u64) {
        if let Ok(mut g) = self.inner.write() {
            g.total_length = len;
        }
    }

    pub fn set_completed_length(&self, len: u64) {
        if let Ok(mut g) = self.inner.write() {
            g.completed_length = len;
            Self::refresh_rates(&mut g);
        }
    }

    /// Sets completed length from already-on-disk resume state without skewing speed metrics.
    pub fn set_initial_completed_length(&self, len: u64) {
        if let Ok(mut g) = self.inner.write() {
            g.completed_length = len;
            g.last_dl_bytes = len;
            g.last_sample_at = Instant::now();
            g.dl_speed = 0;
        }
    }

    pub fn add_completed_bytes(&self, delta: u64) {
        if let Ok(mut g) = self.inner.write() {
            g.completed_length = g.completed_length.saturating_add(delta);
            Self::refresh_rates(&mut g);
        }
    }

    pub fn add_uploaded_bytes(&self, delta: u64) {
        if let Ok(mut g) = self.inner.write() {
            g.upload_length = g.upload_length.saturating_add(delta);
            Self::refresh_rates(&mut g);
        }
    }

    pub fn set_connections(&self, count: usize) {
        if let Ok(mut g) = self.inner.write() {
            g.connections = count;
        }
    }

    pub fn set_files(&self, files: Vec<String>) {
        if let Ok(mut g) = self.inner.write() {
            g.files = files;
        }
    }

    pub fn set_info_hash(&self, info_hash: String) {
        if let Ok(mut g) = self.inner.write() {
            g.info_hash = Some(info_hash);
            g.is_bt = true;
        }
    }

    pub fn is_bt(&self) -> bool {
        self.inner.read().map(|g| g.is_bt).unwrap_or(false)
    }

    pub fn snapshot(&self, gid: &str, status: JobStatus, err: Option<String>) -> JobSnapshot {
        let Ok(mut g) = self.inner.write() else {
            return JobSnapshot {
                gid: gid.to_string(),
                status,
                total_length: 0,
                completed_length: 0,
                download_speed: 0,
                upload_speed: 0,
                upload_length: 0,
                connections: 0,
                error_message: err,
                files: Vec::new(),
                info_hash: None,
            };
        };
        Self::refresh_rates(&mut g);
        JobSnapshot {
            gid: gid.to_string(),
            status,
            total_length: g.total_length,
            completed_length: g.completed_length,
            download_speed: if status == JobStatus::Active {
                g.dl_speed
            } else {
                0
            },
            upload_speed: if status == JobStatus::Active {
                g.ul_speed
            } else {
                0
            },
            upload_length: g.upload_length,
            connections: g.connections,
            error_message: err,
            files: g.files.clone(),
            info_hash: g.info_hash.clone(),
        }
    }

    fn refresh_rates(g: &mut ProgressInner) {
        let elapsed = g.last_sample_at.elapsed();
        if elapsed >= Duration::from_millis(500) {
            let secs = elapsed.as_secs_f64();
            let dl_delta = g.completed_length.saturating_sub(g.last_dl_bytes);
            let ul_delta = g.upload_length.saturating_sub(g.last_ul_bytes);
            g.dl_speed = ((dl_delta as f64) / secs) as u64;
            g.ul_speed = ((ul_delta as f64) / secs) as u64;
            g.last_dl_bytes = g.completed_length;
            g.last_ul_bytes = g.upload_length;
            g.last_sample_at = Instant::now();
        }
    }
}

pub trait JobRunner: Send + Sync + 'static {
    fn run_job(
        &self,
        spec: JobSpec,
        options: TransferOptions,
        progress: ProgressHandle,
    ) -> BoxFuture<'static, Result<()>>;
}

const MAX_STOPPED_HISTORY: usize = 10_000;

struct ManagedJob {
    spec: JobSpec,
    options: TransferOptions,
    status: JobStatus,
    progress: ProgressHandle,
    cancel_tx: watch::Sender<bool>,
    exec_lock: Arc<tokio::sync::Mutex<()>>,
    error_message: Option<String>,
    generation: u64,
}

/// Central job scheduler & state registry shared by CLI and JSON-RPC daemon.
pub struct JobManager {
    runner: Arc<dyn JobRunner>,
    jobs: Arc<RwLock<HashMap<String, ManagedJob>>>,
    order: Arc<RwLock<Vec<String>>>,
    next_id: AtomicU64,
    concurrency_sem: Arc<Semaphore>,
    events_tx: broadcast::Sender<RpcEvent>,
    shutdown_notify: Arc<Notify>,
    state_notify: Arc<Notify>,
    global_dl_limiter: RateLimiter,
    global_ul_limiter: RateLimiter,
}

impl JobManager {
    pub fn new(runner: Arc<dyn JobRunner>, max_concurrent: usize) -> Arc<Self> {
        let (events_tx, _) = broadcast::channel(256);
        Arc::new(Self {
            runner,
            jobs: Arc::new(RwLock::new(HashMap::new())),
            order: Arc::new(RwLock::new(Vec::new())),
            next_id: AtomicU64::new(1),
            concurrency_sem: Arc::new(Semaphore::new(max_concurrent.max(1))),
            events_tx,
            shutdown_notify: Arc::new(Notify::new()),
            state_notify: Arc::new(Notify::new()),
            global_dl_limiter: RateLimiter::unlimited(),
            global_ul_limiter: RateLimiter::unlimited(),
        })
    }

    pub fn set_global_limits(&self, max_download_limit: u64, max_upload_limit: u64) {
        self.global_dl_limiter.set_rate(max_download_limit);
        self.global_ul_limiter.set_rate(max_upload_limit);
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<RpcEvent> {
        self.events_tx.subscribe()
    }

    pub fn shutdown_notifier(&self) -> Arc<Notify> {
        self.shutdown_notify.clone()
    }

    pub fn trigger_shutdown(&self) {
        if let Ok(jobs) = self.jobs.read() {
            for job in jobs.values() {
                let _ = job.cancel_tx.send(true);
            }
        }
        self.shutdown_notify.notify_waiters();
    }

    pub fn enqueue(self: &Arc<Self>, spec: JobSpec, options: TransferOptions) -> String {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let gid = format!("{id:016x}");
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let progress = ProgressHandle::with_global_limits(
            cancel_rx,
            options.max_download_limit,
            options.max_upload_limit,
            Some(self.global_dl_limiter.clone()),
            Some(self.global_ul_limiter.clone()),
        );
        let exec_lock = Arc::new(tokio::sync::Mutex::new(()));

        {
            let mut jobs = self.jobs.write().unwrap_or_else(|e| e.into_inner());
            let mut order = self.order.write().unwrap_or_else(|e| e.into_inner());
            jobs.insert(
                gid.clone(),
                ManagedJob {
                    spec: spec.clone(),
                    options: options.clone(),
                    status: JobStatus::Waiting,
                    progress: progress.clone(),
                    cancel_tx,
                    exec_lock: Arc::clone(&exec_lock),
                    error_message: None,
                    generation: 0,
                },
            );
            order.push(gid.clone());
            Self::prune_stopped_locked(&mut jobs, &mut order);
        }

        self.spawn_execution(gid.clone(), spec, options, progress, exec_lock, 0);
        gid
    }

    fn prune_stopped_locked(jobs: &mut HashMap<String, ManagedJob>, order: &mut Vec<String>) {
        let stopped_cnt = jobs
            .values()
            .filter(|j| {
                matches!(
                    j.status,
                    JobStatus::Complete | JobStatus::Error | JobStatus::Removed
                )
            })
            .count();
        if stopped_cnt <= MAX_STOPPED_HISTORY {
            return;
        }
        let mut to_remove = stopped_cnt - MAX_STOPPED_HISTORY;
        order.retain(|gid| {
            if to_remove > 0
                && let Some(job) = jobs.get(gid)
                && matches!(
                    job.status,
                    JobStatus::Complete | JobStatus::Error | JobStatus::Removed
                )
            {
                jobs.remove(gid);
                to_remove -= 1;
                return false;
            }
            true
        });
    }

    fn spawn_execution(
        self: &Arc<Self>,
        gid: String,
        spec: JobSpec,
        options: TransferOptions,
        progress: ProgressHandle,
        exec_lock: Arc<tokio::sync::Mutex<()>>,
        generation: u64,
    ) {
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            // Ensure any previous generation of the same GID has finished cancelling & flushing files.
            let _exec_guard = exec_lock.lock().await;
            let Ok(permit) = mgr.concurrency_sem.clone().acquire_owned().await else {
                return;
            };
            {
                let mut jobs = mgr.jobs.write().unwrap_or_else(|e| e.into_inner());
                let Some(job) = jobs.get_mut(&gid) else {
                    return;
                };
                if job.generation != generation
                    || job.status == JobStatus::Paused
                    || job.status == JobStatus::Removed
                {
                    mgr.state_notify.notify_waiters();
                    return;
                }
                job.status = JobStatus::Active;
            }
            let _ = mgr.events_tx.send(RpcEvent {
                method: "stacy.onDownloadStart".to_string(),
                gid: gid.clone(),
            });

            let is_bt = progress.is_bt();
            let result = mgr.runner.run_job(spec, options, progress.clone()).await;
            let is_bt = is_bt || progress.is_bt();
            drop(permit);

            let event_method = {
                let mut jobs = mgr.jobs.write().unwrap_or_else(|e| e.into_inner());
                let Some(job) = jobs.get_mut(&gid) else {
                    mgr.state_notify.notify_waiters();
                    return;
                };
                if job.generation != generation {
                    mgr.state_notify.notify_waiters();
                    return;
                }
                match result {
                    Ok(()) => {
                        if job.status != JobStatus::Removed {
                            job.status = JobStatus::Complete;
                            job.error_message = None;
                        }
                        "stacy.onDownloadComplete"
                    }
                    Err(StacyError::Cancelled) => {
                        if job.status != JobStatus::Paused && job.status != JobStatus::Removed {
                            job.status = JobStatus::Paused;
                        }
                        "stacy.onDownloadPause"
                    }
                    Err(e) => {
                        if job.status != JobStatus::Removed && job.status != JobStatus::Paused {
                            job.status = JobStatus::Error;
                            job.error_message = Some(e.to_string());
                        }
                        "stacy.onDownloadError"
                    }
                }
            };
            mgr.state_notify.notify_waiters();
            let _ = mgr.events_tx.send(RpcEvent {
                method: event_method.to_string(),
                gid: gid.clone(),
            });
            if event_method == "stacy.onDownloadComplete" && is_bt {
                let _ = mgr.events_tx.send(RpcEvent {
                    method: "stacy.onBtDownloadComplete".to_string(),
                    gid,
                });
            }
        });
    }

    pub fn pause(&self, gid: &str) -> Result<()> {
        let mut jobs = self.jobs.write().unwrap_or_else(|e| e.into_inner());
        let job = jobs
            .get_mut(gid)
            .ok_or_else(|| StacyError::NotFound(gid.to_string()))?;
        if matches!(job.status, JobStatus::Waiting | JobStatus::Active) {
            job.status = JobStatus::Paused;
            let _ = job.cancel_tx.send(true);
            self.state_notify.notify_waiters();
        }
        Ok(())
    }

    pub fn unpause(self: &Arc<Self>, gid: &str) -> Result<()> {
        let (spec, options, progress, exec_lock, generation) = {
            let mut jobs = self.jobs.write().unwrap_or_else(|e| e.into_inner());
            let job = jobs
                .get_mut(gid)
                .ok_or_else(|| StacyError::NotFound(gid.to_string()))?;
            if job.status != JobStatus::Paused && job.status != JobStatus::Error {
                return Ok(());
            }
            let (cancel_tx, cancel_rx) = watch::channel(false);
            job.generation += 1;
            job.cancel_tx = cancel_tx;
            job.progress = ProgressHandle::with_global_limits(
                cancel_rx,
                job.options.max_download_limit,
                job.options.max_upload_limit,
                Some(self.global_dl_limiter.clone()),
                Some(self.global_ul_limiter.clone()),
            );
            job.status = JobStatus::Waiting;
            job.error_message = None;
            (
                job.spec.clone(),
                job.options.clone(),
                job.progress.clone(),
                Arc::clone(&job.exec_lock),
                job.generation,
            )
        };
        self.spawn_execution(
            gid.to_string(),
            spec,
            options,
            progress,
            exec_lock,
            generation,
        );
        Ok(())
    }

    pub fn remove(&self, gid: &str) -> Result<()> {
        let mut jobs = self.jobs.write().unwrap_or_else(|e| e.into_inner());
        let job = jobs
            .get_mut(gid)
            .ok_or_else(|| StacyError::NotFound(gid.to_string()))?;
        job.status = JobStatus::Removed;
        let _ = job.cancel_tx.send(true);
        self.state_notify.notify_waiters();
        Ok(())
    }

    pub fn pause_all(&self) {
        let mut jobs = self.jobs.write().unwrap_or_else(|e| e.into_inner());
        for job in jobs.values_mut() {
            if matches!(job.status, JobStatus::Active | JobStatus::Waiting) {
                job.status = JobStatus::Paused;
                let _ = job.cancel_tx.send(true);
            }
        }
        self.state_notify.notify_waiters();
    }

    pub fn unpause_all(self: &Arc<Self>) {
        let to_resume: Vec<String> = {
            let jobs = self.jobs.read().unwrap_or_else(|e| e.into_inner());
            jobs.iter()
                .filter(|(_, j)| j.status == JobStatus::Paused)
                .map(|(gid, _)| gid.clone())
                .collect()
        };
        for gid in to_resume {
            let _ = self.unpause(&gid);
        }
    }

    pub fn remove_download_result(&self, gid: &str) -> Result<()> {
        let mut jobs = self.jobs.write().unwrap_or_else(|e| e.into_inner());
        let Some(job) = jobs.get(gid) else {
            return Err(StacyError::NotFound(gid.to_string()));
        };
        if matches!(
            job.status,
            JobStatus::Active | JobStatus::Waiting | JobStatus::Paused
        ) {
            return Err(StacyError::Config(format!(
                "Job {gid} is still active or paused"
            )));
        }
        jobs.remove(gid);
        self.order
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|id| id != gid);
        Ok(())
    }

    pub fn purge_download_results(&self) {
        let mut jobs = self.jobs.write().unwrap_or_else(|e| e.into_inner());
        jobs.retain(|_, j| {
            matches!(
                j.status,
                JobStatus::Active | JobStatus::Waiting | JobStatus::Paused
            )
        });
        let mut order = self.order.write().unwrap_or_else(|e| e.into_inner());
        order.retain(|gid| jobs.contains_key(gid));
    }

    pub fn job_options(&self, gid: &str) -> Result<TransferOptions> {
        let jobs = self.jobs.read().unwrap_or_else(|e| e.into_inner());
        let job = jobs
            .get(gid)
            .ok_or_else(|| StacyError::NotFound(gid.to_string()))?;
        Ok(job.options.clone())
    }

    pub fn job_dir(&self, gid: &str) -> Option<String> {
        let jobs = self.jobs.read().ok()?;
        jobs.get(gid)
            .map(|j| j.options.dir.to_string_lossy().to_string())
    }

    pub fn update_options(
        &self,
        gid: &str,
        max_download_limit: Option<u64>,
        max_upload_limit: Option<u64>,
    ) -> Result<()> {
        let mut jobs = self.jobs.write().unwrap_or_else(|e| e.into_inner());
        let job = jobs
            .get_mut(gid)
            .ok_or_else(|| StacyError::NotFound(gid.to_string()))?;
        if let Some(dl) = max_download_limit {
            job.options.max_download_limit = dl;
            job.progress.dl_limiter().set_rate(dl);
        }
        if let Some(ul) = max_upload_limit {
            job.options.max_upload_limit = ul;
            job.progress.ul_limiter().set_rate(ul);
        }
        Ok(())
    }

    pub fn tell_status(&self, gid: &str) -> Result<JobSnapshot> {
        let jobs = self.jobs.read().unwrap_or_else(|e| e.into_inner());
        let job = jobs
            .get(gid)
            .ok_or_else(|| StacyError::NotFound(gid.to_string()))?;
        Ok(job
            .progress
            .snapshot(gid, job.status, job.error_message.clone()))
    }

    pub fn list_by_status(&self, filter: Option<&[JobStatus]>) -> Vec<JobSnapshot> {
        let jobs = self.jobs.read().unwrap_or_else(|e| e.into_inner());
        let order = self.order.read().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for gid in order.iter() {
            if let Some(job) = jobs.get(gid)
                && filter.is_none_or(|f| f.contains(&job.status))
            {
                out.push(
                    job.progress
                        .snapshot(gid, job.status, job.error_message.clone()),
                );
            }
        }
        out
    }

    pub fn global_stats(&self) -> GlobalStats {
        let jobs = self.jobs.read().unwrap_or_else(|e| e.into_inner());
        let mut stats = GlobalStats::default();
        for job in jobs.values() {
            match job.status {
                JobStatus::Active => {
                    stats.num_active += 1;
                    if let Ok(mut g) = job.progress.inner.write() {
                        ProgressHandle::refresh_rates(&mut g);
                        stats.download_speed += g.dl_speed;
                        stats.upload_speed += g.ul_speed;
                    }
                }
                JobStatus::Waiting => stats.num_waiting += 1,
                JobStatus::Paused | JobStatus::Complete | JobStatus::Error | JobStatus::Removed => {
                    stats.num_stopped += 1
                }
            }
        }
        stats
    }

    pub async fn wait_all(&self) -> Vec<JobSnapshot> {
        loop {
            let notified = self.state_notify.notified();
            {
                let jobs = self.jobs.read().unwrap_or_else(|e| e.into_inner());
                let pending = jobs
                    .values()
                    .any(|j| matches!(j.status, JobStatus::Waiting | JobStatus::Active));
                if !pending {
                    return self.list_by_status_with_guard(&jobs, None);
                }
            }
            tokio::select! {
                _ = notified => {}
                _ = tokio::time::sleep(Duration::from_millis(250)) => {}
            }
        }
    }

    fn list_by_status_with_guard(
        &self,
        jobs: &HashMap<String, ManagedJob>,
        filter: Option<&[JobStatus]>,
    ) -> Vec<JobSnapshot> {
        let order = self.order.read().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for gid in order.iter() {
            if let Some(job) = jobs.get(gid)
                && filter.is_none_or(|f| f.contains(&job.status))
            {
                out.push(
                    job.progress
                        .snapshot(gid, job.status, job.error_message.clone()),
                );
            }
        }
        out
    }
}
