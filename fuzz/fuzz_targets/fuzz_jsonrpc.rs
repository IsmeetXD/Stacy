#![no_main]

use std::sync::{Arc, OnceLock};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use libfuzzer_sys::fuzz_target;
use stacy_core::{BoxFuture, JobManager, JobRunner, JobSpec, ProgressHandle, Result, TransferOptions};
use stacy_rpc::{RpcConfig, build_rpc_router};
use tower::ServiceExt;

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

fn rt() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio rt")
    })
}

fuzz_target!(|data: &[u8]| {
    let manager = JobManager::new(Arc::new(NoopRunner), 1);
    let app = build_rpc_router(
        manager,
        RpcConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            secret: Some("fuzzsecret".to_string()),
            default_options: TransferOptions::default(),
            allow_origin_all: false,
        },
    );
    let req = Request::builder()
        .method("POST")
        .uri("/jsonrpc")
        .header("content-type", "application/json")
        .body(Body::from(data.to_vec()))
        .unwrap();
    let resp = rt().block_on(app.oneshot(req)).unwrap();
    assert!(resp.status() == StatusCode::OK || resp.status().is_client_error());
});
