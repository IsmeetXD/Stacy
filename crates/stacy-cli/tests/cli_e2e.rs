use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::http::{StatusCode, header};
use axum::routing::get;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

fn stacy_bin() -> &'static str {
    env!("CARGO_BIN_EXE_stacy")
}

fn temp_test_dir(prefix: &str) -> std::path::PathBuf {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}_{ns}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn test_cli_download_checksum_json_and_bad_checksum_exit_code() {
    let payload: Vec<u8> = (0..(32 * 1024)).map(|i| (i % 251) as u8).collect();
    let expected_sha256 = hex::encode(Sha256::digest(&payload));

    let p_get = payload.clone();
    let p_len = payload.len().to_string();
    let app = Router::new().route(
        "/payload.bin",
        get(move || {
            let body = p_get.clone();
            async move { (StatusCode::OK, body) }
        })
        .head(move || {
            let len = p_len.clone();
            async move {
                (
                    StatusCode::OK,
                    [
                        (header::CONTENT_LENGTH, len),
                        (header::ACCEPT_RANGES, "none".to_string()),
                    ],
                )
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let dir = temp_test_dir("stacy_cli_e2e_ok");
    let url = format!("http://{addr}/payload.bin");

    // 1. Valid checksum + --json + -q
    let dir_arg = dir.to_string_lossy().to_string();
    let checksum_arg = format!("sha-256={expected_sha256}");
    let out = tokio::task::spawn_blocking(move || {
        Command::new(stacy_bin())
            .args([
                "-d",
                &dir_arg,
                "-o",
                "out.bin",
                "--checksum",
                &checksum_arg,
                "--json",
                "-q",
                &url,
            ])
            .output()
            .expect("run stacy")
    })
    .await
    .unwrap();

    assert!(
        out.status.success(),
        "stacy failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout_str = String::from_utf8(out.stdout).unwrap();
    let json_val: Value = serde_json::from_str(stdout_str.trim()).expect("valid JSON output");
    assert!(
        json_val.to_string().contains("complete"),
        "expected complete status in JSON: {json_val}"
    );
    assert_eq!(std::fs::read(dir.join("out.bin")).unwrap(), payload);

    // 2. Mismatched checksum exits non-zero
    let dir_bad = temp_test_dir("stacy_cli_e2e_bad");
    let dir_bad_arg = dir_bad.to_string_lossy().to_string();
    let url_bad = format!("http://{addr}/payload.bin");
    let bad_out = tokio::task::spawn_blocking(move || {
        Command::new(stacy_bin())
            .args([
                "-d",
                &dir_bad_arg,
                "-o",
                "bad.bin",
                "--checksum",
                &format!("sha-256={}", "0".repeat(64)),
                "-q",
                &url_bad,
            ])
            .output()
            .expect("run stacy bad checksum")
    })
    .await
    .unwrap();
    assert!(!bad_out.status.success());

    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(dir_bad);
}

#[tokio::test]
async fn test_cli_input_file_batch_and_missing_args_exit_code() {
    let payload_a = b"alpha-file-contents".to_vec();
    let payload_b = b"beta-file-contents".to_vec();
    let pa = payload_a.clone();
    let pb = payload_b.clone();

    let app = Router::new()
        .route(
            "/a.bin",
            get(move || {
                let b = pa.clone();
                async move { (StatusCode::OK, b) }
            }),
        )
        .route(
            "/b.bin",
            get(move || {
                let b = pb.clone();
                async move { (StatusCode::OK, b) }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let dir = temp_test_dir("stacy_cli_e2e_batch");
    let list_path = dir.join("urls.txt");
    std::fs::write(
        &list_path,
        format!("# batch comment\nhttp://{addr}/a.bin\nhttp://{addr}/b.bin\n"),
    )
    .unwrap();

    let dir_arg = dir.to_string_lossy().to_string();
    let list_arg = list_path.to_string_lossy().to_string();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(stacy_bin())
            .args(["-d", &dir_arg, "-i", &list_arg, "-j", "2", "-q"])
            .output()
            .expect("run stacy batch")
    })
    .await
    .unwrap();

    assert!(
        out.status.success(),
        "stacy batch failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), payload_a);
    assert_eq!(std::fs::read(dir.join("b.bin")).unwrap(), payload_b);

    // No targets specified -> exit code 2
    let no_args = tokio::task::spawn_blocking(|| {
        Command::new(stacy_bin())
            .output()
            .expect("run stacy no args")
    })
    .await
    .unwrap();
    assert_eq!(no_args.status.code(), Some(2));

    // Invalid config value in stacy.toml fails cleanly with non-zero exit code
    let bad_conf = dir.join("bad_stacy.toml");
    std::fs::write(&bad_conf, "max_download_limit = \"invalid-unit\"\n").unwrap();
    let bad_conf_arg = bad_conf.to_string_lossy().to_string();
    let bad_conf_out = tokio::task::spawn_blocking(move || {
        Command::new(stacy_bin())
            .args([
                "--conf-path",
                &bad_conf_arg,
                "https://example.com/never.bin",
            ])
            .output()
            .expect("run stacy invalid config")
    })
    .await
    .unwrap();
    assert!(!bad_conf_out.status.success());

    // Unknown key in stacy.toml fails cleanly with non-zero exit code
    let unknown_conf = dir.join("unknown_stacy.toml");
    std::fs::write(&unknown_conf, "rpc_secrets = \"typo\"\n").unwrap();
    let unknown_conf_arg = unknown_conf.to_string_lossy().to_string();
    let unknown_conf_out = tokio::task::spawn_blocking(move || {
        Command::new(stacy_bin())
            .args([
                "--conf-path",
                &unknown_conf_arg,
                "https://example.com/never.bin",
            ])
            .output()
            .expect("run stacy unknown config key")
    })
    .await
    .unwrap();
    assert!(!unknown_conf_out.status.success());

    // Missing explicit --conf-path fails cleanly instead of silently falling back to defaults
    let missing_conf_arg = dir
        .join("does_not_exist.toml")
        .to_string_lossy()
        .to_string();
    let missing_conf_out = tokio::task::spawn_blocking(move || {
        Command::new(stacy_bin())
            .args([
                "--conf-path",
                &missing_conf_arg,
                "https://example.com/never.bin",
            ])
            .output()
            .expect("run stacy missing explicit config")
    })
    .await
    .unwrap();
    assert!(!missing_conf_out.status.success());

    // Completions and man page utility commands succeed cleanly
    let man_out = tokio::task::spawn_blocking(|| {
        Command::new(stacy_bin())
            .arg("--generate-man")
            .output()
            .expect("run stacy --generate-man")
    })
    .await
    .unwrap();
    assert!(man_out.status.success());
    assert!(String::from_utf8_lossy(&man_out.stdout).contains(".TH STACY 1"));

    for shell in ["bash", "zsh", "fish", "powershell"] {
        let comp_out = tokio::task::spawn_blocking(move || {
            Command::new(stacy_bin())
                .args(["--generate-completions", shell])
                .output()
                .expect("run stacy --generate-completions")
        })
        .await
        .unwrap();
        assert!(comp_out.status.success(), "completions failed for {shell}");
        assert!(!comp_out.stdout.is_empty());
    }

    let _ = std::fs::remove_dir_all(dir);
}
