use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use stacy_core::{ProgressHandle, TransferOptions};
use stacy_ftp::{download_ftp, download_ftp_range};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::watch;
use url::Url;

async fn spawn_mock_ftp_server(payload: Arc<Vec<u8>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let data = Arc::clone(&payload);
            tokio::spawn(async move {
                let (reader, mut writer) = stream.into_split();
                let mut lines = BufReader::new(reader).lines();
                let _ = writer.write_all(b"220 mock ftp ready\r\n").await;
                let mut rest_offset: usize = 0;
                let mut data_listener: Option<TcpListener> = None;

                while let Ok(Some(line)) = lines.next_line().await {
                    let upper = line.to_ascii_uppercase();
                    if upper.starts_with("USER ") {
                        let _ = writer.write_all(b"331 password required\r\n").await;
                    } else if upper.starts_with("PASS ") {
                        if line[5..].trim() == "wrongpass" {
                            let _ = writer.write_all(b"530 Login incorrect\r\n").await;
                        } else {
                            let _ = writer.write_all(b"230 login ok\r\n").await;
                        }
                    } else if upper.starts_with("TYPE ") {
                        let _ = writer.write_all(b"200 binary mode\r\n").await;
                    } else if upper.starts_with("SIZE ") {
                        let msg = format!("213 {}\r\n", data.len());
                        let _ = writer.write_all(msg.as_bytes()).await;
                    } else if upper.starts_with("MDTM ") {
                        let _ = writer.write_all(b"213 20261202100000\r\n").await;
                    } else if upper == "PASV" {
                        let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
                        let port = dl.local_addr().unwrap().port();
                        let p1 = port >> 8;
                        let p2 = port & 0xff;
                        data_listener = Some(dl);
                        let resp = format!("227 Entering Passive Mode (127,0,0,1,{p1},{p2})\r\n");
                        let _ = writer.write_all(resp.as_bytes()).await;
                    } else if upper == "EPSV" {
                        let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
                        let port = dl.local_addr().unwrap().port();
                        data_listener = Some(dl);
                        let resp = format!("229 Entering Extended Passive Mode (|||{port}|)\r\n");
                        let _ = writer.write_all(resp.as_bytes()).await;
                    } else if upper.starts_with("REST ") {
                        rest_offset = line[5..].trim().parse::<usize>().unwrap_or(0);
                        let _ = writer.write_all(b"350 restarting\r\n").await;
                    } else if upper.starts_with("RETR ") {
                        let _ = writer.write_all(b"150 opening data connection\r\n").await;
                        if let Some(dl) = data_listener.take()
                            && let Ok((mut ds, _)) = dl.accept().await
                        {
                            let slice = &data[rest_offset.min(data.len())..];
                            let _ = ds.write_all(slice).await;
                            let _ = ds.shutdown().await;
                        }
                        rest_offset = 0;
                        let _ = writer.write_all(b"226 transfer complete\r\n").await;
                    } else if upper == "QUIT" {
                        let _ = writer.write_all(b"221 bye\r\n").await;
                        break;
                    } else {
                        let _ = writer.write_all(b"200 ok\r\n").await;
                    }
                }
            });
        }
    });

    addr
}

#[tokio::test]
async fn test_ftp_download_resume_and_range() {
    let payload: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 197) as u8).collect();
    let addr = spawn_mock_ftp_server(Arc::new(payload.clone())).await;

    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("stacy_ftp_test_{ns}"));
    std::fs::create_dir_all(&dir).unwrap();

    let url = Url::parse(&format!("ftp://alice:secret@{addr}/pub/blob.bin")).unwrap();
    let opts = TransferOptions {
        dir: dir.clone(),
        allow_overwrite: false,
        auto_continue: true,
        ..Default::default()
    };

    // Seed partial prefix to exercise FTP REST resume.
    std::fs::write(dir.join("blob.bin"), &payload[..32768]).unwrap();

    let (_tx, rx) = watch::channel(false);
    let progress = ProgressHandle::new(rx);
    let out = download_ftp(&url, &opts, &progress).await.unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), payload);

    // Exercise range helper used by Metalink FTP fallback.
    let slice = download_ftp_range(&url, 1024, 4096, &opts).await.unwrap();
    assert_eq!(slice, payload[1024..5120]);

    // Exercise multi-connection segmented FTP download into fresh output path.
    let seg_url = Url::parse(&format!("ftp://alice:secret@{addr}/pub/seg_blob.bin")).unwrap();
    let seg_opts = TransferOptions {
        dir: dir.clone(),
        split: 4,
        max_connection_per_server: 4,
        min_split_size: 16 * 1024,
        ..Default::default()
    };
    let (_tx2, rx2) = watch::channel(false);
    let progress2 = ProgressHandle::new(rx2);
    let out_seg = download_ftp(&seg_url, &seg_opts, &progress2).await.unwrap();
    assert_eq!(std::fs::read(&out_seg).unwrap(), payload);

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_ftp_auth_failure_overwrite_guard_and_cancellation() {
    let payload: Vec<u8> = vec![42u8; 4096];
    let addr = spawn_mock_ftp_server(Arc::new(payload)).await;

    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("stacy_ftp_err_{ns}"));
    std::fs::create_dir_all(&dir).unwrap();

    // 1. Bad credentials rejected by FTP server
    let bad_url = Url::parse(&format!("ftp://alice:wrongpass@{addr}/pub/blob.bin")).unwrap();
    let opts = TransferOptions {
        dir: dir.clone(),
        ..Default::default()
    };
    let (_tx1, rx1) = watch::channel(false);
    let err = download_ftp(&bad_url, &opts, &ProgressHandle::new(rx1))
        .await
        .unwrap_err();
    assert!(
        matches!(err, stacy_core::StacyError::Auth(_)),
        "expected Auth error on bad auth, got: {err:?}"
    );

    // 2. Existing file rejected when allow_overwrite = false and auto_continue = false
    let ok_url = Url::parse(&format!("ftp://alice:secret@{addr}/pub/existing.bin")).unwrap();
    std::fs::write(dir.join("existing.bin"), b"already here").unwrap();
    let no_resume_opts = TransferOptions {
        dir: dir.clone(),
        allow_overwrite: false,
        auto_continue: false,
        ..Default::default()
    };
    let (_tx2, rx2) = watch::channel(false);
    let err_exists = download_ftp(&ok_url, &no_resume_opts, &ProgressHandle::new(rx2))
        .await
        .unwrap_err();
    assert!(
        matches!(err_exists, stacy_core::StacyError::Io(_)),
        "expected IO AlreadyExists error, got: {err_exists:?}"
    );

    // 3. Pre-cancelled transfer returns Cancelled
    let (_tx3, rx3) = watch::channel(true);
    let cancel_url = Url::parse(&format!("ftp://alice:secret@{addr}/pub/cancel.bin")).unwrap();
    let err_cancel = download_ftp(&cancel_url, &opts, &ProgressHandle::new(rx3))
        .await
        .unwrap_err();
    assert!(
        matches!(err_cancel, stacy_core::StacyError::Cancelled),
        "expected Cancelled error, got: {err_cancel:?}"
    );

    let _ = std::fs::remove_dir_all(dir);
}
