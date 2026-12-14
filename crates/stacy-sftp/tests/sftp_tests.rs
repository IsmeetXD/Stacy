use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use russh::keys::PrivateKey;
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId};
use russh_sftp::protocol::{
    Attrs, Data, FileAttributes, Handle, OpenFlags, SftpHandle, Status, StatusCode, Version,
};
use russh_sftp::server::Handler as SftpHandler;
use stacy_core::{ProgressHandle, TransferOptions};
use stacy_sftp::{download_sftp, download_sftp_range};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, watch};
use url::Url;

#[derive(Clone)]
struct MockSftpServer {
    payload: Arc<Vec<u8>>,
}

struct MockSshSession {
    payload: Arc<Vec<u8>>,
    channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
}

impl russh::server::Server for MockSftpServer {
    type Handler = MockSshSession;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        MockSshSession {
            payload: Arc::clone(&self.payload),
            channels: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl russh::server::Handler for MockSshSession {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == "tester" && password == "s3cr3t" {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.lock().await.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "sftp"
            && let Some(ch) = self.channels.lock().await.remove(&channel_id)
        {
            session.channel_success(channel_id)?;
            let handler = MockSftpSubsystem {
                payload: Arc::clone(&self.payload),
            };
            russh_sftp::server::run(ch.into_stream(), handler).await;
        } else {
            session.channel_failure(channel_id)?;
        }
        Ok(())
    }
}

struct MockSftpSubsystem {
    payload: Arc<Vec<u8>>,
}

impl SftpHandler for MockSftpSubsystem {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn stat(&mut self, id: u32, _path: String) -> Result<Attrs, Self::Error> {
        Ok(Attrs {
            id,
            attrs: FileAttributes {
                size: Some(self.payload.len() as u64),
                ..Default::default()
            },
        })
    }

    async fn open(
        &mut self,
        id: u32,
        _filename: String,
        _pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        Ok(Handle {
            id,
            handle: "h1".to_string().into(),
        })
    }

    async fn read(
        &mut self,
        id: u32,
        _handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let start = offset as usize;
        if start >= self.payload.len() {
            return Err(StatusCode::Eof);
        }
        let end = (start + len as usize).min(self.payload.len());
        Ok(Data {
            id,
            data: self.payload[start..end].to_vec(),
        })
    }

    async fn close(&mut self, id: u32, _handle: SftpHandle) -> Result<Status, Self::Error> {
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_string(),
            language_tag: "en-US".to_string(),
        })
    }
}

#[tokio::test]
async fn test_sftp_segmented_multichannel_download_and_range() {
    let payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 241) as u8).collect();
    let host_key = PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
    let cfg = Arc::new(russh::server::Config {
        keys: vec![host_key],
        auth_rejection_time: std::time::Duration::from_millis(10),
        auth_rejection_time_initial: Some(std::time::Duration::from_millis(0)),
        ..Default::default()
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut srv = MockSftpServer {
        payload: Arc::new(payload.clone()),
    };
    tokio::spawn(async move {
        let _ = srv.run_on_socket(cfg, &listener).await;
    });

    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("stacy_sftp_test_{ns}"));
    std::fs::create_dir_all(&dir).unwrap();

    let url = Url::parse(&format!("sftp://tester:s3cr3t@{addr}/remote/archive.bin")).unwrap();
    let opts = TransferOptions {
        dir: dir.clone(),
        ssh_strict_host_key: false,
        split: 4,
        min_split_size: 64 * 1024,
        ..Default::default()
    };

    let (_tx, rx) = watch::channel(false);
    let progress = ProgressHandle::new(rx);
    let out = download_sftp(&url, &opts, &progress).await.unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), payload);

    let slice = download_sftp_range(&url, 4096, 8192, &opts).await.unwrap();
    assert_eq!(slice, payload[4096..12288]);

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_sftp_auth_failure_strict_host_key_and_cancellation() {
    let payload: Vec<u8> = vec![7u8; 8192];
    let host_key = PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
    let cfg = Arc::new(russh::server::Config {
        keys: vec![host_key],
        auth_rejection_time: std::time::Duration::from_millis(10),
        auth_rejection_time_initial: Some(std::time::Duration::from_millis(0)),
        ..Default::default()
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut srv = MockSftpServer {
        payload: Arc::new(payload),
    };
    tokio::spawn(async move {
        let _ = srv.run_on_socket(cfg, &listener).await;
    });

    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("stacy_sftp_err_{ns}"));
    std::fs::create_dir_all(&dir).unwrap();

    // 1. Strict host key verification rejects unknown ephemeral server key
    let url = Url::parse(&format!("sftp://tester:s3cr3t@{addr}/remote/archive.bin")).unwrap();
    let strict_opts = TransferOptions {
        dir: dir.clone(),
        ssh_strict_host_key: true,
        ..Default::default()
    };
    let (_tx1, rx1) = watch::channel(false);
    let err_host = download_sftp(&url, &strict_opts, &ProgressHandle::new(rx1))
        .await
        .unwrap_err();
    assert!(
        matches!(err_host, stacy_core::StacyError::Protocol(_)),
        "expected strict host key rejection, got: {err_host:?}"
    );

    // 2. Wrong password rejected when strict host key is disabled
    let bad_auth_url = Url::parse(&format!(
        "sftp://tester:wrongpass@{addr}/remote/archive.bin"
    ))
    .unwrap();
    let relaxed_opts = TransferOptions {
        dir: dir.clone(),
        ssh_strict_host_key: false,
        ..Default::default()
    };
    let (_tx2, rx2) = watch::channel(false);
    let err_auth = download_sftp(&bad_auth_url, &relaxed_opts, &ProgressHandle::new(rx2))
        .await
        .unwrap_err();
    assert!(
        matches!(err_auth, stacy_core::StacyError::Auth(_)),
        "expected Auth error on bad SSH credentials, got: {err_auth:?}"
    );

    // 3. Pre-cancelled transfer returns Cancelled
    let (_tx3, rx3) = watch::channel(true);
    let err_cancel = download_sftp(&url, &relaxed_opts, &ProgressHandle::new(rx3))
        .await
        .unwrap_err();
    assert!(
        matches!(err_cancel, stacy_core::StacyError::Cancelled),
        "expected Cancelled error, got: {err_cancel:?}"
    );

    let _ = std::fs::remove_dir_all(dir);
}
