use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use russh::keys::{PrivateKey, PublicKey};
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
    omit_size: bool,
    is_dir: bool,
    max_channels: Option<usize>,
    allowed_pubkey: Option<PublicKey>,
}

impl MockSftpServer {
    fn simple(payload: Arc<Vec<u8>>) -> Self {
        Self {
            payload,
            omit_size: false,
            is_dir: false,
            max_channels: None,
            allowed_pubkey: None,
        }
    }
}

struct MockSshSession {
    payload: Arc<Vec<u8>>,
    omit_size: bool,
    is_dir: bool,
    max_channels: Option<usize>,
    opened_channels: Arc<AtomicUsize>,
    allowed_pubkey: Option<PublicKey>,
    channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
}

impl russh::server::Server for MockSftpServer {
    type Handler = MockSshSession;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        MockSshSession {
            payload: Arc::clone(&self.payload),
            omit_size: self.omit_size,
            is_dir: self.is_dir,
            max_channels: self.max_channels,
            opened_channels: Arc::new(AtomicUsize::new(0)),
            allowed_pubkey: self.allowed_pubkey.clone(),
            channels: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl russh::server::Handler for MockSshSession {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        public_key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if user == "tester"
            && self
                .allowed_pubkey
                .as_ref()
                .is_some_and(|allowed| allowed == public_key.public_key)
        {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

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
        if let Some(max) = self.max_channels
            && self.opened_channels.load(Ordering::SeqCst) >= max
        {
            reply
                .reject(russh::ChannelOpenFailure::ResourceShortage)
                .await;
            return Ok(());
        }
        self.opened_channels.fetch_add(1, Ordering::SeqCst);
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
                omit_size: self.omit_size,
                is_dir: self.is_dir,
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
    omit_size: bool,
    is_dir: bool,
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
                size: if self.omit_size {
                    None
                } else {
                    Some(self.payload.len() as u64)
                },
                permissions: if self.is_dir { Some(0o040755) } else { None },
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
    let mut srv = MockSftpServer::simple(Arc::new(payload.clone()));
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
    let mut srv = MockSftpServer::simple(Arc::new(payload));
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

async fn spawn_mock_sftp(mut srv: MockSftpServer) -> SocketAddr {
    let host_key = PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
    let cfg = Arc::new(russh::server::Config {
        keys: vec![host_key],
        auth_rejection_time: std::time::Duration::from_millis(10),
        auth_rejection_time_initial: Some(std::time::Duration::from_millis(0)),
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = srv.run_on_socket(cfg, &listener).await;
    });
    addr
}

#[tokio::test]
async fn test_sftp_pubkey_auth_max_sessions_unsized_zero_and_dir_rejection() {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("stacy_sftp_hardened_{ns}"));
    std::fs::create_dir_all(&dir).unwrap();

    // 1. Public key auth + MaxSessions = 1 graceful degradation with split = 4
    let client_key = PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
    let key_path = dir.join("id_test");
    let openssh_pem = client_key
        .to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .unwrap();
    std::fs::write(&key_path, &*openssh_pem).unwrap();

    let payload: Vec<u8> = (0..(192 * 1024)).map(|i| (i % 199) as u8).collect();
    let mut srv_max1 = MockSftpServer::simple(Arc::new(payload.clone()));
    srv_max1.max_channels = Some(1);
    srv_max1.allowed_pubkey = Some(client_key.public_key().clone());
    let addr1 = spawn_mock_sftp(srv_max1).await;

    let url1 = Url::parse(&format!("sftp://tester@{addr1}/remote/max1.bin")).unwrap();
    let opts1 = TransferOptions {
        dir: dir.clone(),
        ssh_strict_host_key: false,
        ssh_key: Some(key_path),
        split: 4,
        min_split_size: 64 * 1024,
        ..Default::default()
    };
    let (_tx1, rx1) = watch::channel(false);
    let out1 = download_sftp(&url1, &opts1, &ProgressHandle::new(rx1))
        .await
        .unwrap();
    assert_eq!(std::fs::read(&out1).unwrap(), payload);

    // 2. Unsized SFTP file (stat returns size = None) falls back to streaming until EOF
    let unsized_payload = b"streaming-unsized-sftp-content".to_vec();
    let mut srv_unsized = MockSftpServer::simple(Arc::new(unsized_payload.clone()));
    srv_unsized.omit_size = true;
    let addr2 = spawn_mock_sftp(srv_unsized).await;
    let url2 = Url::parse(&format!("sftp://tester:s3cr3t@{addr2}/remote/stream.bin")).unwrap();
    let opts2 = TransferOptions {
        dir: dir.clone(),
        ssh_strict_host_key: false,
        ..Default::default()
    };
    let (_tx2, rx2) = watch::channel(false);
    let out2 = download_sftp(&url2, &opts2, &ProgressHandle::new(rx2))
        .await
        .unwrap();
    assert_eq!(std::fs::read(&out2).unwrap(), unsized_payload);

    // 3. Zero-byte SFTP file succeeds cleanly
    let srv_zero = MockSftpServer::simple(Arc::new(Vec::new()));
    let addr3 = spawn_mock_sftp(srv_zero).await;
    let url3 = Url::parse(&format!("sftp://tester:s3cr3t@{addr3}/remote/empty.bin")).unwrap();
    let (_tx3, rx3) = watch::channel(false);
    let out3 = download_sftp(&url3, &opts2, &ProgressHandle::new(rx3))
        .await
        .unwrap();
    assert_eq!(std::fs::read(&out3).unwrap(), b"");

    // 4. Remote directory rejected clearly
    let mut srv_dir = MockSftpServer::simple(Arc::new(vec![1, 2, 3]));
    srv_dir.is_dir = true;
    let addr4 = spawn_mock_sftp(srv_dir).await;
    let url4 = Url::parse(&format!("sftp://tester:s3cr3t@{addr4}/remote/dir")).unwrap();
    let (_tx4, rx4) = watch::channel(false);
    let dir_err = download_sftp(&url4, &opts2, &ProgressHandle::new(rx4))
        .await
        .unwrap_err();
    assert!(matches!(dir_err, stacy_core::StacyError::Protocol(_)));

    // 5. Oversized download_sftp_range fails immediately without allocating
    let range_err = download_sftp_range(&url2, 0, u64::MAX, &opts2)
        .await
        .unwrap_err();
    assert!(matches!(range_err, stacy_core::StacyError::Protocol(_)));

    let _ = std::fs::remove_dir_all(dir);
}
