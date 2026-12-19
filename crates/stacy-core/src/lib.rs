#![forbid(unsafe_code)]

pub mod checksum;
pub mod config;
pub mod disk;
pub mod error;
pub mod manager;
pub mod netrc;
pub mod path;
pub mod piece_store;
pub mod rate_limit;

pub use checksum::{Checksum, HashAlgorithm, hash_bytes, hash_file, parse_digest_header, sha1_raw};
pub use config::{
    BtEncryptionMode, FollowTorrentMode, GlobalStats, JobSnapshot, JobSpec, JobStatus, RpcEvent,
    TransferOptions,
};
pub use disk::{AllocationMode, DiskBackend};
pub use error::{Result, StacyError};
pub use manager::{BoxFuture, JobManager, JobRunner, ProgressHandle};
pub use netrc::{lookup_default_netrc, lookup_netrc_file, parse_netrc};
pub use path::{
    filename_from_url, home_dir, percent_decode, resolve_safe_path, sanitize_filename,
    sanitize_path_segment, sanitize_relative_path,
};
pub use piece_store::{FileSpan, PieceLayout, PieceStatus, PieceStore};
pub use rate_limit::{RateLimiter, parse_speed_limit};
