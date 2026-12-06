use std::fmt;
use std::path::Path;

use md5::Md5;
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use sha2::{Sha256, Sha512};
use tokio::io::AsyncReadExt;

use crate::error::{Result, StacyError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HashAlgorithm {
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

impl HashAlgorithm {
    pub fn from_name(name: &str) -> Option<Self> {
        let normalized = name.trim().to_ascii_lowercase().replace('-', "");
        match normalized.as_str() {
            "md5" => Some(Self::Md5),
            "sha1" => Some(Self::Sha1),
            "sha256" => Some(Self::Sha256),
            "sha512" => Some(Self::Sha512),
            _ => None,
        }
    }

    pub fn strength_rank(self) -> u8 {
        match self {
            Self::Md5 => 1,
            Self::Sha1 => 2,
            Self::Sha256 => 3,
            Self::Sha512 => 4,
        }
    }
}

impl fmt::Display for HashAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Md5 => write!(f, "md5"),
            Self::Sha1 => write!(f, "sha-1"),
            Self::Sha256 => write!(f, "sha-256"),
            Self::Sha512 => write!(f, "sha-512"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checksum {
    pub algorithm: HashAlgorithm,
    pub hex: String,
}

impl Checksum {
    pub fn new(algorithm: HashAlgorithm, hex: impl Into<String>) -> Self {
        Self {
            algorithm,
            hex: hex.into().trim().to_ascii_lowercase(),
        }
    }

    /// Parses strings like `sha-256=<hex>` or `sha256:<hex>`.
    pub fn parse(spec: &str) -> Result<Self> {
        let (algo_str, val) = spec
            .split_once('=')
            .or_else(|| spec.split_once(':'))
            .ok_or_else(|| {
                StacyError::Config(format!(
                    "Invalid checksum format '{spec}', expected <algo>=<hex>"
                ))
            })?;
        let algorithm = HashAlgorithm::from_name(algo_str).ok_or_else(|| {
            StacyError::Config(format!("Unsupported hash algorithm '{algo_str}'"))
        })?;
        let hex_val = val.trim().to_ascii_lowercase();
        if hex_val.is_empty() || !hex_val.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(StacyError::Config(format!(
                "Invalid hex digest in checksum '{spec}'"
            )));
        }
        Ok(Self::new(algorithm, hex_val))
    }

    pub fn verify_bytes(&self, data: &[u8]) -> Result<()> {
        let actual = hash_bytes(self.algorithm, data);
        if actual != self.hex {
            return Err(StacyError::ChecksumMismatch {
                expected: self.hex.clone(),
                actual,
            });
        }
        Ok(())
    }

    pub async fn verify_file(&self, path: &Path) -> Result<()> {
        let actual = hash_file(self.algorithm, path).await?;
        if actual != self.hex {
            return Err(StacyError::ChecksumMismatch {
                expected: self.hex.clone(),
                actual,
            });
        }
        Ok(())
    }
}

pub fn hash_bytes(algorithm: HashAlgorithm, data: &[u8]) -> String {
    match algorithm {
        HashAlgorithm::Md5 => hex::encode(Md5::digest(data)),
        HashAlgorithm::Sha1 => hex::encode(Sha1::digest(data)),
        HashAlgorithm::Sha256 => hex::encode(Sha256::digest(data)),
        HashAlgorithm::Sha512 => hex::encode(Sha512::digest(data)),
    }
}

pub fn sha1_raw(data: &[u8]) -> [u8; 20] {
    let digest = Sha1::digest(data);
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest);
    out
}

pub async fn hash_file(algorithm: HashAlgorithm, path: &Path) -> Result<String> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut buf = vec![0u8; 64 * 1024];

    match algorithm {
        HashAlgorithm::Md5 => {
            let mut h = Md5::new();
            loop {
                let n = file.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            Ok(hex::encode(h.finalize()))
        }
        HashAlgorithm::Sha1 => {
            let mut h = Sha1::new();
            loop {
                let n = file.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            Ok(hex::encode(h.finalize()))
        }
        HashAlgorithm::Sha256 => {
            let mut h = Sha256::new();
            loop {
                let n = file.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            Ok(hex::encode(h.finalize()))
        }
        HashAlgorithm::Sha512 => {
            let mut h = Sha512::new();
            loop {
                let n = file.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            Ok(hex::encode(h.finalize()))
        }
    }
}

/// Parses RFC 3230 / RFC 6249 `Digest` header values such as `SHA-256=<base64>` or `MD5=<base64>`.
pub fn parse_digest_header(header_val: &str) -> Vec<Checksum> {
    use base64::Engine as _;
    let mut results = Vec::new();
    for part in header_val.split(',') {
        let Some((algo_raw, b64_raw)) = part.trim().split_once('=') else {
            continue;
        };
        let Some(algo) = HashAlgorithm::from_name(algo_raw) else {
            continue;
        };
        let b64 = b64_raw.trim();
        if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64) {
            results.push(Checksum::new(algo, hex::encode(bytes)));
        }
    }
    results.sort_by(|a, b| {
        b.algorithm
            .strength_rank()
            .cmp(&a.algorithm.strength_rank())
    });
    results
}
