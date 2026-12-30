use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::checksum::Checksum;
use crate::error::{Result, StacyError};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileSpan {
    pub relative_path: PathBuf,
    pub length: u64,
    pub offset: u64,
    pub selected: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PieceStatus {
    Missing,
    InFlight,
    Verified,
}

#[derive(Debug, Clone)]
pub struct PieceLayout {
    pub total_length: u64,
    pub piece_length: u64,
    pub piece_hashes: Vec<Checksum>,
    pub files: Vec<FileSpan>,
}

impl PieceLayout {
    pub fn single_file(relative_path: PathBuf, total_length: u64, piece_length: u64) -> Self {
        Self {
            total_length,
            piece_length: piece_length.max(1),
            piece_hashes: Vec::new(),
            files: vec![FileSpan {
                relative_path,
                length: total_length,
                offset: 0,
                selected: true,
            }],
        }
    }

    pub fn num_pieces(&self) -> usize {
        if self.total_length == 0 {
            return 0;
        }
        usize::try_from(self.total_length.div_ceil(self.piece_length.max(1))).unwrap_or(usize::MAX)
    }

    pub fn piece_range(&self, index: usize) -> Option<(u64, u64)> {
        let num = self.num_pieces();
        if index >= num {
            return None;
        }
        let start = (index as u64) * self.piece_length;
        let end = (start + self.piece_length).min(self.total_length);
        Some((start, end - start))
    }

    pub fn is_piece_wanted(&self, index: usize) -> bool {
        let Some((p_start, p_len)) = self.piece_range(index) else {
            return false;
        };
        let p_end = p_start + p_len;
        self.files.iter().any(|f| {
            if !f.selected || f.length == 0 {
                return false;
            }
            let f_start = f.offset;
            let f_end = f.offset + f.length;
            p_start < f_end && f_start < p_end
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct StacyControlFile {
    version: u32,
    total_length: u64,
    piece_length: u64,
    completed: Vec<bool>,
    #[serde(default)]
    etag: Option<String>,
    #[serde(default)]
    last_modified: Option<String>,
}

/// Coordinates chunk/piece ownership, rarest-first selection, and `.stacy` resume state.
#[derive(Debug)]
pub struct PieceStore {
    layout: PieceLayout,
    statuses: Vec<PieceStatus>,
    wanted: Vec<bool>,
    etag: Option<String>,
    last_modified: Option<String>,
}

impl PieceStore {
    pub fn new(layout: PieceLayout) -> Self {
        let n = layout.num_pieces();
        let wanted = (0..n).map(|i| layout.is_piece_wanted(i)).collect();
        Self {
            layout,
            statuses: vec![PieceStatus::Missing; n],
            wanted,
            etag: None,
            last_modified: None,
        }
    }

    pub fn set_validators(&mut self, etag: Option<String>, last_modified: Option<String>) {
        self.etag = etag;
        self.last_modified = last_modified;
    }

    pub fn layout(&self) -> &PieceLayout {
        &self.layout
    }

    pub fn num_pieces(&self) -> usize {
        self.statuses.len()
    }

    pub fn status(&self, index: usize) -> PieceStatus {
        self.statuses
            .get(index)
            .copied()
            .unwrap_or(PieceStatus::Missing)
    }

    pub fn is_wanted(&self, index: usize) -> bool {
        self.wanted.get(index).copied().unwrap_or(false)
    }

    pub fn bitfield(&self) -> Vec<bool> {
        self.statuses
            .iter()
            .map(|s| *s == PieceStatus::Verified)
            .collect()
    }

    pub fn completed_bytes(&self) -> u64 {
        let mut total = 0u64;
        for (idx, st) in self.statuses.iter().enumerate() {
            if *st == PieceStatus::Verified
                && let Some((_, len)) = self.layout.piece_range(idx)
            {
                total += len;
            }
        }
        total
    }

    pub fn wanted_bytes(&self) -> u64 {
        let mut total = 0u64;
        for (idx, want) in self.wanted.iter().enumerate() {
            if *want && let Some((_, len)) = self.layout.piece_range(idx) {
                total += len;
            }
        }
        total
    }

    pub fn is_complete(&self) -> bool {
        self.statuses
            .iter()
            .enumerate()
            .all(|(i, s)| !self.wanted[i] || *s == PieceStatus::Verified)
    }

    pub fn mark_all_verified(&mut self) {
        self.statuses.fill(PieceStatus::Verified);
    }

    pub fn mark_verified(&mut self, index: usize) {
        if let Some(s) = self.statuses.get_mut(index) {
            *s = PieceStatus::Verified;
        }
    }

    pub fn mark_missing(&mut self, index: usize) {
        if let Some(s) = self.statuses.get_mut(index)
            && *s != PieceStatus::Verified
        {
            *s = PieceStatus::Missing;
        }
    }

    pub fn mark_in_flight(&mut self, index: usize) {
        if let Some(s) = self.statuses.get_mut(index)
            && *s == PieceStatus::Missing
        {
            *s = PieceStatus::InFlight;
        }
    }

    /// Claims the next missing wanted piece in sequential order (ideal for HTTP/FTP/SFTP/Metalink).
    pub fn claim_next_missing(&mut self) -> Option<(usize, u64, u64)> {
        for (idx, st) in self.statuses.iter_mut().enumerate() {
            if self.wanted[idx] && *st == PieceStatus::Missing {
                *st = PieceStatus::InFlight;
                let (off, len) = self.layout.piece_range(idx)?;
                return Some((idx, off, len));
            }
        }
        None
    }

    /// Claims a piece for a BitTorrent peer using rarest-first, falling back to endgame if needed.
    pub fn claim_for_peer(
        &mut self,
        peer_have: &[bool],
        rarity: &[usize],
        allow_endgame: bool,
    ) -> Option<(usize, u64, u64)> {
        self.claim_for_peer_excluding(peer_have, rarity, allow_endgame, &[])
    }

    /// Claims a piece for a BitTorrent peer while skipping any piece indices in `exclude`.
    pub fn claim_for_peer_excluding(
        &mut self,
        peer_have: &[bool],
        rarity: &[usize],
        allow_endgame: bool,
        exclude: &[usize],
    ) -> Option<(usize, u64, u64)> {
        let mut best: Option<(usize, usize)> = None;
        for (idx, st) in self.statuses.iter().enumerate() {
            if !self.wanted[idx] || *st != PieceStatus::Missing {
                continue;
            }
            if exclude.contains(&idx) || !peer_have.get(idx).copied().unwrap_or(false) {
                continue;
            }
            let r = rarity.get(idx).copied().unwrap_or(usize::MAX);
            if best.is_none_or(|(_, br)| r < br) {
                best = Some((idx, r));
            }
        }
        if let Some((idx, _)) = best {
            self.statuses[idx] = PieceStatus::InFlight;
            let (off, len) = self.layout.piece_range(idx)?;
            return Some((idx, off, len));
        }
        if allow_endgame {
            for (idx, st) in self.statuses.iter().enumerate() {
                if self.wanted[idx]
                    && *st == PieceStatus::InFlight
                    && !exclude.contains(&idx)
                    && peer_have.get(idx).copied().unwrap_or(false)
                {
                    let (off, len) = self.layout.piece_range(idx)?;
                    return Some((idx, off, len));
                }
            }
        }
        None
    }

    pub fn verify_piece_data(&self, index: usize, data: &[u8]) -> Result<()> {
        if self.layout.piece_hashes.is_empty() {
            return Ok(());
        }
        let expected = self.layout.piece_hashes.get(index).ok_or_else(|| {
            StacyError::Protocol(format!(
                "Missing expected hash for piece {index} (hashes len={})",
                self.layout.piece_hashes.len()
            ))
        })?;
        expected.verify_bytes(data)?;
        Ok(())
    }

    pub fn encode_state(&self) -> Result<Vec<u8>> {
        let state = StacyControlFile {
            version: 1,
            total_length: self.layout.total_length,
            piece_length: self.layout.piece_length,
            completed: self.bitfield(),
            etag: self.etag.clone(),
            last_modified: self.last_modified.clone(),
        };
        serde_json::to_vec(&state).map_err(|e| StacyError::Io(std::io::Error::other(e)))
    }

    pub fn save_state(&self, path: &Path) -> Result<()> {
        let json = self.encode_state()?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp_path = unique_tmp_state_path(path);
        if let Err(e) =
            std::fs::write(&tmp_path, json).and_then(|()| std::fs::rename(&tmp_path, path))
        {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        Ok(())
    }

    pub async fn write_state_async(path: &Path, json: Vec<u8>) -> Result<()> {
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let tmp_path = unique_tmp_state_path(path);
        if let Err(e) = tokio::fs::write(&tmp_path, json).await {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(e.into());
        }
        if let Err(e) = tokio::fs::rename(&tmp_path, path).await {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(e.into());
        }
        Ok(())
    }

    pub fn load_state(&mut self, path: &Path) -> Result<bool> {
        if !path.exists() {
            return Ok(false);
        }
        let raw = std::fs::read(path)?;
        self.apply_state_bytes(&raw)
    }

    pub async fn load_state_async(&mut self, path: &Path) -> Result<bool> {
        match tokio::fs::read(path).await {
            Ok(raw) => self.apply_state_bytes(&raw),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    fn apply_state_bytes(&mut self, raw: &[u8]) -> Result<bool> {
        let state: StacyControlFile = serde_json::from_slice(raw)
            .map_err(|e| StacyError::Config(format!("Invalid .stacy resume file: {e}")))?;
        if state.version != 1
            || state.piece_length == 0
            || state.total_length != self.layout.total_length
            || state.piece_length != self.layout.piece_length
            || state.completed.len() != self.statuses.len()
        {
            return Err(StacyError::Config(
                "Resume control file metadata does not match target".to_string(),
            ));
        }
        if let (Some(expected), Some(saved)) = (&self.etag, &state.etag)
            && expected != saved
        {
            return Ok(false);
        }
        if let (Some(expected), Some(saved)) = (&self.last_modified, &state.last_modified)
            && expected != saved
        {
            return Ok(false);
        }
        for (idx, done) in state.completed.into_iter().enumerate() {
            if done {
                self.statuses[idx] = PieceStatus::Verified;
            }
        }
        Ok(true)
    }

    pub fn remove_state(path: &Path) {
        let _ = std::fs::remove_file(path);
    }

    pub async fn remove_state_async(path: &Path) {
        let _ = tokio::fs::remove_file(path).await;
    }
}

fn unique_tmp_state_path(path: &Path) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "state.stacy".to_string());
    path.with_file_name(format!(".{file_name}.{pid}.{seq}.tmp"))
}
