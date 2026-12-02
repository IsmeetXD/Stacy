use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::checksum::Checksum;
use crate::error::{Result, StacyError};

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
        self.total_length.div_ceil(self.piece_length) as usize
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
}

/// Coordinates chunk/piece ownership, rarest-first selection, and `.stacy` resume state.
#[derive(Debug)]
pub struct PieceStore {
    layout: PieceLayout,
    statuses: Vec<PieceStatus>,
    wanted: Vec<bool>,
}

impl PieceStore {
    pub fn new(layout: PieceLayout) -> Self {
        let n = layout.num_pieces();
        let wanted = (0..n).map(|i| layout.is_piece_wanted(i)).collect();
        Self {
            layout,
            statuses: vec![PieceStatus::Missing; n],
            wanted,
        }
    }

    pub fn layout(&self) -> &PieceLayout {
        &self.layout
    }

    pub fn num_pieces(&self) -> usize {
        self.statuses.len()
    }

    pub fn status(&self, index: usize) -> PieceStatus {
        self.statuses.get(index).copied().unwrap_or(PieceStatus::Missing)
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
            if *want
                && let Some((_, len)) = self.layout.piece_range(idx)
            {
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
        for s in &mut self.statuses {
            *s = PieceStatus::Verified;
        }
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
        let mut best: Option<(usize, usize)> = None;
        for (idx, st) in self.statuses.iter().enumerate() {
            if !self.wanted[idx] || *st != PieceStatus::Missing {
                continue;
            }
            if !peer_have.get(idx).copied().unwrap_or(false) {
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
        if let Some(expected) = self.layout.piece_hashes.get(index) {
            expected.verify_bytes(data)?;
        }
        Ok(())
    }

    pub fn save_state(&self, path: &Path) -> Result<()> {
        let state = StacyControlFile {
            version: 1,
            total_length: self.layout.total_length,
            piece_length: self.layout.piece_length,
            completed: self.bitfield(),
        };
        let json = serde_json::to_vec(&state)
            .map_err(|e| StacyError::Io(std::io::Error::other(e)))?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp_path = path.with_extension("stacy.tmp");
        std::fs::write(&tmp_path, json)?;
        std::fs::rename(tmp_path, path)?;
        Ok(())
    }

    pub fn load_state(&mut self, path: &Path) -> Result<bool> {
        if !path.exists() {
            return Ok(false);
        }
        let raw = std::fs::read(path)?;
        let state: StacyControlFile = serde_json::from_slice(&raw)
            .map_err(|e| StacyError::Config(format!("Invalid .stacy resume file: {e}")))?;
        if state.total_length != self.layout.total_length
            || state.piece_length != self.layout.piece_length
            || state.completed.len() != self.statuses.len()
        {
            return Err(StacyError::Config(
                "Resume control file metadata does not match target".to_string(),
            ));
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
}
