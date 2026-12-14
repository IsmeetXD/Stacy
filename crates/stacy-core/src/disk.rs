use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::error::{Result, StacyError};
use crate::path::sanitize_relative_path;
use crate::piece_store::FileSpan;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AllocationMode {
    None,
    #[default]
    Trunc,
    Prealloc,
}

#[derive(Debug, Clone)]
struct MappedFile {
    full_path: PathBuf,
    offset: u64,
    length: u64,
}

struct OpenHandle {
    file: File,
    last_used: u64,
}

struct HandlePool {
    handles: HashMap<usize, OpenHandle>,
    max_open: usize,
    tick: u64,
    read_only: bool,
}

impl HandlePool {
    fn get_or_open(&mut self, idx: usize, path: &Path) -> Result<&mut File> {
        self.tick += 1;
        let current_tick = self.tick;
        if self.handles.contains_key(&idx) {
            let entry = self.handles.get_mut(&idx).expect("checked");
            entry.last_used = current_tick;
            return Ok(&mut entry.file);
        }

        if self.handles.len() >= self.max_open
            && let Some((&evict_idx, _)) = self.handles.iter().min_by_key(|(_, h)| h.last_used)
        {
            self.handles.remove(&evict_idx);
        }

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = if self.read_only {
            OpenOptions::new().read(true).open(path)?
        } else {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(path)?
        };
        self.handles.insert(
            idx,
            OpenHandle {
                file,
                last_used: current_tick,
            },
        );
        Ok(&mut self.handles.get_mut(&idx).expect("inserted").file)
    }
}

#[derive(Default)]
struct WriteCache {
    capacity: usize,
    total_bytes: usize,
    /// Sorted non-overlapping dirty segments keyed by starting global byte offset.
    segments: BTreeMap<u64, Vec<u8>>,
}

impl WriteCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            total_bytes: 0,
            segments: BTreeMap::new(),
        }
    }

    fn insert(&mut self, start: u64, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        // Only merge with an existing overlapping/adjacent segment if the merged buffer stays bounded (<= 256 KiB);
        // otherwise keep discrete blocks in O(log N) and coalesce contiguous runs on flush.
        const MAX_INLINE_MERGE: usize = 256 * 1024;
        if let Some((&prev_start, prev_buf)) = self.segments.range_mut(..=start).next_back() {
            let prev_end = prev_start + prev_buf.len() as u64;
            if prev_end == start && prev_buf.len() + data.len() <= MAX_INLINE_MERGE {
                prev_buf.extend_from_slice(data);
                self.total_bytes += data.len();
                return;
            }
        }
        if let Some(old) = self.segments.insert(start, data.to_vec()) {
            self.total_bytes -= old.len();
        }
        self.total_bytes += data.len();
    }

    fn overlay(&self, global_offset: u64, out: &mut [u8]) -> usize {
        let req_end = global_offset + out.len() as u64;
        let mut covered = 0usize;
        for (&seg_start, seg_data) in &self.segments {
            let seg_end = seg_start + seg_data.len() as u64;
            if seg_end <= global_offset || seg_start >= req_end {
                continue;
            }
            let ov_start = global_offset.max(seg_start);
            let ov_end = req_end.min(seg_end);
            let len = (ov_end - ov_start) as usize;
            let dst_off = (ov_start - global_offset) as usize;
            let src_off = (ov_start - seg_start) as usize;
            out[dst_off..dst_off + len].copy_from_slice(&seg_data[src_off..src_off + len]);
            covered += len;
        }
        covered
    }

    fn drain_all(&mut self) -> Vec<(u64, Vec<u8>)> {
        self.total_bytes = 0;
        std::mem::take(&mut self.segments).into_iter().collect()
    }
}

/// Thread-safe random-access multi-file disk backend with bounded file descriptors and optional write cache.
#[derive(Clone)]
pub struct DiskBackend {
    files: Arc<Vec<MappedFile>>,
    pool: Arc<Mutex<HandlePool>>,
    cache: Arc<Mutex<WriteCache>>,
}

impl DiskBackend {
    pub fn new(
        base_dir: &Path,
        spans: &[FileSpan],
        max_open_files: usize,
        read_only: bool,
    ) -> Result<Self> {
        Self::new_with_cache(base_dir, spans, max_open_files, read_only, 0)
    }

    pub fn new_with_cache(
        base_dir: &Path,
        spans: &[FileSpan],
        max_open_files: usize,
        read_only: bool,
        cache_capacity_bytes: usize,
    ) -> Result<Self> {
        let mut mapped = Vec::with_capacity(spans.len());
        for span in spans {
            let rel = sanitize_relative_path(&span.relative_path.to_string_lossy())?;
            mapped.push(MappedFile {
                full_path: base_dir.join(rel),
                offset: span.offset,
                length: span.length,
            });
        }
        Ok(Self {
            files: Arc::new(mapped),
            pool: Arc::new(Mutex::new(HandlePool {
                handles: HashMap::new(),
                max_open: max_open_files.max(1),
                tick: 0,
                read_only,
            })),
            cache: Arc::new(Mutex::new(WriteCache::new(cache_capacity_bytes))),
        })
    }

    pub fn cached_bytes(&self) -> usize {
        self.cache.lock().map(|c| c.total_bytes).unwrap_or(0)
    }

    pub fn prepare(&self, mode: AllocationMode, allow_overwrite: bool, resume: bool) -> Result<()> {
        for (idx, f) in self.files.iter().enumerate() {
            if f.full_path.exists() && !allow_overwrite && !resume {
                return Err(StacyError::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("File already exists: {}", f.full_path.display()),
                )));
            }
            if let Some(parent) = f.full_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut pool = self
                .pool
                .lock()
                .map_err(|_| StacyError::Io(std::io::Error::other("Disk mutex poisoned")))?;
            let file = pool.get_or_open(idx, &f.full_path)?;
            match mode {
                AllocationMode::None => {}
                AllocationMode::Trunc => {
                    let current = file.metadata()?.len();
                    if current != f.length {
                        file.set_len(f.length)?;
                    }
                }
                AllocationMode::Prealloc => {
                    let current = file.metadata()?.len();
                    if current != f.length {
                        platform_preallocate(file, f.length)?;
                    }
                }
            }
        }
        Ok(())
    }

    pub fn write_at(&self, global_offset: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }

        let to_flush = {
            let mut cache = self
                .cache
                .lock()
                .map_err(|_| StacyError::Io(std::io::Error::other("Disk cache mutex poisoned")))?;
            if cache.capacity == 0 {
                None
            } else {
                cache.insert(global_offset, data);
                if cache.total_bytes >= cache.capacity {
                    Some(cache.drain_all())
                } else {
                    return Ok(());
                }
            }
        };

        if let Some(segments) = to_flush {
            for (off, seg) in segments {
                self.write_direct(off, &seg)?;
            }
            return Ok(());
        }

        self.write_direct(global_offset, data)
    }

    fn write_direct(&self, global_offset: u64, data: &[u8]) -> Result<()> {
        let mut remaining = data;
        let mut cur_offset = global_offset;

        let mut pool = self
            .pool
            .lock()
            .map_err(|_| StacyError::Io(std::io::Error::other("Disk mutex poisoned")))?;

        for (idx, f) in self.files.iter().enumerate() {
            if f.length == 0 {
                continue;
            }
            let f_end = f.offset + f.length;
            if cur_offset >= f_end || cur_offset + (remaining.len() as u64) <= f.offset {
                continue;
            }
            let local_off = cur_offset.saturating_sub(f.offset);
            let writable = ((f.length - local_off) as usize).min(remaining.len());
            let slice = &remaining[..writable];
            let file = pool.get_or_open(idx, &f.full_path)?;
            platform_write_all_at(file, slice, local_off)?;
            remaining = &remaining[writable..];
            cur_offset += writable as u64;
            if remaining.is_empty() {
                break;
            }
        }

        if !remaining.is_empty() {
            return Err(StacyError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "Write exceeded mapped file spans",
            )));
        }
        Ok(())
    }

    pub fn read_at(&self, global_offset: u64, len: usize) -> Result<Vec<u8>> {
        let mut out = vec![0u8; len];
        let mut out_pos = 0usize;
        let mut cur_offset = global_offset;

        let disk_res: Result<()> = {
            let mut pool = self
                .pool
                .lock()
                .map_err(|_| StacyError::Io(std::io::Error::other("Disk mutex poisoned")))?;

            for (idx, f) in self.files.iter().enumerate() {
                if f.length == 0 {
                    continue;
                }
                let f_end = f.offset + f.length;
                if cur_offset >= f_end || cur_offset + ((len - out_pos) as u64) <= f.offset {
                    continue;
                }
                let local_off = cur_offset.saturating_sub(f.offset);
                let readable = ((f.length - local_off) as usize).min(len - out_pos);
                let file = pool.get_or_open(idx, &f.full_path)?;
                platform_read_exact_at(file, &mut out[out_pos..out_pos + readable], local_off)?;
                out_pos += readable;
                cur_offset += readable as u64;
                if out_pos == len {
                    break;
                }
            }
            Ok(())
        };

        let covered = {
            let cache = self
                .cache
                .lock()
                .map_err(|_| StacyError::Io(std::io::Error::other("Disk cache mutex poisoned")))?;
            cache.overlay(global_offset, &mut out)
        };

        if let Err(e) = disk_res {
            if covered < len {
                return Err(e);
            }
        } else if out_pos != len && covered < len {
            return Err(StacyError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "Read exceeded mapped file spans",
            )));
        }
        Ok(out)
    }

    pub fn flush(&self) -> Result<()> {
        let segments = {
            let mut cache = self
                .cache
                .lock()
                .map_err(|_| StacyError::Io(std::io::Error::other("Disk cache mutex poisoned")))?;
            cache.drain_all()
        };
        for (off, seg) in segments {
            self.write_direct(off, &seg)?;
        }

        let mut pool = self
            .pool
            .lock()
            .map_err(|_| StacyError::Io(std::io::Error::other("Disk mutex poisoned")))?;
        for handle in pool.handles.values_mut() {
            handle.file.sync_data()?;
        }
        Ok(())
    }

    pub fn primary_path(&self) -> Option<&Path> {
        self.files.first().map(|f| f.full_path.as_path())
    }

    pub async fn prepare_async(
        &self,
        mode: AllocationMode,
        allow_overwrite: bool,
        resume: bool,
    ) -> Result<()> {
        let disk = self.clone();
        tokio::task::spawn_blocking(move || disk.prepare(mode, allow_overwrite, resume))
            .await
            .map_err(|e| StacyError::Io(std::io::Error::other(e)))?
    }

    pub async fn write_at_async(
        &self,
        global_offset: u64,
        data: impl AsRef<[u8]> + Send + 'static,
    ) -> Result<()> {
        let disk = self.clone();
        tokio::task::spawn_blocking(move || disk.write_at(global_offset, data.as_ref()))
            .await
            .map_err(|e| StacyError::Io(std::io::Error::other(e)))?
    }

    pub async fn read_at_async(&self, global_offset: u64, len: usize) -> Result<Vec<u8>> {
        let disk = self.clone();
        tokio::task::spawn_blocking(move || disk.read_at(global_offset, len))
            .await
            .map_err(|e| StacyError::Io(std::io::Error::other(e)))?
    }

    pub async fn flush_async(&self) -> Result<()> {
        let disk = self.clone();
        tokio::task::spawn_blocking(move || disk.flush())
            .await
            .map_err(|e| StacyError::Io(std::io::Error::other(e)))?
    }
}

#[cfg(target_os = "macos")]
fn platform_preallocate(file: &mut File, len: u64) -> std::io::Result<()> {
    if len > 0 {
        let mut store = libc::fstore_t {
            fst_flags: libc::F_ALLOCATECONTIG,
            fst_posmode: libc::F_PEOFPOSMODE,
            fst_offset: 0,
            fst_length: len as libc::off_t,
            fst_bytesalloc: 0,
        };
        if nix::fcntl::fcntl(&*file, nix::fcntl::FcntlArg::F_PREALLOCATE(&mut store)).is_err() {
            store.fst_flags = libc::F_ALLOCATEALL;
            let _ = nix::fcntl::fcntl(&*file, nix::fcntl::FcntlArg::F_PREALLOCATE(&mut store));
        }
    }
    file.set_len(len)
}

#[cfg(target_os = "linux")]
fn platform_preallocate(file: &mut File, len: u64) -> std::io::Result<()> {
    if len > 0 {
        let _ = nix::fcntl::fallocate(
            &*file,
            nix::fcntl::FallocateFlags::empty(),
            0,
            len as libc::off_t,
        );
    }
    file.set_len(len)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn platform_preallocate(file: &mut File, len: u64) -> std::io::Result<()> {
    file.set_len(len)
}

#[cfg(unix)]
fn platform_write_all_at(file: &mut File, mut buf: &[u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    while !buf.is_empty() {
        let n = file.write_at(buf, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "failed to write whole buffer",
            ));
        }
        buf = &buf[n..];
        offset += n as u64;
    }
    Ok(())
}

#[cfg(unix)]
fn platform_read_exact_at(
    file: &mut File,
    mut buf: &mut [u8],
    mut offset: u64,
) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    while !buf.is_empty() {
        let n = file.read_at(buf, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "failed to fill whole buffer",
            ));
        }
        buf = &mut buf[n..];
        offset += n as u64;
    }
    Ok(())
}

#[cfg(windows)]
fn platform_write_all_at(file: &mut File, mut buf: &[u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file.seek_write(buf, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "failed to write whole buffer",
            ));
        }
        buf = &buf[n..];
        offset += n as u64;
    }
    Ok(())
}

#[cfg(windows)]
fn platform_read_exact_at(
    file: &mut File,
    mut buf: &mut [u8],
    mut offset: u64,
) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file.seek_read(buf, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "failed to fill whole buffer",
            ));
        }
        buf = &mut buf[n..];
        offset += n as u64;
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn platform_write_all_at(file: &mut File, buf: &[u8], offset: u64) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(buf)
}

#[cfg(not(any(unix, windows)))]
fn platform_read_exact_at(file: &mut File, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buf)
}
