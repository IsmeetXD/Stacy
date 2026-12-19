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
        let Some(end) = start.checked_add(data.len() as u64) else {
            return;
        };

        // Fast path: extend the immediately preceding contiguous segment when no later segment overlaps.
        const MAX_INLINE_MERGE: usize = 256 * 1024;
        let next_overlaps = self
            .segments
            .range(start..)
            .next()
            .is_some_and(|(&k, _)| k < end);
        if !next_overlaps
            && let Some((&prev_start, prev_buf)) = self.segments.range_mut(..=start).next_back()
        {
            let prev_end = prev_start + prev_buf.len() as u64;
            if prev_end == start && prev_buf.len() + data.len() <= MAX_INLINE_MERGE {
                prev_buf.extend_from_slice(data);
                self.total_bytes += data.len();
                return;
            }
        }

        // Trim any predecessor that overlaps [start, end).
        if let Some((&prev_start, prev_buf)) = self.segments.range_mut(..start).next_back() {
            let prev_end = prev_start + prev_buf.len() as u64;
            if prev_end > end {
                let off = (start - prev_start) as usize;
                prev_buf[off..off + data.len()].copy_from_slice(data);
                return;
            } else if prev_end > start {
                let keep = (start - prev_start) as usize;
                let removed = prev_buf.len() - keep;
                prev_buf.truncate(keep);
                self.total_bytes -= removed;
            }
        }

        // Remove any segments starting within [start, end), preserving any tail past `end`.
        let overlapping_keys: Vec<u64> = self.segments.range(start..end).map(|(&k, _)| k).collect();
        let mut preserved_tail: Option<(u64, Vec<u8>)> = None;
        for key in overlapping_keys {
            if let Some(mut old) = self.segments.remove(&key) {
                self.total_bytes -= old.len();
                let old_end = key + old.len() as u64;
                if old_end > end {
                    let tail_off = (end - key) as usize;
                    let tail = old.split_off(tail_off);
                    preserved_tail = Some((end, tail));
                }
            }
        }

        self.segments.insert(start, data.to_vec());
        self.total_bytes += data.len();
        if let Some((tail_start, tail)) = preserved_tail {
            self.total_bytes += tail.len();
            self.segments.insert(tail_start, tail);
        }
    }

    /// Copies any cached bytes overlapping `[global_offset, global_offset + out.len())` into `out`
    /// and returns the sorted list of non-overlapping covered byte intervals `[start, end)`.
    fn copy_overlapping(&self, global_offset: u64, out: &mut [u8]) -> Vec<(u64, u64)> {
        let Some(req_end) = global_offset.checked_add(out.len() as u64) else {
            return Vec::new();
        };
        let mut covered = Vec::new();

        // Include at most one segment starting before `global_offset` that may cross into it.
        if let Some((&prev_start, prev_data)) = self.segments.range(..global_offset).next_back() {
            let prev_end = prev_start + prev_data.len() as u64;
            if prev_end > global_offset {
                let ov_start = global_offset;
                let ov_end = req_end.min(prev_end);
                let len = (ov_end - ov_start) as usize;
                let src_off = (ov_start - prev_start) as usize;
                out[..len].copy_from_slice(&prev_data[src_off..src_off + len]);
                covered.push((ov_start, ov_end));
            }
        }

        for (&seg_start, seg_data) in self.segments.range(global_offset..req_end) {
            let seg_end = seg_start + seg_data.len() as u64;
            let ov_end = req_end.min(seg_end);
            let len = (ov_end - seg_start) as usize;
            let dst_off = (seg_start - global_offset) as usize;
            out[dst_off..dst_off + len].copy_from_slice(&seg_data[..len]);
            covered.push((seg_start, ov_end));
        }
        covered
    }

    fn drain_coalesced(&mut self) -> Vec<(u64, Vec<u8>)> {
        const MAX_COALESCE_BATCH: usize = 4 * 1024 * 1024;
        self.total_bytes = 0;
        let raw = std::mem::take(&mut self.segments);
        let mut out: Vec<(u64, Vec<u8>)> = Vec::with_capacity(raw.len().min(64));
        for (off, buf) in raw {
            if let Some((last_off, last_buf)) = out.last_mut()
                && *last_off + last_buf.len() as u64 == off
                && last_buf.len() + buf.len() <= MAX_COALESCE_BATCH
            {
                last_buf.extend_from_slice(&buf);
                continue;
            }
            out.push((off, buf));
        }
        out
    }

    fn restore(&mut self, remaining: Vec<(u64, Vec<u8>)>) {
        for (off, buf) in remaining {
            self.insert(off, &buf);
        }
    }
}

/// Thread-safe random-access multi-file disk backend with bounded file descriptors and optional write cache.
#[derive(Clone)]
pub struct DiskBackend {
    files: Arc<Vec<MappedFile>>,
    pool: Arc<Mutex<HandlePool>>,
    cache: Arc<Mutex<WriteCache>>,
    read_only: bool,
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
            read_only,
        })
    }

    pub fn cached_bytes(&self) -> usize {
        self.cache.lock().map(|c| c.total_bytes).unwrap_or(0)
    }

    pub fn prepare(&self, mode: AllocationMode, allow_overwrite: bool, resume: bool) -> Result<()> {
        if self.read_only {
            return Ok(());
        }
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
        if self.read_only {
            return Err(StacyError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Cannot write to read-only DiskBackend",
            )));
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
                    Some(cache.drain_coalesced())
                } else {
                    return Ok(());
                }
            }
        };

        if let Some(segments) = to_flush {
            self.flush_segments(segments)?;
            return Ok(());
        }

        self.write_direct(global_offset, data)
    }

    fn flush_segments(&self, segments: Vec<(u64, Vec<u8>)>) -> Result<()> {
        if segments.is_empty() {
            return Ok(());
        }
        let mut pool = self
            .pool
            .lock()
            .map_err(|_| StacyError::Io(std::io::Error::other("Disk mutex poisoned")))?;
        let mut iter = segments.into_iter();
        while let Some((off, seg)) = iter.next() {
            if let Err(e) = write_direct_with_pool(&self.files, &mut pool, off, &seg) {
                drop(pool);
                let mut unpushed = Vec::with_capacity(iter.len() + 1);
                unpushed.push((off, seg));
                unpushed.extend(iter);
                if let Ok(mut cache) = self.cache.lock() {
                    cache.restore(unpushed);
                }
                return Err(e);
            }
        }
        Ok(())
    }

    fn write_direct(&self, global_offset: u64, data: &[u8]) -> Result<()> {
        let mut pool = self
            .pool
            .lock()
            .map_err(|_| StacyError::Io(std::io::Error::other("Disk mutex poisoned")))?;
        write_direct_with_pool(&self.files, &mut pool, global_offset, data)
    }

    pub fn read_at(&self, global_offset: u64, len: usize) -> Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let req_end = global_offset.checked_add(len as u64).ok_or_else(|| {
            StacyError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Read offset overflow",
            ))
        })?;
        let mut out = vec![0u8; len];

        let uncovered = {
            let cache = self
                .cache
                .lock()
                .map_err(|_| StacyError::Io(std::io::Error::other("Disk cache mutex poisoned")))?;
            if cache.total_bytes == 0 {
                vec![(global_offset, req_end)]
            } else {
                let covered = cache.copy_overlapping(global_offset, &mut out);
                let mut gaps = Vec::new();
                let mut cursor = global_offset;
                for (cs, ce) in covered {
                    if cursor < cs {
                        gaps.push((cursor, cs));
                    }
                    cursor = cursor.max(ce);
                }
                if cursor < req_end {
                    gaps.push((cursor, req_end));
                }
                gaps
            }
        };

        if uncovered.is_empty() {
            return Ok(out);
        }

        let mut pool = self
            .pool
            .lock()
            .map_err(|_| StacyError::Io(std::io::Error::other("Disk mutex poisoned")))?;

        for (gap_start, gap_end) in uncovered {
            let dst_start = (gap_start - global_offset) as usize;
            let dst_end = (gap_end - global_offset) as usize;
            read_direct_with_pool(
                &self.files,
                &mut pool,
                gap_start,
                &mut out[dst_start..dst_end],
            )?;
        }
        Ok(out)
    }

    pub fn flush(&self) -> Result<()> {
        let segments = {
            let mut cache = self
                .cache
                .lock()
                .map_err(|_| StacyError::Io(std::io::Error::other("Disk cache mutex poisoned")))?;
            cache.drain_coalesced()
        };
        self.flush_segments(segments)?;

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
        let len_off = libc::off_t::try_from(len).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Preallocate length overflow",
            )
        })?;
        let mut store = libc::fstore_t {
            fst_flags: libc::F_ALLOCATECONTIG,
            fst_posmode: libc::F_PEOFPOSMODE,
            fst_offset: 0,
            fst_length: len_off,
            fst_bytesalloc: 0,
        };
        if let Err(err) = nix::fcntl::fcntl(&*file, nix::fcntl::FcntlArg::F_PREALLOCATE(&mut store))
        {
            if err == nix::errno::Errno::ENOSPC {
                return Err(err.into());
            }
            store.fst_flags = libc::F_ALLOCATEALL;
            if let Err(err2) =
                nix::fcntl::fcntl(&*file, nix::fcntl::FcntlArg::F_PREALLOCATE(&mut store))
                && err2 == nix::errno::Errno::ENOSPC
            {
                return Err(err2.into());
            }
        }
    }
    file.set_len(len)
}

#[cfg(target_os = "linux")]
fn platform_preallocate(file: &mut File, len: u64) -> std::io::Result<()> {
    if len > 0 {
        let len_off = libc::off_t::try_from(len).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Preallocate length overflow",
            )
        })?;
        if let Err(err) =
            nix::fcntl::fallocate(&*file, nix::fcntl::FallocateFlags::empty(), 0, len_off)
            && err == nix::errno::Errno::ENOSPC
        {
            return Err(err.into());
        }
    }
    file.set_len(len)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn platform_preallocate(file: &mut File, len: u64) -> std::io::Result<()> {
    file.set_len(len)
}

fn write_direct_with_pool(
    files: &[MappedFile],
    pool: &mut HandlePool,
    global_offset: u64,
    data: &[u8],
) -> Result<()> {
    let mut remaining = data;
    let mut cur_offset = global_offset;

    for (idx, f) in files.iter().enumerate() {
        if f.length == 0 {
            continue;
        }
        let f_end = f.offset.saturating_add(f.length);
        let write_end = cur_offset.saturating_add(remaining.len() as u64);
        if cur_offset >= f_end || write_end <= f.offset {
            continue;
        }
        let local_off = cur_offset.saturating_sub(f.offset);
        let writable = ((f.length - local_off) as usize).min(remaining.len());
        let slice = &remaining[..writable];
        let file = pool.get_or_open(idx, &f.full_path)?;
        platform_write_all_at(file, slice, local_off)?;
        remaining = &remaining[writable..];
        cur_offset = cur_offset.saturating_add(writable as u64);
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

fn read_direct_with_pool(
    files: &[MappedFile],
    pool: &mut HandlePool,
    global_offset: u64,
    out: &mut [u8],
) -> Result<()> {
    let len = out.len();
    let mut out_pos = 0usize;
    let mut cur_offset = global_offset;

    for (idx, f) in files.iter().enumerate() {
        if f.length == 0 {
            continue;
        }
        let f_end = f.offset.saturating_add(f.length);
        let read_end = cur_offset.saturating_add((len - out_pos) as u64);
        if cur_offset >= f_end || read_end <= f.offset {
            continue;
        }
        let local_off = cur_offset.saturating_sub(f.offset);
        let readable = ((f.length - local_off) as usize).min(len - out_pos);
        let file = pool.get_or_open(idx, &f.full_path)?;
        platform_read_exact_at(file, &mut out[out_pos..out_pos + readable], local_off)?;
        out_pos += readable;
        cur_offset = cur_offset.saturating_add(readable as u64);
        if out_pos == len {
            break;
        }
    }

    if out_pos != len {
        return Err(StacyError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "Read exceeded mapped file spans",
        )));
    }
    Ok(())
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
