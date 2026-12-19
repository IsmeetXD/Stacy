use std::path::{Component, Path, PathBuf};

use crate::error::{Result, StacyError};

/// Rejects path traversal (`..`), rooted paths, drive prefixes, backslashes, and control bytes.
pub fn sanitize_relative_path(raw: &str) -> Result<PathBuf> {
    if raw.is_empty() || raw.chars().any(char::is_control) {
        return Err(StacyError::InvalidPath(raw.to_string()));
    }
    let normalized = raw.replace('\\', "/");
    let candidate = Path::new(&normalized);
    if candidate.is_absolute() {
        return Err(StacyError::InvalidPath(raw.to_string()));
    }

    let mut clean = PathBuf::new();
    for comp in candidate.components() {
        match comp {
            Component::Normal(part) => {
                let s = part.to_string_lossy();
                if s.is_empty() || s == "." || s == ".." {
                    return Err(StacyError::InvalidPath(raw.to_string()));
                }
                // Reject Windows-style drive prefixes such as `C:`
                if s.len() >= 2 && s.as_bytes()[1] == b':' {
                    return Err(StacyError::InvalidPath(raw.to_string()));
                }
                clean.push(part);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(StacyError::InvalidPath(raw.to_string()));
            }
        }
    }

    if clean.as_os_str().is_empty() {
        return Err(StacyError::InvalidPath(raw.to_string()));
    }
    Ok(clean)
}

/// Validates a single strict path segment (e.g. from BitTorrent `info.name` or `files[*].path`).
/// Rejects slashes, backslashes, `.`, `..`, drive prefixes, and control characters instead of stripping.
pub fn sanitize_path_segment(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains(['/', '\\'])
        || raw.chars().any(char::is_control)
        || (trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':')
    {
        return Err(StacyError::InvalidPath(raw.to_string()));
    }
    Ok(trimmed.to_string())
}

/// Sanitizes a single filename component (for `Content-Disposition` or URL path basename).
pub fn sanitize_filename(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(StacyError::InvalidPath(raw.to_string()));
    }
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed).trim();
    if base.is_empty()
        || base == "."
        || base == ".."
        || (base.len() >= 2 && base.as_bytes()[1] == b':')
    {
        return Err(StacyError::InvalidPath(raw.to_string()));
    }
    Ok(base.to_string())
}

pub fn resolve_safe_path(base_dir: &Path, relative: &str) -> Result<PathBuf> {
    let rel = sanitize_relative_path(relative)?;
    Ok(base_dir.join(rel))
}

pub fn filename_from_url(url: &url::Url) -> String {
    if let Some(mut segments) = url.path_segments()
        && let Some(last) = segments.next_back()
        && !last.is_empty()
    {
        let decoded = percent_decode(last);
        if let Ok(clean) = sanitize_filename(&decoded) {
            return clean;
        }
    }
    "index.html".to_string()
}

pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_string())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}
