use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=TARGET");
    println!("cargo:rerun-if-env-changed=PROFILE");
    println!("cargo:rerun-if-env-changed=RUSTC");

    let git_head = Path::new("../../.git/HEAD");
    if git_head.exists() {
        println!("cargo:rerun-if-changed=../../.git/HEAD");
        if let Ok(head_contents) = fs::read_to_string(git_head)
            && let Some(ref_path) = head_contents.trim().strip_prefix("ref: ")
        {
            let full_ref = Path::new("../../.git").join(ref_path);
            if full_ref.exists() {
                println!("cargo:rerun-if-changed={}", full_ref.display());
            }
        }
    }

    let pkg_version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".to_string());
    let target = env::var("TARGET").unwrap_or_else(|_| "unknown-target".to_string());
    let profile = env::var("PROFILE").unwrap_or_else(|_| "unknown".to_string());

    let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let rustc_version = Command::new(rustc)
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "rustc (unknown)".to_string());

    let git_rev = Command::new("git")
        .args(["rev-parse", "--short=8", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut long_version = format!("{pkg_version} ({target}, {profile} build)\n");
    if let Some(rev) = git_rev {
        long_version.push_str(&format!("commit:     {rev}\n"));
    }
    long_version.push_str(&format!(
        "compiler:   {rustc_version}\n\
         protocols:  HTTP/1.1, HTTP/2, HTTPS, FTP, FTPS, SFTP, BitTorrent, Metalink (v3/v4/HTTP)\n\
         security:   rustls (aws-lc-rs), SSH known_hosts, BEP-27 private torrents, #![forbid(unsafe_code)] core\n\
         checksums:  SHA-512, SHA-256, SHA-1, MD5\n\
         storage:    .stacy resume bitmap, OS preallocation, write-coalescing cache\n\
         daemon:     JSON-RPC 2.0 over HTTP/WebSocket (stacy.* & aria2.* compatible)\n\
         license:    MIT OR Apache-2.0\n\
         homepage:   https://github.com/IsmeetXD/Stacy"
    ));

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR not set"));
    let generated = format!("pub const LONG_VERSION: &str = {long_version:?};\n");
    fs::write(out_dir.join("version_info.rs"), generated).expect("failed to write version_info.rs");
}
