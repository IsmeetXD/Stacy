# Security Policy

## Supported Versions

Security fixes are applied to the latest release on the `main` branch.

| Version | Supported |
| :--- | :--- |
| `0.0.x` (latest) | Yes |
| `< 0.0.1` | No |

## Security Architecture

`stacy` is designed with safe defaults across its transfer and daemon layers:

- **Safe Rust Core & Protocol Crates:** `#![forbid(unsafe_code)]` is enforced across `stacy-core`, `stacy-http`, `stacy-ftp`, `stacy-sftp`, `stacy-bt`, `stacy-metalink`, and `stacy-rpc`.
- **Path Traversal Prevention:** Filenames and relative paths from `Content-Disposition` headers, `.torrent` file trees, and Metalink manifests are sanitized before touching disk.
- **TLS & SSH Verification:** HTTPS/FTPS certificates (`rustls`) and SSH `~/.ssh/known_hosts` host keys are verified by default unless explicitly disabled (`--insecure` / `--no-ssh-strict-host-key`).
- **Private Torrents (BEP-27):** Torrents marked `private = 1` isolate peer discovery strictly to trackers (DHT, PEX, and LPD are disabled).
- **RPC Daemon Isolation:** `--enable-rpc` binds to `127.0.0.1` by default; always pair `--rpc-listen-all` with `--rpc-secret`.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories:

- https://github.com/IsmeetXD/Stacy/security/advisories/new

Please include:
1. A clear description of the vulnerability and potential impact.
2. Steps or a minimal proof of concept to reproduce the issue.
3. Affected `stacy` version (`stacy --version`), OS, and configuration flags if relevant.

You can expect an initial acknowledgment within 72 hours and coordinated disclosure once a fix and release checksums are prepared.
