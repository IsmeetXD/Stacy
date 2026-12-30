# stacy

A fast, memory-safe, multi-protocol command-line download utility and JSON-RPC 2.0 daemon written in Rust.

Inspired by `aria2`, `stacy` unifies **HTTP(S)**, **FTP/FTPS**, **SFTP**, **BitTorrent**, and **Metalink** behind a single chunk/piece-oriented transfer engine with segmented downloading, checksum verification, reliable `.stacy` resume control files, and `aria2`-compatible JSON-RPC daemon support.

---

## Key Highlights

- **Cross-Platform & Multi-Architecture:** First-class prebuilt binaries, containers, and native packages for **macOS** (Apple Silicon & Intel), **Linux** (`x86_64` / AMD64 & `aarch64` / ARM64 across Debian, Ubuntu, Fedora, RHEL, openSUSE, Arch, and Alpine/musl), **FreeBSD** (`x86_64` / `amd64`), **Windows** (`x64` & `ARM64`), and **Docker** (`linux/amd64` & `linux/arm64`).
- **100% Safe Rust Core & Parsers:** Enforces `#![forbid(unsafe_code)]` across `stacy-core`, `stacy-cli`, and all protocol crates (`stacy-http`, `stacy-ftp`, `stacy-sftp`, `stacy-bt`, `stacy-metalink`, `stacy-rpc`).
- **Unified Piece & Storage Engine:** Coordinates concurrent workers across protocols into a shared `PieceStore` bitmap with atomic `<target>.stacy` resume state, OS-native preallocation (`F_PREALLOCATE` / `fallocate` / NTFS allocation), bounded file descriptor pooling, and an optional in-memory write-coalescing cache (`--disk-cache`).
- **Multi-Source & Hybrid Swarming:** Supports multi-mirror HTTP failover, Metalink chunk verification with automatic mirror failover, BEP-19 Web-Seeding, and hybrid HTTP/FTP + BitTorrent transfers (`-T`).
- **`aria2`-Compatible JSON-RPC 2.0 Daemon:** Exposes HTTP `POST /jsonrpc` and WebSocket `GET /jsonrpc` with token/bearer auth (`--rpc-secret`), CORS (`--rpc-allow-origin-all`), `system.multicall`, dynamic `changeOption` throttling, and live WebSocket event notifications.
- **Secure by Default:** Rejects path traversal in torrent file lists, Metalink filenames, and `Content-Disposition` headers; verifies TLS certificates and SSH `known_hosts` by default; enforces BEP-27 private torrent rules (`private = 1`); and binds RPC to `127.0.0.1` unless `--rpc-listen-all` is specified.

---

## How `stacy` Compares to `aria2c`

`stacy` preserves familiar `aria2c` CLI flags (`-x`, `-s`, `-j`, `-c`, `-d`, `-o`, `-i`, `-S`, `--select-file`, `--index-out`, `-T`), `.stacy` resume control files, and `aria2.*` / `stacy.*` JSON-RPC 2.0 daemon compatibility (for frontends like **AriaNg** and **`aria2p`**), while adding:

- **Memory-Safe Rust (`#![forbid(unsafe_code)]`):** Built with `tokio` async I/O and `rustls` TLS across `stacy-core`, `stacy-cli`, and all protocol crates.
- **Native SFTP (`sftp://`):** Built-in SSH/SFTP support with key auth (`--ssh-key`, `id_ed25519`, `id_ecdsa`, `id_rsa`), `ssh-agent` (Unix & Windows OpenSSH pipe / Pageant), `.netrc` credential lookup, and strict `known_hosts` verification by default.
- **Validated TOML Config (`stacy.toml`):** Strictly typed, unknown-key-checked TOML configuration (with `SIGHUP` hot-reload in daemon mode) instead of `aria2.conf` files.
- **Modern CLI & Container Ergonomics:** Built-in `--json` summary output, shell completion & man-page generation (`--generate-completions` for `bash`, `zsh`, `fish`, `powershell`; `--generate-man`), and a `--healthcheck` probe targeting `/healthz`.

---

## Supported Platforms & Architectures

`stacy` builds and ships native release artifacts for every major desktop and server platform:

| Operating System | Architectures | Distribution / Package Formats |
| :--- | :--- | :--- |
| **macOS** | Apple Silicon (`arm64` / `aarch64`) & Intel (`x86_64`) | One-line `install.sh`, `.tar.gz` binaries, Homebrew formula ([`stacy.rb`](packaging/homebrew/stacy.rb)) |
| **Linux — Debian / Ubuntu** | `amd64` (`x86_64`) & `arm64` (`aarch64`) | Native `.deb` packages (static `musl` binary + man page + completions), `install.sh` |
| **Linux — Fedora / RHEL / Rocky / Alma / openSUSE** | `x86_64` (AMD64) & `aarch64` (ARM64) | Native `.rpm` packages (static `musl` binary + man page + completions), `install.sh` |
| **Linux — Arch / Manjaro / EndeavourOS** | `x86_64` & `aarch64` | Arch [`PKGBUILD`](packaging/arch/PKGBUILD) (`makepkg -si`), `install.sh` |
| **Linux — Alpine & Any Distro** | `x86_64` & `aarch64` | Zero-dependency static `unknown-linux-musl` & `unknown-linux-gnu` `.tar.gz` archives |
| **FreeBSD** | `amd64` (`x86_64`) & `arm64` | `install.sh`, `.tar.gz` binary (`x86_64-unknown-freebsd`), or `pkg` + `cargo install` |
| **Windows** | `x64` (Intel/AMD `x86_64`) & `ARM64` (`aarch64`) | Native `.zip` binaries (`stacy.exe`), PowerShell completions, `_netrc` & `%APPDATA%` support |
| **Docker / Containers** | `linux/amd64` & `linux/arm64` | Distroless non-root GHCR images (`ghcr.io/ismeetxd/stacy`), `Dockerfile`, `docker-compose.yml` |

---

## Demo

### Segmented Download Progress & Summary
![stacy segmented download demo](docs/screenshots/download-demo.png)

### CLI Help (`stacy -h`) & Build Capabilities (`stacy --version`)
![stacy version demo](docs/screenshots/version-demo.png)
![stacy help demo](docs/screenshots/help-demo.png)

---

## Protocol Support

| Protocol | Capabilities |
| :--- | :--- |
| **HTTP / HTTPS** | Segmented `Range` downloads (`-s`, `-x`, `-k`), `HEAD` / `GET 0-0` probe, multi-mirror failover, redirects, `Content-Disposition` filename sanitization, `gzip`/`deflate`/`brotli`, `rustls` TLS, custom CA (`--ca-certificate`) & client PEM identity (`--certificate`), Basic/Bearer auth, `.netrc`, Netscape cookie load/save, HTTP/SOCKS5 proxy (`--all-proxy`), RFC 3230 `Digest` verification, and RFC 6249 `Link: rel=duplicate` mirrors. |
| **FTP / FTPS** | Passive (`PASV`/`EPSV`) default and active mode (`--ftp-active`), `SIZE` & `MDTM`, segmented multi-connection transfers (`-s`, `-x`) with `.stacy` resume, `REST` offset resume, explicit TLS (`AUTH TLS`), implicit FTPS (`--ftps-implicit` / port `990`), and `.netrc` / `_netrc` / URI credentials. |
| **SFTP** | SSH transport via `russh` + `russh-sftp` with explicit key (`--ssh-key`), `~/.ssh/id_ed25519` / `id_ecdsa` / `id_rsa`, `STACY_SSH_PASSPHRASE`, `ssh-agent` (Unix & Windows OpenSSH pipe / Pageant), `.netrc` / `_netrc` (even with `sftp://user@host`), and password auth; strict `~/.ssh/known_hosts` (and `/etc/ssh/ssh_known_hosts` on Unix) verification (`--no-ssh-strict-host-key` to disable); concurrent chunked pipelined transfers over multiplexed SFTP channels with `MaxSessions` fallback, `.stacy` resume, and unsized streaming fallback. |
| **BitTorrent** | Local `.torrent`, remote `.torrent` URLs (`--follow-torrent`), Magnet URIs with BEP-9/10 `ut_metadata`, HTTP(S) & UDP trackers (BEP-15) with multi-tracker tiers, IPv4 & IPv6 Mainline DHT (BEP-5/32) with persisted routing cache, PEX (`ut_pex`), Local Peer Discovery (`--disable-lpd`), BEP-6 Fast Extension, RC4 Message Stream Encryption (`--bt-encryption`), rarest-first & endgame piece selection, optimistic unchoking, BEP-19 Web-Seeding, hybrid `-T`, selective downloads (`-S`, `--select-file`, `--index-out`), seeding limits (`--seed-time`, `--seed-ratio`, `--bt-seed-unverified`), and strict BEP-27 private torrent isolation. |
| **Metalink** | Metalink v4 (RFC 5854), v3.0, and Metalink/HTTP (RFC 6249); mirror ranking by location (`--metalink-location`), protocol (`--metalink-preferred-protocol`), OS (`--metalink-os`), language (`--metalink-language`), and priority; per-chunk & whole-file checksum validation (`sha-512`, `sha-256`, `sha-1`, `md5`) with automatic mirror failover; and `metalink:metaurl` BitTorrent fallback. |

---

## Installation

### One-Line Installer (macOS Apple Silicon/Intel & All Linux Distros)

```sh
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/IsmeetXD/Stacy/main/install.sh)"
```

`install.sh` automatically detects your OS and CPU architecture (`aarch64-apple-darwin`, `x86_64-apple-darwin`, `unknown-linux-gnu` for glibc 2.35+, or static `unknown-linux-musl` for Alpine and older Linux distributions), verifies the SHA-256 checksum against `SHA256SUMS.txt`, clears macOS quarantine attributes if present, and installs `stacy` into `/opt/homebrew/bin`, `/usr/local/bin`, or `~/.local/bin`. Set `STACY_LIBC=musl` (or pass `--dir` / `--version`) to customize the installation.

### macOS (Apple Silicon & Intel)

- **Quick Install:** Run the one-line installer above (supports both `arm64` M-series and `x86_64` Intel Macs).
- **Homebrew:**

```sh
brew install --build-from-source packaging/homebrew/stacy.rb
```

### Linux Distributions (`.deb`, `.rpm`, Arch, Alpine)

- **Debian / Ubuntu / Linux Mint / Pop!_OS (`.deb`, `amd64` & `arm64`):**

```sh
# Replace VERSION and ARCH (amd64 or arm64) from GitHub Releases
curl -fsSLO "https://github.com/IsmeetXD/Stacy/releases/latest/download/stacy_0.0.6_amd64.deb"
sudo apt install ./stacy_0.0.6_amd64.deb
```

- **Fedora / RHEL / Rocky Linux / AlmaLinux / openSUSE (`.rpm`, `x86_64` & `aarch64`):**

```sh
# Replace VERSION and ARCH (x86_64 or aarch64) from GitHub Releases
curl -fsSLO "https://github.com/IsmeetXD/Stacy/releases/latest/download/stacy-0.0.6-1.x86_64.rpm"
sudo dnf install ./stacy-0.0.6-1.x86_64.rpm
```

- **Arch Linux (`x86_64` & `aarch64`):**

```sh
cd packaging/arch && makepkg -si
```

- **Alpine / Container / Older Linux:** Use `install.sh` (automatically picks the static `musl` binary) or download `stacy-x86_64-unknown-linux-musl.tar.gz` / `stacy-aarch64-unknown-linux-musl.tar.gz` from [GitHub Releases](https://github.com/IsmeetXD/Stacy/releases).

### FreeBSD (`amd64` & `arm64`)

- **Prebuilt Binary (`amd64`):** Run `install.sh` (`curl -fsSL https://raw.githubusercontent.com/IsmeetXD/Stacy/main/install.sh | bash`) or download `stacy-x86_64-unknown-freebsd.tar.gz` from [GitHub Releases](https://github.com/IsmeetXD/Stacy/releases).
- **Build via `pkg` + Cargo:**

```sh
sudo pkg install -y rust cmake perl5 pkgconf
cargo install --git https://github.com/IsmeetXD/Stacy stacy-cli
```

### Windows (`x64` Intel/AMD & `ARM64`)

Download `stacy-x86_64-pc-windows-msvc.zip` (64-bit Intel/AMD) or `stacy-aarch64-pc-windows-msvc.zip` (Windows on ARM) from [GitHub Releases](https://github.com/IsmeetXD/Stacy/releases), extract `stacy.exe`, and place it in a directory on your `PATH`.

```powershell
# Optional: generate PowerShell tab-completions
stacy --generate-completions powershell | Out-File -Append $PROFILE
```

### Build & Install from Source

**Prerequisites:**
- Rust toolchain (Edition 2024, installed via [rustup.rs](https://rustup.rs/))
- `cmake` and a standard C compiler toolchain (required by `aws-lc-sys` for `rustls`)

```sh
# Build the release binary (outputs to target/release/stacy)
cargo build --release

# Option A: Install to ~/.cargo/bin
cargo install --path crates/stacy-cli

# Option B: Symlink into Homebrew's bin on Apple Silicon macOS
ln -sf "$(pwd)/target/release/stacy" /opt/homebrew/bin/stacy
```

Verify installation:

```sh
stacy --version
```

---

## Usage Examples

### HTTP(S), Checksums & Resume

```sh
# Segmented 8-connection download with automatic resume (.stacy state file)
stacy -x 8 -s 8 -c "https://example.com/archive.tar.zst"

# Download to a custom directory/filename with SHA-256 verification and 4 MiB write cache
stacy -d ~/Downloads -o distro.iso --disk-cache=4M \
  --checksum="sha-256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" \
  "https://example.com/distro.iso"

# Machine-readable JSON summary output (ideal for CI/CD)
stacy --json -q "https://example.com/artifact.tar.gz"
```

### Batch Downloads & Mirrors

```sh
# Read targets from a file (one URL per line, or tab-separated mirror URLs on the same line)
stacy -j 4 -x 4 -i urls.txt

# Or pipe targets via stdin
cat urls.txt | stacy -i -
```

### BitTorrent & Magnet URIs

```sh
# Download a .torrent file or Magnet URI and stop seeding immediately on completion
stacy --seed-time=0 path/to/file.torrent
stacy --seed-time=0 "magnet:?xt=urn:btih:248D0A1CD08284299DE78D5C1ED359BB46717D8C&dn=aria2"

# Inspect files inside a .torrent or .meta4 before downloading
stacy -S path/to/multi.torrent

# Download only file indices 1-3 and remap index 2's output path
stacy --select-file=1-3 --index-out="2=isos/custom.iso" path/to/multi.torrent

# Hybrid HTTP mirror + BitTorrent swarm
stacy -T path/to/file.torrent "https://mirror.example.com/file.iso"
```

### FTP / FTPS, SFTP & Metalink

```sh
# FTP / FTPS (uses ~/.netrc automatically if credentials are omitted from the URI)
stacy "ftp://user:pass@ftp.example.com/pub/release.tar.gz"
stacy "ftps://ftp.example.com/pub/release.tar.gz"

# SFTP with SSH key or ssh-agent (strict ~/.ssh/known_hosts enabled by default)
stacy -s 4 --ssh-key=~/.ssh/id_ed25519 "sftp://deploy@files.example.com/releases/app.tar.gz"

# Metalink with preferred country and protocol
stacy --metalink-location=us,de --metalink-preferred-protocol=https release.meta4
```

### Shell Completions & Man Page

```sh
# Generate shell completions (bash, zsh, fish, powershell)
stacy --generate-completions zsh > _stacy

# Generate troff man page
stacy --generate-man > stacy.1
```

---

## Configuration (`stacy.toml`)

By default, `stacy` loads settings from `$XDG_CONFIG_HOME/stacy/stacy.toml` (when absolute and non-empty) or `~/.config/stacy/stacy.toml` on macOS/Linux, and `%APPDATA%\stacy\stacy.toml` (or `~/.config/stacy/stacy.toml`) on Windows. Override with `--conf-path` (must exist and be readable) or skip with `--no-conf`. Unknown keys and invalid options are rejected at parse time, and CLI flags always take precedence over config file values. In daemon mode (`--enable-rpc`) on Unix, sending `SIGHUP` reloads `stacy.toml` asynchronously without restarting active jobs (and warns if non-hot-reloadable RPC bind/auth settings changed).

```toml
dir = "/Users/alice/Downloads"
split = 8
max_connection_per_server = 8
min_split_size = "1M"
max_concurrent_downloads = 5
max_download_limit = "0"
max_upload_limit = "500K"
disk_cache = "4M"
max_open_files = 100
check_certificate = true
enable_dht = true
bt_enable_lpd = true
bt_encryption = "auto" # "auto" | "require" | "disable"
seed_time = 0
bt_seed_unverified = false
follow_torrent = "true" # "true" | "mem" | "false"
rpc_listen_port = 6800
rpc_secret = "change-me"
rpc_allow_origin_all = false
```

---

## JSON-RPC 2.0 Daemon Mode

Start the embedded HTTP + WebSocket JSON-RPC server (binds to `127.0.0.1:6800` by default):

```sh
stacy --enable-rpc --rpc-listen-port=6800 --rpc-secret=mysecret --rpc-allow-origin-all
```

### Supported RPC Methods
Both `stacy.*` and `aria2.*` method prefixes are supported (`aria2.*` formats responses using `aria2` stringified counters and structured `files` objects for drop-in frontend compatibility with tools such as **AriaNg** and **`aria2p`**):

- **Queueing:** `addUri`, `addTorrent`, `addMetalink`
- **Control:** `pause`, `forcePause`, `unpause`, `remove`, `forceRemove`, `pauseAll`, `forcePauseAll`, `unpauseAll`, `shutdown`, `forceShutdown`
- **Inspection & Results:** `tellStatus`, `tellActive`, `tellWaiting`, `tellStopped`, `getFiles`, `getGlobalStat`, `getOption`, `getGlobalOption`, `getVersion`, `getSessionInfo`, `removeDownloadResult`, `purgeDownloadResult`
- **Runtime Config & Batching:** `changeOption`, `changeGlobalOption`, `system.multicall`, and JSON-RPC 2.0 array batches
- **WebSocket Events (`GET /jsonrpc`):** `stacy.onDownloadStart`, `stacy.onDownloadComplete`, `stacy.onBtDownloadComplete`, `stacy.onDownloadPause`, `stacy.onDownloadError`

Example HTTP RPC call:

```sh
curl -s http://127.0.0.1:6800/jsonrpc \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"stacy.addUri","params":["token:mysecret",["https://example.com/file.iso"]]}'
```

> **Security note:** Always pass `--rpc-secret` when combining `--enable-rpc` with `--rpc-listen-all`, since an unauthenticated RPC endpoint exposed on `0.0.0.0` allows remote clients to queue downloads and set output directories.

---

## Docker & Container Deployment

Multi-architecture (`linux/amd64` and `linux/arm64`) distroless non-root images are published to GitHub Container Registry (`ghcr.io/ismeetxd/stacy`), built from static `musl` binaries with `ca-certificates` included for `rustls`.

### One-Off CLI Download

```sh
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/downloads" \
  ghcr.io/ismeetxd/stacy:latest -x 8 -s 8 "https://example.com/archive.tar.zst"
```

### Daemon Mode with Docker Compose

Run `stacy` as a hardened, non-root JSON-RPC 2.0 daemon using the included [`docker-compose.yml`](docker-compose.yml):

```sh
mkdir -p downloads config cache
STACY_RPC_SECRET="change-me" docker compose up -d
```

- **Healthcheck (`GET /healthz` & `--healthcheck`):** Built-in distroless-native health probe (`stacy --healthcheck`) checks `127.0.0.1:6800/healthz` with no shell or `curl` required.
- **Hot Config Reload:** Reload `/config/stacy.toml` without restarting active transfers via `docker kill -s HUP stacy`.
- **Graceful Shutdown:** Uses exec-form `ENTRYPOINT` and `STOPSIGNAL SIGTERM` so `docker stop` flushes `--disk-cache` and saves `.stacy` resume files cleanly.
- **SFTP Inside Containers:** Mount `~/.ssh/known_hosts` and keys read-only into `/home/nonroot/.ssh` when transferring over SFTP.

---

## Architecture

`stacy` is structured as a modular Cargo workspace:

| Crate | Responsibility |
| :--- | :--- |
| [`stacy-cli`](crates/stacy-cli) | `clap` CLI entrypoint, `stacy.toml` loader, `indicatif` TTY UI, signal handling, completions & man page generation |
| [`stacy-core`](crates/stacy-core) | `JobManager`, `PieceStore`, `DiskBackend` (FD pool, `Prealloc`, `WriteCache`), `.stacy` state, `RateLimiter`, checksums, `.netrc`, path sanitization |
| [`stacy-http`](crates/stacy-http) | Segmented HTTP(S) client, `HEAD`/`Range` probing, multi-mirror failover, cookies, proxies, `Digest` & `Link` parsing |
| [`stacy-ftp`](crates/stacy-ftp) | FTP/FTPS passive & active transfers, `SIZE`/`MDTM`, `REST` resume, explicit & implicit TLS |
| [`stacy-sftp`](crates/stacy-sftp) | SSH/SFTP client with key/`ssh-agent`/password auth, `known_hosts`, and multiplexed multi-channel chunk transfers |
| [`stacy-bt`](crates/stacy-bt) | Bencode parser, HTTP/UDP trackers, IPv4/IPv6 DHT, LPD, PEX, `ut_metadata`, MSE/PSE RC4 encryption, BEP-6/19/27, seeding |
| [`stacy-metalink`](crates/stacy-metalink) | Metalink v3/v4 XML parser, mirror ranking, per-piece verification & failover, `metaurl` fallback |
| [`stacy-rpc`](crates/stacy-rpc) | `axum` HTTP + WebSocket JSON-RPC 2.0 server with `aria2.*` / `stacy.*` parity and CORS support |

---

### Verifying Release & Container Signatures (Sigstore Cosign)

All release archives, packages, `SHA256SUMS.txt`, and GHCR container images are signed via keyless OIDC **Sigstore Cosign** in GitHub Actions:

```sh
# Verify a release archive or SHA256SUMS.txt bundle
cosign verify-blob \
  --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-identity-regexp "^https://github\.com/IsmeetXD/Stacy/" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  SHA256SUMS.txt

# Verify the multi-arch container image
cosign verify \
  --certificate-identity-regexp "^https://github\.com/IsmeetXD/Stacy/" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  ghcr.io/ismeetxd/stacy:latest
```

---

## Development, Testing, Fuzzing & Benchmarks

```sh
# Format & lint checks
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# Run the full unit and integration test suite across all crates
cargo test --workspace

# Build an optimized release binary
cargo build --release

# Run the core engine throughput benchmark (DiskBackend uncached vs. 4 MiB cache, SHA-256, PieceStore)
cargo run --release -p stacy-core --example bench_engine

# Run continuous fuzzing on untrusted parsers (requires nightly + cargo-fuzz)
cargo +nightly fuzz run fuzz_bencode -- -max_total_time=30
```

---

## Security & License

- **Security Policy:** See [SECURITY.md](SECURITY.md) for security guarantees and private vulnerability reporting.
- **License:** Dual-licensed under **[MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE)**. See [Cargo.toml](Cargo.toml) for workspace metadata.
