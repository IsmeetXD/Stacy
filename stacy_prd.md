# Product Requirements Document (PRD): `stacy`

**Product Name:** `stacy`  
**Language:** Rust  
**Category:** Command-Line Download Utility & Background Transfer Daemon  
**Status:** Draft v1.0

---

## 1. Overview & Vision

`stacy` is a high-speed, memory-safe, cross-platform command-line download utility and optional background RPC daemon written in Rust. Inspired by `aria2`, it unifies **HTTP(S)**, **FTP**, **SFTP**, **BitTorrent**, and **Metalink** under a single chunk/piece-oriented transfer engine—allowing segmented downloads, automatic checksum verification, reliable resume support, and hybrid multi-protocol swarming (e.g., downloading from HTTP mirrors and BitTorrent peers into the same file simultaneously).

### Why Rust?
- **Memory safety for untrusted inputs:** Network framing, HTTP headers, bencoded `.torrent` files, Metalink XML, and peer-to-peer wire messages are parsed without buffer overflows or use-after-free bugs.
- **High-concurrency async I/O:** `tokio` provides lightweight task scheduling across thousands of sockets without OS-thread-per-connection overhead.
- **Single static binary distribution:** Easy installation across macOS, Linux, and Windows with minimal runtime dependencies.

---

## 2. Goals & Non-Goals

### Goals
- Support **HTTP(S)**, **FTP**, **SFTP**, **BitTorrent** (including Magnet URIs), and **Metalink** in one CLI (`stacy`).
- Maximize bandwidth via **segmented downloading** and **multi-source / hybrid transfers**.
- Guarantee data integrity with **piece/chunk checksum verification** and **resumable transfers** via a `.stacy` state file.
- Provide a clean, scriptable **CLI** plus a **JSON-RPC (HTTP/WebSocket) daemon mode** for automation and third-party frontends.
- Enforce strict path safety, TLS verification, and private-torrent rules by default.

### Non-Goals (v1.0)
- Built-in desktop GUI or web UI (third-party UIs can connect via JSON-RPC).
- Browser extension integration.
- Built-in media streaming/transcoding player.
- Non-BitTorrent P2P protocols (e.g., eDonkey/DC++).

---

## 3. Target Users & Key Use Cases

1. **CLI Power Users:** Fast downloads of large ISOs, datasets, and archives with segmented HTTP(S) or `.torrent`/Magnet links and clear terminal progress.
2. **Developers & CI/CD Pipelines:** Reliable scripted downloads over HTTPS/SFTP/FTP with retries, checksum validation, `.netrc` credentials, and deterministic exit codes.
3. **Homelab / Headless Server Operators:** Running `stacy --enable-rpc` as a lightweight daemon to queue, throttle, pause/resume, and seed transfers remotely.

---

## 4. Functional Requirements

### 4.1 Core Engine & Storage
- **Unified Piece/Chunk Store (`PieceStore`):**
  - Track download progress as fixed-size chunks/pieces in an in-memory bitmap persisted periodically to a `<target>.stacy` control file.
  - Support simultaneous writes from heterogeneous protocol workers (e.g., HTTP range worker + BitTorrent peer worker) to the same target file.
- **Disk I/O & Allocation:**
  - Support `none`, `prealloc` (OS-level `fallocate` / `F_PREALLOCATE` where available), and `trunc` allocation strategies.
  - Bounded open file descriptors (`--max-open-files`) for large multi-file torrents.
  - Optional in-memory write buffer/disk cache (`--disk-cache`) to coalesce small 16 KiB BitTorrent blocks before flushing.
- **Speed & Concurrency Controls:**
  - Global and per-job download/upload rate limits (`--max-download-limit`, `--max-upload-limit`).
  - Max concurrent jobs (`-j` / `--max-concurrent-downloads`) and max connections per server (`-x`).
- **Batching & Configuration:**
  - Read multiple URIs/torrents/metalinks from a file (`-i`) or `stdin`.
  - Load defaults from `~/.config/stacy/stacy.toml` with CLI flags overriding config values.

### 4.2 Protocol Support

#### A. HTTP(S)
- HTTP/1.1 and HTTP/2 support with persistent connection pooling.
- Segmented downloading via `HEAD` inspection (`Content-Length`, `Accept-Ranges: bytes`) and `Range: bytes=start-end` requests.
- Redirect handling, `Content-Disposition` filename resolution (with path-traversal sanitization), and automatic `gzip` / `deflate` / `br` decoding.
- TLS certificate verification enabled by default (`rustls` + platform CA store), custom CA bundle (`--ca-certificate`), and optional client certificates.
- Custom headers, Basic/Bearer auth, `.netrc` support, cookie loading/saving, and HTTP/HTTPS/SOCKS5 proxy support (`http_proxy`, `https_proxy`, `all_proxy`, `no_proxy`).

#### B. FTP / FTPS
- Passive (`PASV`/`EPSV`) mode by default; optional active mode.
- `SIZE` and `MDTM` support, segmented/resumed transfers via `REST` offset.
- Username/password auth (CLI, URI, or `.netrc`) and optional explicit/implicit TLS (`FTPS`).

#### C. SFTP
- SSH transport with public-key authentication, `ssh-agent` integration, and password auth.
- Host-key verification against `~/.ssh/known_hosts` (strict by default, configurable policy).
- Offset-based reads for resume and segmented downloading over multiplexed SFTP channels.

#### D. BitTorrent
- **Inputs:** Local `.torrent` files, remote `.torrent` URLs (`--follow-torrent=true|mem|false`), and Magnet URIs (`magnet:?xt=urn:btih:...`).
- **Peer Discovery:**
  - HTTP(S) and UDP trackers (BEP-15), including multi-tracker tiers (BEP-12).
  - Mainline Kademlia DHT for IPv4 & IPv6 (BEP-5, BEP-32) with persisted routing tables.
  - Peer Exchange (PEX / BEP-11) and Local Peer Discovery (LPD).
  - Magnet metadata exchange (BEP-9 / BEP-10).
- **Swarm & Protocol:**
  - Peer Wire Protocol (BEP-3), Fast Extension (BEP-6), Message Stream Encryption (MSE/PSE).
  - Rarest-first and endgame piece selection; optimistic unchoking/choking.
  - SHA-1 piece verification against metainfo `pieces` hashes before committing/advertising `HAVE`.
  - **Private Torrents (BEP-27):** Strictly disable DHT, PEX, and LPD when `private = 1`.
- **Advanced Features:**
  - Selective file downloads (`--show-files` / `-S` and `--select-file=1-4,8`) and custom file/path mapping (`--index-out`).
  - Web-Seeding (BEP-19 GetRight-style) and hybrid HTTP/FTP + BitTorrent downloads.
  - Seeding controls (`--seed-time`, `--seed-ratio`, `--bt-seed-unverified`).

#### E. Metalink
- Support Metalink v4 (RFC 5854), Metalink v3.0, and Metalink/HTTP (`Link: rel=duplicate` + `Digest`, RFC 6249).
- Mirror selection respecting priority, location (`--metalink-location`), protocol, and OS/language preferences.
- Automatic per-chunk and whole-file checksum validation (`sha-512`, `sha-256`, `sha-1`, `md5`).
- Support `metalink:metaurl` for BitTorrent fallback/hybrid downloads.

### 4.3 CLI & Daemon / RPC Interface
- **Ergonomic CLI:**
  - `stacy "https://example.com/file.iso"`
  - `stacy -x 8 -s 8 "https://example.com/large.tar.zst"`
  - `stacy path/to/file.torrent` / `stacy "magnet:?xt=..."`
  - `stacy --select-file=1,3 path/to/multi.torrent`
- **Daemon & RPC Mode:**
  - `--enable-rpc` starts an embedded HTTP + WebSocket JSON-RPC 2.0 server.
  - Token-based authentication (`--rpc-secret`) and configurable bind address/port.
  - Core RPC methods: `addUri`, `addTorrent`, `addMetalink`, `pause`, `unpause`, `remove`, `tellStatus`, `tellActive`, `tellWaiting`, `tellStopped`, `getGlobalStat`, `changeOption`, `shutdown`.
  - Event notifications over WebSocket (`onDownloadStart`, `onDownloadComplete`, `onDownloadError`, `onBtDownloadComplete`).

---

## 5. Non-Functional Requirements

| Category | Requirement |
| :--- | :--- |
| **Memory Safety** | 100% safe Rust in protocol parsers and core engine (`#![forbid(unsafe_code)]` in `stacy-core` and parsers). |
| **Performance** | Capable of saturating >= 1 Gbps links on modern hardware; < 25 MB baseline RSS idle memory in daemon mode. |
| **Security** | Reject path traversal (`..`, absolute paths) in torrent file lists, Metalink names, and `Content-Disposition`; validate TLS certs by default; bind RPC to `127.0.0.1` by default. |
| **Reliability** | Graceful `SIGINT`/`SIGTERM` handling that flushes active buffers and writes `.stacy` resume files before exiting. |
| **Observability** | Rich terminal progress UI (`indicatif`) when attached to a TTY; clean line logs or `--json` events when piped; structured tracing via `tracing`. |
| **Cross-Platform** | Tier-1 support for macOS (Apple Silicon & x86_64), Linux (x86_64 & aarch64), and Windows (x86_64). |

---

## 6. Proposed Rust Architecture

### 6.1 Workspace Layout
Organize `stacy` as a Cargo workspace so protocols remain decoupled and feature-flagable at compile time:

```text
stacy/
├── Cargo.toml                  # Workspace manifest
└── crates/
    ├── stacy-cli/              # Binary entrypoint, clap CLI, config loader, TTY progress UI
    ├── stacy-core/             # Job scheduler, PieceStore, DiskBackend, rate limiter, .stacy state
    ├── stacy-http/             # HTTP(S) client, range segmentation, cookies, proxies
    ├── stacy-ftp/              # FTP/FTPS client & passive/REST handling
    ├── stacy-sftp/             # SFTP client, SSH auth & host-key verification
    ├── stacy-bt/               # Bencode, trackers, DHT, PEX/LPD, peer wire, seeding
    ├── stacy-metalink/         # Metalink v3/v4 XML & Metalink/HTTP parser
    └── stacy-rpc/              # JSON-RPC 2.0 HTTP + WebSocket server
```

### 6.2 High-Level Data Flow

```mermaid
flowchart LR
    CLI["stacy-cli (TTY / Config)"] --> Mgr["DownloadManager (Scheduler)"]
    RPC["stacy-rpc (JSON-RPC / WS)"] --> Mgr
    Mgr --> Job["TransferJob (State + Rate Limiter)"]
    Job --> Store["PieceStore (Chunk Bitmap + SHA Check)"]
    Store <--> Disk["DiskBackend (Prealloc / Cache / .stacy)"]
    Job --> HTTP["stacy-http"]
    Job --> FTP["stacy-ftp"]
    Job --> SFTP["stacy-sftp"]
    Job --> BT["stacy-bt (Trackers / DHT / Peers)"]
    Job --> ML["stacy-metalink"]
    HTTP --> Store
    FTP --> Store
    SFTP --> Store
    BT --> Store
    ML --> Job
```

### 6.3 Candidate Crate Stack
- **Async & Networking:** `tokio`, `tokio-util`, `bytes`
- **CLI & Config:** `clap`, `indicatif`, `serde`, `toml`, `tracing`
- **HTTP(S):** `hyper` / `reqwest`, `rustls`, `webpki-roots`
- **FTP / SFTP:** `suppaftp`, `russh` + `russh-sftp`
- **BitTorrent & Crypto:** `serde_bencode` (or custom zero-copy parser for raw `info` hashing), `sha1`, `sha2`, `md-5`
- **Metalink:** `quick-xml`
- **RPC:** `axum`, `serde_json`

---

## 7. Phased Roadmap

| Milestone | Scope | Exit Criteria |
| :--- | :--- | :--- |
| **M1: Core + HTTP(S)** | Cargo workspace, `PieceStore`, `DiskBackend`, `.stacy` resume format, HTTP(S) segmented download, `clap` CLI & `indicatif` UI. | Can download, interrupt (`Ctrl-C`), and resume multi-GB HTTP(S) files across `N` concurrent ranges with SHA-256 verification. |
| **M2: Metalink, FTP, SFTP** | Metalink v3/v4/HTTP mirror selection & chunk hashing; FTP passive/`REST`; SFTP key/agent auth & resume. | Passes integration tests against local mock HTTP, FTP, and SFTP servers including mirror failover on corrupted chunks. |
| **M3: BitTorrent Core** | Bencode parser, HTTP/UDP trackers, TCP peer wire, piece assembly, SHA-1 verification, multi-file selection, seeding limits. | Can download and seed single- and multi-file `.torrent` swarms interoperably with standard clients (e.g., Transmission / libtorrent). |
| **M4: Magnet, DHT & Hybrid** | Magnet URI parsing, BEP-9/10 metadata fetch, IPv4/IPv6 DHT, PEX, LPD, MSE/PSE, BEP-19 Web-Seeding & HTTP+BT hybrid mode. | Can resolve a Magnet URI purely via DHT and download a file using HTTP mirrors + BT peers simultaneously. |
| **M5: RPC Daemon & Polish** | JSON-RPC 2.0 HTTP/WS server, `--rpc-secret`, config reload, shell completions, man pages, release binaries & benchmarks. | Remote RPC client can queue/pause/monitor jobs; benchmarks and fuzz targets run cleanly in CI. |

---

## 8. Testing & Verification Strategy

- **Unit Tests:** Bencode edge cases, `info_hash` calculation, path-traversal rejection, `.stacy` serialization/recovery, piece-selection logic, Metalink preference sorting.
- **Integration Tests:** Ephemeral local test servers (`wiremock`/custom `hyper` server with flaky connections and byte-range support, local FTP/SFTP test fixtures, and multi-peer local BitTorrent swarm tests).
- **Fuzzing (`cargo-fuzz`):** Fuzz bencode decoding, BitTorrent peer wire frame parsing, Metalink XML parsing, and `Content-Disposition` parsing.
- **Benchmarks (`criterion`):** Measure throughput, disk-cache hit rate, and memory footprint under high connection counts.

---

## 9. Open Questions & Decisions Needed

1. **CLI Compatibility vs. Ergonomics:** Should `stacy` mirror `aria2c` flag names closely for drop-in migration, or adopt cleaner Rust-CLI conventions (with optional compatibility aliases)?
2. **BitTorrent v2 (BEP-52):** Should v1.0 target BitTorrent v1 (SHA-1) only and add BEP-52 (SHA-256 / hybrid torrents) in v1.1, or design `PieceStore` hashes to be algorithm-agnostic from day one?
3. **TLS Stack:** Use pure-Rust `rustls` everywhere for static cross-compilation, or offer an optional `native-tls` Cargo feature for enterprise OS certificate policies?
4. **Embeddable Library Crate:** Should `stacy-core` + protocol crates be published as a stable public Rust library (`libstacy`), or kept internal to the workspace initially?
