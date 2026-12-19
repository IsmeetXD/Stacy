use clap::CommandFactory;

use crate::cli::{Cli, CompletionShell};

pub(crate) fn render_commands() -> &'static str {
    "\
stacy Commands & Usage Examples
===============================

HTTP(S), Checksums & Resume:
  # Segmented 8-connection download with automatic resume (.stacy state file)
  stacy -x 8 -s 8 -c \"https://example.com/archive.tar.zst\"

  # Download to a custom directory/filename with SHA-256 verification and 4 MiB write cache
  stacy -d ~/Downloads -o distro.iso --disk-cache=4M \\
    --checksum=\"sha-256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\" \\
    \"https://example.com/distro.iso\"

  # Machine-readable JSON summary output (ideal for CI/CD)
  stacy --json -q \"https://example.com/artifact.tar.gz\"

Batch Downloads & Mirrors:
  # Read targets from a file (one URL per line, or tab-separated mirror URLs on the same line)
  stacy -j 4 -x 4 -i urls.txt

  # Or pipe targets via stdin
  cat urls.txt | stacy -i -

BitTorrent & Magnet URIs:
  # Download a .torrent file or Magnet URI and stop seeding immediately on completion
  stacy --seed-time=0 path/to/file.torrent
  stacy --seed-time=0 \"magnet:?xt=urn:btih:248D0A1CD08284299DE78D5C1ED359BB46717D8C&dn=aria2\"

  # Inspect files inside a .torrent or .meta4 before downloading
  stacy -S path/to/multi.torrent

  # Download only file indices 1-3 and remap index 2's output path
  stacy --select-file=1-3 --index-out=\"2=isos/custom.iso\" path/to/multi.torrent

  # Hybrid HTTP mirror + BitTorrent swarm
  stacy -T path/to/file.torrent \"https://mirror.example.com/file.iso\"

FTP / FTPS, SFTP & Metalink:
  # FTP / FTPS (uses ~/.netrc automatically if credentials are omitted from the URI)
  stacy \"ftp://user:pass@ftp.example.com/pub/release.tar.gz\"
  stacy \"ftps://ftp.example.com/pub/release.tar.gz\"

  # SFTP with SSH key or ssh-agent (strict ~/.ssh/known_hosts enabled by default)
  stacy -s 4 --ssh-key=~/.ssh/id_ed25519 \"sftp://deploy@files.example.com/releases/app.tar.gz\"

  # Metalink with preferred country and protocol
  stacy --metalink-location=us,de --metalink-preferred-protocol=https release.meta4

JSON-RPC 2.0 Daemon:
  # Start HTTP + WebSocket JSON-RPC server (aria2.* & stacy.* compatible)
  stacy --enable-rpc --rpc-listen-port=6800 --rpc-secret=mysecret --rpc-allow-origin-all

Shell Completions & Man Page:
  # Generate shell completions (bash, zsh, fish)
  stacy --generate-completions zsh > _stacy

  # Generate troff man page
  stacy --generate-man > stacy.1

More:
  stacy -h         Categorized CLI flags & quick summary
  stacy --help     Full flag documentation & exit codes
  stacy --version  Build, protocol, security & daemon capabilities
"
}

pub(crate) fn render_completions(shell: CompletionShell) -> String {
    let cmd = Cli::command();
    let mut flags = Vec::new();
    for arg in cmd.get_arguments() {
        if let Some(short) = arg.get_short() {
            flags.push(format!("-{short}"));
        }
        if let Some(long) = arg.get_long() {
            flags.push(format!("--{long}"));
        }
    }
    let joined = flags.join(" ");
    match shell {
        CompletionShell::Bash => format!(
            "_stacy_completions() {{\n    local cur=\"${{COMP_WORDS[COMP_CWORD]}}\"\n    COMPREPLY=( $(compgen -W \"{joined}\" -- \"$cur\") )\n}}\ncomplete -F _stacy_completions -o default stacy\n"
        ),
        CompletionShell::Zsh => {
            let mut specs = String::new();
            for arg in cmd.get_arguments() {
                let help = arg
                    .get_help()
                    .map(|h| h.to_string().replace('\'', "'\\''").replace(['[', ']'], ""))
                    .unwrap_or_default();
                if let Some(long) = arg.get_long() {
                    specs.push_str(&format!("  '--{long}[{help}]' \\\n"));
                }
            }
            format!("#compdef stacy\n_arguments -s \\\n{specs}  '*:target:_files'\n")
        }
        CompletionShell::Fish => {
            let mut out = String::new();
            for arg in cmd.get_arguments() {
                if let Some(long) = arg.get_long() {
                    let desc = arg
                        .get_help()
                        .map(|h| h.to_string().replace('\\', "\\\\").replace('\'', "\\'"))
                        .unwrap_or_default();
                    let short_part = arg
                        .get_short()
                        .map(|s| format!(" -s {s}"))
                        .unwrap_or_default();
                    out.push_str(&format!(
                        "complete -c stacy{short_part} -l {long} -d '{desc}'\n"
                    ));
                }
            }
            out
        }
        CompletionShell::Powershell => {
            let quoted: Vec<String> = flags.iter().map(|f| format!("'{f}'")).collect();
            format!(
                "Register-ArgumentCompleter -Native -CommandName stacy -ScriptBlock {{\n    param($wordToComplete, $commandAst, $cursorPosition)\n    @({}) | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{\n        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterName', $_)\n    }}\n}}\n",
                quoted.join(", ")
            )
        }
    }
}

pub(crate) fn render_man_page() -> String {
    let cmd = Cli::command();
    let version = cmd.get_version().unwrap_or("0.0.1");
    let mut out = format!(
        ".TH STACY 1 \"2026\" \"stacy {version}\" \"User Commands\"\n.SH NAME\nstacy \\- fast, memory-safe CLI & RPC download utility\n.SH SYNOPSIS\n.B stacy\n[\\fIOPTIONS\\fR] [\\fITARGET\\fR...]\n.SH DESCRIPTION\nUnified segmented downloader and JSON-RPC 2.0 daemon for HTTP(S), FTP(S), SFTP, BitTorrent, and Metalink.\n.SH OPTIONS\n"
    );
    for arg in cmd.get_arguments() {
        let mut names = Vec::new();
        if let Some(s) = arg.get_short() {
            names.push(format!("\\-{s}"));
        }
        if let Some(l) = arg.get_long() {
            names.push(format!("\\-\\-{l}"));
        }
        if names.is_empty() {
            continue;
        }
        let help = arg.get_help().map(|h| h.to_string()).unwrap_or_default();
        out.push_str(&format!(".TP\n.B {}\n{}\n", names.join(", "), help));
    }
    out
}
