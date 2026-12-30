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
  # Generate shell completions (bash, zsh, fish, powershell)
  stacy --generate-completions zsh > _stacy

  # Generate troff man page
  stacy --generate-man > stacy.1

More:
  stacy -h         Categorized CLI flags & quick summary
  stacy --help     Full flag documentation & exit codes
  stacy --version  Build, protocol, security & daemon capabilities
"
}

fn arg_takes_value(arg: &clap::Arg) -> bool {
    matches!(
        arg.get_action(),
        clap::ArgAction::Set | clap::ArgAction::Append
    ) || arg.get_num_args().is_some_and(|r| r.max_values() > 0)
}

fn enum_values_for_long(long: &str) -> Option<&'static [&'static str]> {
    match long {
        "file-allocation" => Some(&["none", "trunc", "prealloc"]),
        "bt-encryption" => Some(&["auto", "require", "disable"]),
        "follow-torrent" => Some(&["true", "mem", "false"]),
        "generate-completions" => Some(&["bash", "zsh", "fish", "powershell"]),
        _ => None,
    }
}

fn is_dir_option(long: &str) -> bool {
    long == "dir"
}

fn is_file_option(long: &str) -> bool {
    matches!(
        long,
        "input-file"
            | "ca-certificate"
            | "certificate"
            | "load-cookies"
            | "save-cookies"
            | "netrc-path"
            | "ssh-key"
            | "torrent-file"
            | "conf-path"
    )
}

fn escape_zsh_desc(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("'\\''"),
            ':' => out.push_str("\\:"),
            '[' => out.push_str("\\["),
            ']' => out.push_str("\\]"),
            '\n' | '\r' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn escape_fish_desc(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('\'', "\\'")
        .replace('\n', " ")
}

fn escape_troff(raw: &str) -> String {
    let escaped = raw.replace('\\', "\\e").replace('-', "\\-");
    let mut out = String::with_capacity(escaped.len());
    for (idx, line) in escaped.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if line.starts_with('.') || line.starts_with('\'') {
            out.push_str("\\&");
        }
        out.push_str(line);
    }
    out
}

pub(crate) fn render_completions(shell: CompletionShell) -> String {
    let cmd = Cli::command();
    let mut flags = Vec::new();
    for arg in cmd.get_arguments() {
        if arg.is_positional() {
            continue;
        }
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
            "_stacy_completions() {{\n    local cur=\"${{COMP_WORDS[COMP_CWORD]}}\"\n    local prev=\"\"\n    if [[ $COMP_CWORD -gt 0 ]]; then\n        prev=\"${{COMP_WORDS[COMP_CWORD-1]}}\"\n    fi\n    case \"$prev\" in\n        --file-allocation)\n            COMPREPLY=( $(compgen -W \"none trunc prealloc\" -- \"$cur\") )\n            return 0 ;;\n        --bt-encryption)\n            COMPREPLY=( $(compgen -W \"auto require disable\" -- \"$cur\") )\n            return 0 ;;\n        --follow-torrent)\n            COMPREPLY=( $(compgen -W \"true mem false\" -- \"$cur\") )\n            return 0 ;;\n        --generate-completions)\n            COMPREPLY=( $(compgen -W \"bash zsh fish powershell\" -- \"$cur\") )\n            return 0 ;;\n        -d|--dir)\n            COMPREPLY=( $(compgen -d -- \"$cur\") )\n            return 0 ;;\n    esac\n    if [[ \"$cur\" == -* ]]; then\n        COMPREPLY=( $(compgen -W \"{joined}\" -- \"$cur\") )\n    else\n        COMPREPLY=( $(compgen -f -- \"$cur\") )\n    fi\n}}\ncomplete -F _stacy_completions -o default stacy\n"
        ),
        CompletionShell::Zsh => {
            let mut specs = String::new();
            for arg in cmd.get_arguments() {
                if arg.is_positional() {
                    continue;
                }
                let help = arg
                    .get_help()
                    .map(|h| escape_zsh_desc(&h.to_string()))
                    .unwrap_or_default();
                let takes_val = arg_takes_value(arg);
                let repeatable = matches!(arg.get_action(), clap::ArgAction::Append);
                let prefix = if repeatable { "*" } else { "" };
                let val_action = if let Some(long) = arg.get_long() {
                    if let Some(vals) = enum_values_for_long(long) {
                        format!(":{long}:({})", vals.join(" "))
                    } else if is_dir_option(long) {
                        format!(":{long}:_directories")
                    } else if is_file_option(long) {
                        format!(":{long}:_files")
                    } else if takes_val {
                        let placeholder = arg
                            .get_value_names()
                            .and_then(|v| v.first())
                            .map(|s| s.as_str())
                            .unwrap_or("VALUE");
                        format!(":{placeholder}: ")
                    } else {
                        String::new()
                    }
                } else {
                    String::new()
                };

                match (arg.get_short(), arg.get_long()) {
                    (Some(s), Some(l)) => {
                        let excl = if repeatable {
                            String::new()
                        } else {
                            format!("(-{s} --{l})")
                        };
                        specs.push_str(&format!(
                            "  '{excl}{prefix}'{{-{s},--{l}}}'[{help}]{val_action}' \\\n"
                        ));
                    }
                    (None, Some(l)) => {
                        specs.push_str(&format!("  '{prefix}--{l}[{help}]{val_action}' \\\n"));
                    }
                    (Some(s), None) => {
                        specs.push_str(&format!("  '{prefix}-{s}[{help}]{val_action}' \\\n"));
                    }
                    (None, None) => {}
                }
            }
            format!("#compdef stacy\n_arguments -s \\\n{specs}  '*:target:_files'\n")
        }
        CompletionShell::Fish => {
            let mut out = String::new();
            for arg in cmd.get_arguments() {
                if arg.is_positional() {
                    continue;
                }
                if let Some(long) = arg.get_long() {
                    let desc = arg
                        .get_help()
                        .map(|h| escape_fish_desc(&h.to_string()))
                        .unwrap_or_default();
                    let short_part = arg
                        .get_short()
                        .map(|s| format!(" -s {s}"))
                        .unwrap_or_default();
                    let val_part = if let Some(vals) = enum_values_for_long(long) {
                        format!(" -r -f -a '{}'", vals.join(" "))
                    } else if is_file_option(long) || is_dir_option(long) {
                        " -r -F".to_string()
                    } else if arg_takes_value(arg) {
                        " -r".to_string()
                    } else {
                        String::new()
                    };
                    out.push_str(&format!(
                        "complete -c stacy{short_part} -l {long}{val_part} -d '{desc}'\n"
                    ));
                }
            }
            out
        }
        CompletionShell::Powershell => {
            let quoted: Vec<String> = flags
                .iter()
                .map(|f| format!("'{}'", f.replace('\'', "''")))
                .collect();
            format!(
                "Register-ArgumentCompleter -Native -CommandName stacy -ScriptBlock {{\n    param($wordToComplete, $commandAst, $cursorPosition)\n    $tokens = $commandAst.CommandElements\n    $prev = if ($tokens.Count -ge 2) {{ $tokens[$tokens.Count - 2].ToString() }} else {{ '' }}\n    $candidates = switch ($prev) {{\n        '--file-allocation' {{ @('none', 'trunc', 'prealloc') }}\n        '--bt-encryption' {{ @('auto', 'require', 'disable') }}\n        '--follow-torrent' {{ @('true', 'mem', 'false') }}\n        '--generate-completions' {{ @('bash', 'zsh', 'fish', 'powershell') }}\n        default {{ @({}) }}\n    }}\n    $candidates | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{\n        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)\n    }}\n}}\n",
                quoted.join(", ")
            )
        }
    }
}

pub(crate) fn render_man_page() -> String {
    let cmd = Cli::command();
    let version = cmd.get_version().unwrap_or("0.0.1");
    let mut out = format!(
        ".TH STACY 1 \"2026\" \"stacy {version}\" \"User Commands\"\n\
         .SH NAME\n\
         stacy \\- fast, memory\\-safe CLI & JSON\\-RPC 2.0 download utility\n\
         .SH SYNOPSIS\n\
         .B stacy\n\
         [\\fIOPTIONS\\fR] [\\fITARGET\\fR...]\n\
         .SH DESCRIPTION\n\
         Unified segmented downloader and aria2\\-compatible JSON\\-RPC 2.0 daemon for HTTP(S), FTP/FTPS, SFTP, BitTorrent, and Metalink.\n\
         .SH ARGUMENTS\n\
         .TP\n\
         .I TARGET...\n\
         One or more HTTP(S)/FTP(S)/SFTP URLs, magnet: URIs, local .torrent/.metalink/.meta4 files, or tab\\-separated mirror URLs.\n\
         .SH OPTIONS\n"
    );
    for arg in cmd.get_arguments() {
        if arg.is_positional() {
            continue;
        }
        let mut names = Vec::new();
        if let Some(s) = arg.get_short() {
            names.push(format!("\\-{s}"));
        }
        if let Some(l) = arg.get_long() {
            names.push(format!("\\-\\-{}", escape_troff(l)));
        }
        if names.is_empty() {
            continue;
        }
        let help = arg
            .get_help()
            .map(|h| escape_troff(&h.to_string()))
            .unwrap_or_default();
        out.push_str(&format!(".TP\n.B {}\n{}\n", names.join(", "), help));
    }
    out.push_str(
        ".SH CONFIGURATION\n\
         Reads defaults from \\fI$XDG_CONFIG_HOME/stacy/stacy.toml\\fR or \\fI~/.config/stacy/stacy.toml\\fR \
         (or \\fI%APPDATA%\\estacy\\estacy.toml\\fR on Windows) unless \\fB\\-\\-conf\\-path\\fR or \\fB\\-\\-no\\-conf\\fR is passed. \
         CLI flags take precedence over \\fIstacy.toml\\fR. In daemon mode (\\fB\\-\\-enable\\-rpc\\fR) on Unix, sending \\fBSIGHUP\\fR reloads \\fIstacy.toml\\fR.\n\
         .SH ENVIRONMENT\n\
         .TP\n\
         .B STACY_SSH_PASSPHRASE\n\
         Passphrase used to unlock encrypted SSH private keys for SFTP transfers.\n\
         .TP\n\
         .B NO_COLOR\n\
         Disable ANSI colors in interactive terminal progress output.\n\
         .SH EXIT STATUS\n\
         .TP\n\
         .B 0\n\
         All transfers completed (or utility command succeeded).\n\
         .TP\n\
         .B 1\n\
         One or more transfers failed or a runtime error occurred.\n\
         .TP\n\
         .B 2\n\
         Invalid CLI usage or no targets specified.\n\
         .SH EXAMPLES\n\
         .PP\n\
         Segmented HTTP download with SHA\\-256 checksum verification:\n\
         .RS\n\
         stacy \\-x 8 \\-s 8 \\-\\-checksum=sha\\-256=<hex> https://example.com/file.iso\n\
         .RE\n\
         .PP\n\
         Start authenticated JSON\\-RPC 2.0 daemon:\n\
         .RS\n\
         stacy \\-\\-enable\\-rpc \\-\\-rpc\\-listen\\-port=6800 \\-\\-rpc\\-secret=mysecret\n\
         .RE\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completions_include_enums_short_flags_and_escaped_zsh_colons() {
        let zsh = render_completions(CompletionShell::Zsh);
        assert!(zsh.contains("#compdef stacy"));
        assert!(zsh.contains("{-x,--max-connection-per-server}"));
        assert!(zsh.contains("\\:"));
        assert!(zsh.contains("(none trunc prealloc)"));
        assert!(zsh.contains("(auto require disable)"));
        assert!(zsh.contains(":FILENAME: "));
        assert!(zsh.contains("*'"));

        let bash = render_completions(CompletionShell::Bash);
        assert!(bash.contains("none trunc prealloc"));
        assert!(bash.contains("compgen -d"));

        let fish = render_completions(CompletionShell::Fish);
        assert!(fish.contains("-s x -l max-connection-per-server -r"));
        assert!(fish.contains("-l out -r"));
        assert!(fish.contains("-a 'auto require disable'"));

        let ps = render_completions(CompletionShell::Powershell);
        assert!(ps.contains("Register-ArgumentCompleter"));
        assert!(ps.contains("'none', 'trunc', 'prealloc'"));
    }

    #[test]
    fn man_page_escapes_troff_dashes_and_includes_standard_sections() {
        let man = render_man_page();
        assert!(man.contains(".TH STACY 1"));
        assert!(man.contains(".SH ARGUMENTS"));
        assert!(man.contains(".SH OPTIONS"));
        assert!(man.contains(".SH CONFIGURATION"));
        assert!(man.contains(".SH EXIT STATUS"));
        assert!(man.contains("\\-\\-max\\-connection\\-per\\-server"));
        assert!(man.contains("sha\\-256"));
    }
}
