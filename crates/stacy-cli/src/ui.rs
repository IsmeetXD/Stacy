use std::collections::{HashMap, HashSet};
use std::io::IsTerminal;
use std::path::Path;
use std::time::{Duration, Instant};

use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use stacy_core::{AllocationMode, JobManager, JobSnapshot, JobStatus, TransferOptions};

const BOX_WIDTH: usize = 92;

fn colors_enabled() -> bool {
    std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

fn c_violet(s: &str, color: bool) -> String {
    if color {
        format!("\x1b[1;38;5;141m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

fn c_cyan(s: &str, color: bool) -> String {
    if color {
        format!("\x1b[1;38;5;51m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

fn c_mint(s: &str, color: bool) -> String {
    if color {
        format!("\x1b[1;38;5;85m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

fn c_amber(s: &str, color: bool) -> String {
    if color {
        format!("\x1b[1;38;5;221m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

fn c_coral(s: &str, color: bool) -> String {
    if color {
        format!("\x1b[1;38;5;203m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

fn c_muted(s: &str, color: bool) -> String {
    if color {
        format!("\x1b[38;5;244m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

fn c_bright(s: &str, color: bool) -> String {
    if color {
        format!("\x1b[1;97m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut val = bytes as f64;
    let mut idx = 0usize;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    format!("{val:.1} {}", UNITS[idx])
}

pub fn format_rate(bytes_per_sec: u64) -> String {
    format!("{}/s", format_bytes(bytes_per_sec))
}

pub fn format_duration(d: Duration) -> String {
    let secs = d.as_secs_f64();
    if secs < 60.0 {
        format!("{secs:.1}s")
    } else {
        let total = d.as_secs();
        let mins = total / 60;
        let rem = total % 60;
        format!("{mins}m {rem:02}s")
    }
}

pub fn format_count_with_commas(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

pub fn extract_display_label(raw: &str, max_len: usize) -> String {
    let decoded;
    let candidate = if let Some(rest) = raw.split("dn=").nth(1)
        && raw.starts_with("magnet:")
    {
        decoded = stacy_core::percent_decode(rest.split('&').next().unwrap_or(raw));
        decoded.as_str()
    } else {
        let stripped = raw.split(['?', '#']).next().unwrap_or(raw);
        Path::new(stripped)
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(raw)
    };
    truncate_middle(candidate, max_len)
}

fn truncate_middle(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        return s.to_string();
    }
    if max_chars <= 3 {
        return chars.into_iter().take(max_chars).collect();
    }
    let keep = max_chars - 1;
    let head = keep / 2 + (keep % 2);
    let tail = keep / 2;
    let mut out: String = chars[..head].iter().collect();
    out.push('…');
    out.extend(&chars[chars.len() - tail..]);
    out
}

fn box_line(inner_plain_len: usize, styled_inner: &str, color: bool) -> String {
    let pad = BOX_WIDTH.saturating_sub(4).saturating_sub(inner_plain_len);
    format!(
        "{} {}{} {}",
        c_violet("│", color),
        styled_inner,
        " ".repeat(pad),
        c_violet("│", color)
    )
}

fn box_top(title: Option<&str>, color: bool) -> String {
    match title {
        Some(t) => {
            // "╭─ " (3) + title + " " (1) + dashes + "╮" (1) == BOX_WIDTH
            let fill = BOX_WIDTH.saturating_sub(t.chars().count() + 5);
            format!(
                "{} {} {}",
                c_violet("╭─", color),
                c_bright(t, color),
                c_violet(&format!("{}╮", "─".repeat(fill)), color)
            )
        }
        None => c_violet(&format!("╭{}╮", "─".repeat(BOX_WIDTH - 2)), color),
    }
}

fn box_bottom(color: bool) -> String {
    c_violet(&format!("╰{}╯", "─".repeat(BOX_WIDTH - 2)), color)
}

pub fn render_transfer_header(options: &TransferOptions, job_count: usize, color: bool) -> String {
    let jobs_word = if job_count == 1 { "job" } else { "jobs" };
    let title_plain = format!(
        "» stacy v{}  •  Transfer Queue ({job_count} {jobs_word})",
        env!("CARGO_PKG_VERSION")
    );
    let title_styled = format!(
        "{} {}  {}  {}",
        c_violet("»", color),
        c_bright(&format!("stacy v{}", env!("CARGO_PKG_VERSION")), color),
        c_muted("•", color),
        c_cyan(&format!("Transfer Queue ({job_count} {jobs_word})"), color)
    );

    let dir_str = truncate_middle(&options.dir.display().to_string(), 24);
    let alloc_str = match options.allocation_mode {
        AllocationMode::None => "none",
        AllocationMode::Trunc => "trunc",
        AllocationMode::Prealloc => "prealloc",
    };
    let resume_str = if options.auto_continue { "on" } else { "off" };
    let mut meta_parts = vec![
        format!("dir {dir_str}"),
        format!("split {}", options.split),
        format!("{}/srv", options.max_connection_per_server),
        format!("resume {resume_str}"),
        format!("alloc {alloc_str}"),
    ];
    if options.disk_cache_bytes > 0 {
        meta_parts.push(format!(
            "cache {}",
            format_bytes(options.disk_cache_bytes as u64)
        ));
    }
    if let Some(ref cs) = options.checksum {
        meta_parts.push(format!("{}", cs.algorithm));
    }

    let meta_plain = format!("  {}", meta_parts.join(" • "));
    let meta_plain_clipped = truncate_middle(&meta_plain, BOX_WIDTH - 4);
    let meta_styled = c_muted(&meta_plain_clipped, color);

    let mut out = String::new();
    out.push_str(&box_top(None, color));
    out.push('\n');
    out.push_str(&box_line(title_plain.chars().count(), &title_styled, color));
    out.push('\n');
    out.push_str(&box_line(
        meta_plain_clipped.chars().count(),
        &meta_styled,
        color,
    ));
    out.push('\n');
    out.push_str(&box_bottom(color));
    out
}

pub fn render_transfer_summary(
    results: &[JobSnapshot],
    options: &TransferOptions,
    elapsed: Duration,
    color: bool,
) -> String {
    let mut out = String::new();
    out.push_str(&box_top(Some("» Transfer Summary"), color));
    out.push('\n');

    let mut ok_count = 0usize;
    let mut total_bytes = 0u64;
    let secs = elapsed.as_secs_f64().max(0.001);

    for (idx, snap) in results.iter().enumerate() {
        if idx > 0 {
            let sep = c_muted(&"─".repeat(BOX_WIDTH - 4), color);
            out.push_str(&box_line(BOX_WIDTH - 4, &sep, color));
            out.push('\n');
        }

        let is_ok = snap.status == JobStatus::Complete;
        if is_ok {
            ok_count += 1;
        }
        total_bytes = total_bytes.saturating_add(snap.completed_length);

        let full_path = snap
            .files
            .first()
            .map(String::as_str)
            .unwrap_or(snap.gid.as_str());
        let name = extract_display_label(full_path, 48);
        let badge = if is_ok {
            c_mint("✓", color)
        } else {
            c_coral("✗", color)
        };
        let status_text = if is_ok { "COMPLETE" } else { "FAILED" };
        let status_label = if is_ok {
            c_mint(status_text, color)
        } else {
            c_coral(status_text, color)
        };
        let head_plain = format!("✓ {name}  {status_text}");
        let head_chars = head_plain.chars().count();
        let (name_disp, head_chars_final) = if head_chars > BOX_WIDTH - 4 {
            let max_name = (BOX_WIDTH - 4).saturating_sub(4 + status_text.chars().count());
            let clipped = truncate_middle(&name, max_name);
            let len = format!("✓ {clipped}  {status_text}").chars().count();
            (clipped, len)
        } else {
            (name, head_chars)
        };
        let head_styled = format!("{badge} {}  {status_label}", c_bright(&name_disp, color));
        out.push_str(&box_line(head_chars_final, &head_styled, color));
        out.push('\n');

        let path_disp = truncate_middle(full_path, BOX_WIDTH - 15);
        let path_plain = format!("  Path:    {path_disp}");
        let path_styled = format!(
            "  {}  {}",
            c_muted("Path:  ", color),
            c_cyan(&path_disp, color)
        );
        out.push_str(&box_line(path_plain.chars().count(), &path_styled, color));
        out.push('\n');

        let size_human = format_bytes(snap.completed_length);
        let size_exact = format_count_with_commas(snap.completed_length);
        let avg_bps = ((snap.completed_length as f64) / secs) as u64;
        let avg_str = format_rate(avg_bps);
        let time_str = format_duration(elapsed);
        let stats_plain = format!(
            "  Size:    {size_human} ({size_exact} B)  •  Avg: {avg_str}  •  Time: {time_str}"
        );
        let stats_len = stats_plain.chars().count();
        if stats_len <= BOX_WIDTH - 4 {
            let stats_styled = format!(
                "  {}  {} ({} B)  {}  {} {}  {}  {} {}",
                c_muted("Size:  ", color),
                c_bright(&size_human, color),
                size_exact,
                c_muted("•", color),
                c_muted("Avg:", color),
                c_mint(&avg_str, color),
                c_muted("•", color),
                c_muted("Time:", color),
                c_amber(&time_str, color)
            );
            out.push_str(&box_line(stats_len, &stats_styled, color));
        } else {
            let clipped = truncate_middle(&stats_plain, BOX_WIDTH - 4);
            let stats_styled = c_bright(&clipped, color);
            out.push_str(&box_line(clipped.chars().count(), &stats_styled, color));
        }
        out.push('\n');

        let mut detail_parts = vec![format!("GID: {}", &snap.gid[..8.min(snap.gid.len())])];
        if let Some(ref cs) = options.checksum
            && is_ok
        {
            detail_parts.push(format!("Verify: {} ok", cs.algorithm));
        }
        if let Some(ref ih) = snap.info_hash {
            detail_parts.push(format!("InfoHash: {}", &ih[..12.min(ih.len())]));
        }
        if snap.upload_length > 0 {
            detail_parts.push(format!("Uploaded: {}", format_bytes(snap.upload_length)));
        }
        if let Some(ref err) = snap.error_message {
            detail_parts.push(format!("Error: {}", truncate_middle(err, 36)));
        }
        let detail_plain = format!("  {}", detail_parts.join("  •  "));
        let detail_clipped = truncate_middle(&detail_plain, BOX_WIDTH - 4);
        let detail_styled = if snap.error_message.is_some() {
            c_coral(&detail_clipped, color)
        } else {
            c_muted(&detail_clipped, color)
        };
        out.push_str(&box_line(
            detail_clipped.chars().count(),
            &detail_styled,
            color,
        ));
        out.push('\n');
    }

    let overall_avg = ((total_bytes as f64) / secs) as u64;
    let footer_plain = format!(
        "  Summary: {}/{} completed  •  {} in {} ({} avg)",
        ok_count,
        results.len(),
        format_bytes(total_bytes),
        format_duration(elapsed),
        format_rate(overall_avg)
    );
    let footer_clipped = truncate_middle(&footer_plain, BOX_WIDTH - 4);
    let footer_styled = if ok_count == results.len() {
        c_mint(&footer_clipped, color)
    } else {
        c_amber(&footer_clipped, color)
    };
    let sep = c_muted(&"─".repeat(BOX_WIDTH - 4), color);
    out.push_str(&box_line(BOX_WIDTH - 4, &sep, color));
    out.push('\n');
    out.push_str(&box_line(
        footer_clipped.chars().count(),
        &footer_styled,
        color,
    ));
    out.push('\n');
    out.push_str(&box_bottom(color));
    out
}

pub async fn wait_with_progress(
    manager: &JobManager,
    options: &TransferOptions,
    initial_labels: &[String],
) -> (Vec<JobSnapshot>, Duration) {
    let color = colors_enabled();
    let started = Instant::now();
    let job_count = initial_labels.len().max(1);
    println!("{}", render_transfer_header(options, job_count, color));

    let mp = MultiProgress::new();
    let mut bars: HashMap<String, ProgressBar> = HashMap::new();
    let mut eta_initialized: HashSet<String> = HashSet::new();

    let active_tpl = if color {
        "  {spinner:.141.bold} {prefix} {bar:26.141/238} {percent:>3}%  {bytes:>10}/{total_bytes:<10}  {bytes_per_sec:>11}  ETA {eta:<4}  {msg}"
    } else {
        "  {spinner} {prefix} {bar:26} {percent:>3}%  {bytes:>10}/{total_bytes:<10}  {bytes_per_sec:>11}  ETA {eta:<4}  {msg}"
    };
    let active_style = ProgressStyle::with_template(active_tpl)
        .unwrap()
        .progress_chars("━╸─")
        .tick_strings(&["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏", "✦"]);

    let done_mark = c_mint("✓", color);
    let done_tpl = if color {
        format!(
            "  {done_mark} {{prefix}} {{bar:26.85/238}} {{percent:>3}}%  {{bytes:>10}}/{{total_bytes:<10}}  {{bytes_per_sec:>11}}  {{elapsed:<4}}  {{msg}}"
        )
    } else {
        "  ✓ {prefix} {bar:26} {percent:>3}%  {bytes:>10}/{total_bytes:<10}  {bytes_per_sec:>11}  {elapsed:<4}  {msg}".to_string()
    };
    let done_style = ProgressStyle::with_template(&done_tpl)
        .unwrap()
        .progress_chars("━━─");

    let err_mark = c_coral("✗", color);
    let err_tpl = if color {
        format!(
            "  {err_mark} {{prefix}} {{bar:26.203/238}} {{percent:>3}}%  {{bytes:>10}}/{{total_bytes:<10}}  {{elapsed:<4}}  {{msg}}"
        )
    } else {
        "  ✗ {prefix} {bar:26} {percent:>3}%  {bytes:>10}/{total_bytes:<10}  {elapsed:<4}  {msg}"
            .to_string()
    };
    let err_style = ProgressStyle::with_template(&err_tpl)
        .unwrap()
        .progress_chars("━━─");

    loop {
        let snapshots = manager.list_by_status(None);
        let mut pending = false;

        for (idx, snap) in snapshots.iter().enumerate() {
            if matches!(snap.status, JobStatus::Waiting | JobStatus::Active) {
                pending = true;
            }
            let fallback_name = initial_labels
                .get(idx)
                .map(|s| extract_display_label(s, 18))
                .unwrap_or_else(|| snap.gid[..8.min(snap.gid.len())].to_string());

            let bar = bars.entry(snap.gid.clone()).or_insert_with(|| {
                let pb = mp.add(ProgressBar::new(snap.total_length));
                pb.set_style(active_style.clone());
                pb.enable_steady_tick(Duration::from_millis(90));
                pb
            });

            let resolved_name = snap
                .files
                .first()
                .map(|f| extract_display_label(f, 18))
                .unwrap_or(fallback_name);
            let gid_short = &snap.gid[..8.min(snap.gid.len())];
            let prefix_plain = format!("{gid_short} {resolved_name:<18}");
            bar.set_prefix(c_cyan(&prefix_plain, color));

            if snap.total_length > 0 {
                bar.set_length(snap.total_length);
            }
            bar.set_position(snap.completed_length);
            if snap.completed_length > 0 && eta_initialized.insert(snap.gid.clone()) {
                bar.reset_eta();
            }

            let mut msg_parts = Vec::new();
            match snap.status {
                JobStatus::Waiting => msg_parts.push(c_amber("queued", color)),
                JobStatus::Active => {
                    msg_parts.push(c_violet("active", color));
                    msg_parts.push(c_muted(&format!("{} conn", snap.connections), color));
                }
                JobStatus::Complete => {
                    msg_parts.push(c_mint("done", color));
                }
                JobStatus::Paused => msg_parts.push(c_amber("paused", color)),
                JobStatus::Error => msg_parts.push(c_coral("failed", color)),
                JobStatus::Removed => msg_parts.push(c_muted("removed", color)),
            }
            if snap.upload_speed > 0 {
                msg_parts.push(c_cyan(
                    &format!("↑ {}", format_rate(snap.upload_speed)),
                    color,
                ));
            }
            if let Some(ref ih) = snap.info_hash {
                msg_parts.push(c_muted(&format!("ih:{}", &ih[..8.min(ih.len())]), color));
            }
            bar.set_message(msg_parts.join(&c_muted(" · ", color)));

            if matches!(
                snap.status,
                JobStatus::Complete | JobStatus::Error | JobStatus::Paused | JobStatus::Removed
            ) && !bar.is_finished()
            {
                if snap.status == JobStatus::Complete {
                    bar.set_style(done_style.clone());
                } else if snap.status == JobStatus::Error {
                    bar.set_style(err_style.clone());
                }
                bar.finish();
            }
        }

        if !pending {
            return (snapshots, started.elapsed());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strip_ansi(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut chars = s.chars();
        while let Some(c) = chars.next() {
            if c == '\x1b' {
                for n in chars.by_ref() {
                    if n == 'm' {
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    #[test]
    fn header_and_summary_boxes_have_uniform_width() {
        let opts = TransferOptions::default();
        let hdr = render_transfer_header(&opts, 2, true);
        for line in hdr.lines() {
            assert_eq!(
                strip_ansi(line).chars().count(),
                BOX_WIDTH,
                "bad line: {line}"
            );
        }

        let snap = JobSnapshot {
            gid: "abcdef1234567890".to_string(),
            status: JobStatus::Complete,
            total_length: 67_108_864,
            completed_length: 67_108_864,
            download_speed: 0,
            upload_speed: 0,
            upload_length: 0,
            connections: 8,
            error_message: None,
            files: vec!["/tmp/distro.iso".to_string()],
            info_hash: None,
        };
        let summary = render_transfer_summary(&[snap], &opts, Duration::from_millis(1500), true);
        for line in summary.lines() {
            assert_eq!(
                strip_ansi(line).chars().count(),
                BOX_WIDTH,
                "bad line: {line}"
            );
        }
    }
}
