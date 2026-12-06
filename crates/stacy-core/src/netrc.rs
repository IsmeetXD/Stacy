use std::path::Path;

use crate::path::home_dir;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetrcEntry {
    pub machine: Option<String>,
    pub login: Option<String>,
    pub password: Option<String>,
}

pub fn lookup_default_netrc(host: &str) -> Option<(String, String)> {
    let home = home_dir()?;
    let primary = home.join(".netrc");
    if primary.exists() {
        return lookup_netrc_file(&primary, host);
    }
    #[cfg(windows)]
    {
        let win_netrc = home.join("_netrc");
        if win_netrc.exists() {
            return lookup_netrc_file(&win_netrc, host);
        }
    }
    None
}

pub fn lookup_netrc_file(path: &Path, host: &str) -> Option<(String, String)> {
    let content = std::fs::read_to_string(path).ok()?;
    let entries = parse_netrc(&content);
    // Exact host match first, then `default` entry.
    for entry in &entries {
        if entry
            .machine
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case(host))
            && let (Some(u), Some(p)) = (&entry.login, &entry.password)
        {
            return Some((u.clone(), p.clone()));
        }
    }
    for entry in &entries {
        if entry.machine.is_none()
            && let (Some(u), Some(p)) = (&entry.login, &entry.password)
        {
            return Some((u.clone(), p.clone()));
        }
    }
    None
}

pub fn parse_netrc(input: &str) -> Vec<NetrcEntry> {
    let tokens = tokenize_netrc(input);
    let mut entries = Vec::new();
    let mut current: Option<NetrcEntry> = None;
    let mut i = 0;

    while i < tokens.len() {
        match tokens[i].as_str() {
            "machine" => {
                if let Some(e) = current.take() {
                    entries.push(e);
                }
                let host = tokens.get(i + 1).cloned();
                current = Some(NetrcEntry {
                    machine: host,
                    login: None,
                    password: None,
                });
                i += 2;
            }
            "default" => {
                if let Some(e) = current.take() {
                    entries.push(e);
                }
                current = Some(NetrcEntry {
                    machine: None,
                    login: None,
                    password: None,
                });
                i += 1;
            }
            "login" => {
                if let Some(e) = current.as_mut() {
                    e.login = tokens.get(i + 1).cloned();
                }
                i += 2;
            }
            "password" => {
                if let Some(e) = current.as_mut() {
                    e.password = tokens.get(i + 1).cloned();
                }
                i += 2;
            }
            "account" => {
                i += 2;
            }
            "macdef" => {
                // Skip macro definitions.
                break;
            }
            _ => {
                i += 1;
            }
        }
    }
    if let Some(e) = current {
        entries.push(e);
    }
    entries
}

fn tokenize_netrc(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.is_empty() {
            continue;
        }
        let mut chars = trimmed.chars().peekable();
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() {
                chars.next();
                continue;
            }
            if c == '"' {
                chars.next();
                let mut val = String::new();
                for ch in chars.by_ref() {
                    if ch == '"' {
                        break;
                    }
                    val.push(ch);
                }
                tokens.push(val);
            } else {
                let mut val = String::new();
                while let Some(&ch) = chars.peek() {
                    if ch.is_whitespace() {
                        break;
                    }
                    val.push(ch);
                    chars.next();
                }
                tokens.push(val);
            }
        }
    }
    tokens
}
