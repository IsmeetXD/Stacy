use stacy_core::{Result, StacyError};
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MagnetLink {
    pub info_hash: [u8; 20],
    pub display_name: Option<String>,
    pub trackers: Vec<String>,
    pub web_seeds: Vec<String>,
}

impl MagnetLink {
    pub fn parse(raw: &str) -> Result<Self> {
        let url = Url::parse(raw)?;
        if !url.scheme().eq_ignore_ascii_case("magnet") {
            return Err(StacyError::Protocol(format!(
                "Not a magnet URI: {raw}"
            )));
        }

        let mut info_hash: Option<[u8; 20]> = None;
        let mut display_name: Option<String> = None;
        let mut trackers = Vec::new();
        let mut web_seeds = Vec::new();

        for (k, v) in url.query_pairs() {
            match k.as_ref() {
                "xt" => {
                    if let Some(hash_part) = v.strip_prefix("urn:btih:") {
                        info_hash = Some(parse_btih(hash_part)?);
                    }
                }
                "dn" => {
                    if !v.is_empty() {
                        display_name = Some(v.into_owned());
                    }
                }
                "tr" => {
                    if !v.is_empty() {
                        trackers.push(v.into_owned());
                    }
                }
                "ws" => {
                    if !v.is_empty() {
                        web_seeds.push(v.into_owned());
                    }
                }
                _ => {}
            }
        }

        let info_hash = info_hash.ok_or_else(|| {
            StacyError::Protocol("Magnet URI missing xt=urn:btih:<infohash>".to_string())
        })?;

        Ok(Self {
            info_hash,
            display_name,
            trackers,
            web_seeds,
        })
    }

    pub fn info_hash_hex(&self) -> String {
        hex::encode(self.info_hash)
    }
}

fn parse_btih(s: &str) -> Result<[u8; 20]> {
    let trimmed = s.trim();
    if trimmed.len() == 40 {
        let bytes = hex::decode(trimmed)
            .map_err(|e| StacyError::Protocol(format!("Invalid hex infohash: {e}")))?;
        let mut out = [0u8; 20];
        out.copy_from_slice(&bytes);
        return Ok(out);
    }
    if trimmed.len() == 32 {
        return decode_base32_20(trimmed);
    }
    Err(StacyError::Protocol(format!(
        "Invalid btih length {}: expected 40 hex or 32 base32 chars",
        trimmed.len()
    )))
}

fn decode_base32_20(input: &str) -> Result<[u8; 20]> {
    let mut out = [0u8; 20];
    let mut buffer: u32 = 0;
    let mut bits: u8 = 0;
    let mut idx = 0usize;

    for ch in input.bytes() {
        let val = match ch.to_ascii_uppercase() {
            b'A'..=b'Z' => ch.to_ascii_uppercase() - b'A',
            b'2'..=b'7' => 26 + (ch - b'2'),
            _ => {
                return Err(StacyError::Protocol(format!(
                    "Invalid base32 character in magnet infohash: {}",
                    ch as char
                )));
            }
        };
        buffer = (buffer << 5) | (val as u32);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            if idx < 20 {
                out[idx] = ((buffer >> bits) & 0xff) as u8;
                idx += 1;
            }
        }
    }
    if idx != 20 {
        return Err(StacyError::Protocol(
            "Incomplete base32 infohash".to_string(),
        ));
    }
    Ok(out)
}
