use std::collections::BTreeMap;

use stacy_core::{Result, StacyError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BVal {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<BVal>),
    Dict(BTreeMap<Vec<u8>, BVal>),
}

impl BVal {
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        self.as_bytes().and_then(|b| std::str::from_utf8(b).ok())
    }

    pub fn as_list(&self) -> Option<&[BVal]> {
        match self {
            Self::List(l) => Some(l),
            _ => None,
        }
    }

    pub fn as_dict(&self) -> Option<&BTreeMap<Vec<u8>, BVal>> {
        match self {
            Self::Dict(d) => Some(d),
            _ => None,
        }
    }

    pub fn dict_get(&self, key: &[u8]) -> Option<&BVal> {
        self.as_dict()?.get(key)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::Int(v) => {
                out.push(b'i');
                out.extend_from_slice(v.to_string().as_bytes());
                out.push(b'e');
            }
            Self::Bytes(b) => {
                out.extend_from_slice(b.len().to_string().as_bytes());
                out.push(b':');
                out.extend_from_slice(b);
            }
            Self::List(items) => {
                out.push(b'l');
                for item in items {
                    item.encode_into(out);
                }
                out.push(b'e');
            }
            Self::Dict(map) => {
                out.push(b'd');
                for (k, v) in map {
                    out.extend_from_slice(k.len().to_string().as_bytes());
                    out.push(b':');
                    out.extend_from_slice(k);
                    v.encode_into(out);
                }
                out.push(b'e');
            }
        }
    }
}

const MAX_BENCODE_DEPTH: usize = 64;

pub fn decode(input: &[u8]) -> Result<BVal> {
    let (val, rest, _) = decode_with_span(input, false, 0)?;
    if !rest.is_empty() {
        return Err(StacyError::Bencode(
            "Trailing bytes after bencoded value".to_string(),
        ));
    }
    Ok(val)
}

pub fn decode_prefix(input: &[u8]) -> Result<(BVal, &[u8])> {
    let (val, rest, _) = decode_with_span(input, false, 0)?;
    Ok((val, rest))
}

/// Decodes a `.torrent` metainfo file and returns `(parsed_root, exact_raw_info_bytes)`.
pub fn decode_torrent_with_raw_info(input: &[u8]) -> Result<(BVal, Vec<u8>)> {
    let (val, _rest, info_slice) = decode_with_span(input, true, 0)?;
    let raw_info = info_slice
        .ok_or_else(|| StacyError::Bencode("Torrent missing 'info' dictionary".to_string()))?
        .to_vec();
    Ok((val, raw_info))
}

type DecodedWithSpan<'a> = (BVal, &'a [u8], Option<&'a [u8]>);

fn decode_with_span(
    input: &[u8],
    capture_top_info: bool,
    depth: usize,
) -> Result<DecodedWithSpan<'_>> {
    if depth > MAX_BENCODE_DEPTH {
        return Err(StacyError::Bencode(
            "Bencode nesting depth exceeded".to_string(),
        ));
    }
    let first = *input
        .first()
        .ok_or_else(|| StacyError::Bencode("Unexpected end of input".to_string()))?;

    match first {
        b'i' => {
            let end = input[1..]
                .iter()
                .position(|&b| b == b'e')
                .ok_or_else(|| StacyError::Bencode("Unterminated integer".to_string()))?;
            let num_bytes = &input[1..1 + end];
            let s = std::str::from_utf8(num_bytes)
                .map_err(|_| StacyError::Bencode("Non-UTF8 integer".to_string()))?;
            if (s.len() > 1 && s.starts_with('0'))
                || s == "-0"
                || s.starts_with("-0") && s.len() > 2
            {
                return Err(StacyError::Bencode(format!(
                    "Invalid integer encoding: {s}"
                )));
            }
            let val = s
                .parse::<i64>()
                .map_err(|_| StacyError::Bencode(format!("Invalid integer: {s}")))?;
            Ok((BVal::Int(val), &input[2 + end..], None))
        }
        b'l' => {
            let mut rest = &input[1..];
            let mut list = Vec::new();
            while let Some(&next) = rest.first() {
                if next == b'e' {
                    return Ok((BVal::List(list), &rest[1..], None));
                }
                let (item, after, _) = decode_with_span(rest, false, depth + 1)?;
                list.push(item);
                rest = after;
            }
            Err(StacyError::Bencode("Unterminated list".to_string()))
        }
        b'd' => {
            let mut rest = &input[1..];
            let mut map = BTreeMap::new();
            let mut captured_info: Option<&[u8]> = None;

            while let Some(&next) = rest.first() {
                if next == b'e' {
                    return Ok((BVal::Dict(map), &rest[1..], captured_info));
                }
                let (k_val, after_key, _) = decode_with_span(rest, false, depth + 1)?;
                let BVal::Bytes(key) = k_val else {
                    return Err(StacyError::Bencode(
                        "Dictionary key must be byte string".to_string(),
                    ));
                };
                let val_start = after_key;
                let (v_val, after_val, _) = decode_with_span(after_key, false, depth + 1)?;
                if capture_top_info && key == b"info" {
                    let consumed = val_start.len() - after_val.len();
                    captured_info = Some(&val_start[..consumed]);
                }
                map.insert(key, v_val);
                rest = after_val;
            }
            Err(StacyError::Bencode("Unterminated dictionary".to_string()))
        }
        b'0'..=b'9' => {
            let colon = input
                .iter()
                .position(|&b| b == b':')
                .ok_or_else(|| StacyError::Bencode("Missing ':' in byte string".to_string()))?;
            let len_str = std::str::from_utf8(&input[..colon])
                .map_err(|_| StacyError::Bencode("Invalid string length".to_string()))?;
            if len_str.is_empty()
                || len_str.starts_with('+')
                || (len_str.len() > 1 && len_str.starts_with('0'))
            {
                return Err(StacyError::Bencode("Invalid string length".to_string()));
            }
            let len = len_str
                .parse::<usize>()
                .map_err(|_| StacyError::Bencode("Invalid string length".to_string()))?;
            let start = colon + 1;
            let end = start
                .checked_add(len)
                .ok_or_else(|| StacyError::Bencode("String length overflow".to_string()))?;
            if end > input.len() {
                return Err(StacyError::Bencode("Truncated byte string".to_string()));
            }
            Ok((BVal::Bytes(input[start..end].to_vec()), &input[end..], None))
        }
        other => Err(StacyError::Bencode(format!(
            "Unexpected bencode prefix byte: 0x{other:02x}"
        ))),
    }
}
