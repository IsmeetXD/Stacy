use quick_xml::Reader;
use quick_xml::events::Event;
use stacy_core::{Checksum, HashAlgorithm, Result, StacyError, sanitize_relative_path};

#[derive(Debug, Clone)]
pub struct MetalinkUrl {
    pub url: String,
    pub location: Option<String>,
    pub priority: u32,
    pub protocol: Option<String>,
    pub os: Option<String>,
    pub language: Option<String>,
}

#[derive(Debug, Clone)]
pub struct MetalinkMetaUrl {
    pub url: String,
    pub media_type: String,
    pub priority: u32,
}

#[derive(Debug, Clone)]
pub struct MetalinkPieces {
    pub length: u64,
    pub algorithm: HashAlgorithm,
    pub hashes: Vec<Checksum>,
}

#[derive(Debug, Clone)]
pub struct MetalinkFile {
    pub name: String,
    pub size: Option<u64>,
    pub hashes: Vec<Checksum>,
    pub pieces: Option<MetalinkPieces>,
    pub urls: Vec<MetalinkUrl>,
    pub metaurls: Vec<MetalinkMetaUrl>,
}

#[derive(Debug, Clone)]
pub struct MetalinkDocument {
    pub files: Vec<MetalinkFile>,
}

pub fn parse_metalink(xml: &str) -> Result<MetalinkDocument> {
    let mut reader = Reader::from_str(xml);

    let mut files = Vec::new();
    let mut cur_file: Option<MetalinkFile> = None;
    let mut in_pieces = false;
    let mut cur_pieces_algo: Option<HashAlgorithm> = None;
    let mut cur_pieces_len: u64 = 0;
    let mut cur_pieces_hashes: Vec<(Option<usize>, Checksum)> = Vec::new();

    let mut cur_hash_algo: Option<HashAlgorithm> = None;
    let mut cur_hash_piece_idx: Option<usize> = None;
    let mut cur_url: Option<MetalinkUrl> = None;
    let mut cur_metaurl: Option<MetalinkMetaUrl> = None;
    let mut active_tag = String::new();
    let mut cur_text = String::new();

    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let local = local_name(e.name().as_ref());
                active_tag = local.clone();
                cur_text.clear();
                match local.as_str() {
                    "file" => {
                        let name = attr_str(&e, "name").ok_or_else(|| {
                            StacyError::Metalink("<file> missing name attribute".to_string())
                        })?;
                        sanitize_relative_path(&name)?;
                        cur_file = Some(MetalinkFile {
                            name,
                            size: None,
                            hashes: Vec::new(),
                            pieces: None,
                            urls: Vec::new(),
                            metaurls: Vec::new(),
                        });
                    }
                    "pieces" => {
                        in_pieces = true;
                        cur_pieces_len = attr_str(&e, "length")
                            .and_then(|s| s.parse::<u64>().ok())
                            .unwrap_or(0);
                        cur_pieces_algo =
                            attr_str(&e, "type").and_then(|t| HashAlgorithm::from_name(&t));
                        cur_pieces_hashes.clear();
                    }
                    "hash" => {
                        cur_hash_algo =
                            attr_str(&e, "type").and_then(|t| HashAlgorithm::from_name(&t));
                        cur_hash_piece_idx =
                            attr_str(&e, "piece").and_then(|s| s.parse::<usize>().ok());
                    }
                    "url" => {
                        let location = attr_str(&e, "location").map(|s| s.to_ascii_lowercase());
                        let priority = attr_str(&e, "priority")
                            .and_then(|s| s.parse::<u32>().ok())
                            .or_else(|| {
                                // Metalink v3 preference (0..100 higher=better -> convert to lower=better)
                                attr_str(&e, "preference")
                                    .and_then(|s| s.parse::<u32>().ok())
                                    .map(|p| 1000u32.saturating_sub(p))
                            })
                            .unwrap_or(100);
                        let protocol = attr_str(&e, "type").map(|s| s.to_ascii_lowercase());
                        let os = attr_str(&e, "os").map(|s| s.to_ascii_lowercase());
                        let language = attr_str(&e, "language").map(|s| s.to_ascii_lowercase());
                        cur_url = Some(MetalinkUrl {
                            url: String::new(),
                            location,
                            priority,
                            protocol,
                            os,
                            language,
                        });
                    }
                    "metaurl" => {
                        let media_type = attr_str(&e, "mediatype")
                            .unwrap_or_default()
                            .to_ascii_lowercase();
                        let priority = attr_str(&e, "priority")
                            .and_then(|s| s.parse::<u32>().ok())
                            .unwrap_or(100);
                        cur_metaurl = Some(MetalinkMetaUrl {
                            url: String::new(),
                            media_type,
                            priority,
                        });
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(e)) => {
                if !active_tag.is_empty() {
                    cur_text.push_str(e.as_ref());
                }
            }
            Ok(Event::CData(e)) => {
                if !active_tag.is_empty() {
                    cur_text.push_str(e.as_ref());
                }
            }
            Ok(Event::GeneralRef(e)) => {
                if !active_tag.is_empty() {
                    if let Ok(Some(ch)) = e.resolve_char_ref() {
                        cur_text.push(ch);
                    } else {
                        match e.as_ref() {
                            "amp" => cur_text.push('&'),
                            "lt" => cur_text.push('<'),
                            "gt" => cur_text.push('>'),
                            "quot" => cur_text.push('"'),
                            "apos" => cur_text.push('\''),
                            _ => {}
                        }
                    }
                }
            }
            Ok(Event::End(e)) => {
                let local = local_name(e.name().as_ref());
                let text = cur_text.trim().to_string();
                cur_text.clear();
                match local.as_str() {
                    "size" => {
                        if !text.is_empty()
                            && let Some(f) = cur_file.as_mut()
                            && let Ok(sz) = text.parse::<u64>()
                        {
                            f.size = Some(sz);
                        }
                    }
                    "file" => {
                        if let Some(mut f) = cur_file.take() {
                            f.hashes.sort_by(|a, b| {
                                b.algorithm
                                    .strength_rank()
                                    .cmp(&a.algorithm.strength_rank())
                            });
                            f.metaurls.sort_by_key(|m| m.priority);
                            files.push(f);
                        }
                    }
                    "pieces" => {
                        if let (Some(f), Some(algo)) = (cur_file.as_mut(), cur_pieces_algo)
                            && cur_pieces_len > 0
                            && !cur_pieces_hashes.is_empty()
                        {
                            let mut items = std::mem::take(&mut cur_pieces_hashes);
                            if items.iter().all(|(idx, _)| idx.is_some()) {
                                items.sort_by_key(|(idx, _)| idx.unwrap_or(0));
                            }
                            f.pieces = Some(MetalinkPieces {
                                length: cur_pieces_len,
                                algorithm: algo,
                                hashes: items.into_iter().map(|(_, cs)| cs).collect(),
                            });
                        }
                        in_pieces = false;
                        cur_pieces_algo = None;
                    }
                    "hash" => {
                        if !text.is_empty() {
                            if in_pieces {
                                if let Some(algo) = cur_pieces_algo.or(cur_hash_algo) {
                                    cur_pieces_hashes
                                        .push((cur_hash_piece_idx, Checksum::new(algo, text)));
                                }
                            } else if let (Some(f), Some(algo)) = (cur_file.as_mut(), cur_hash_algo)
                            {
                                f.hashes.push(Checksum::new(algo, text));
                            }
                        }
                        cur_hash_algo = None;
                        cur_hash_piece_idx = None;
                    }
                    "url" => {
                        if let (Some(f), Some(mut u)) = (cur_file.as_mut(), cur_url.take()) {
                            if !text.is_empty() {
                                u.url = text;
                            }
                            if !u.url.is_empty() {
                                if u.protocol.is_none()
                                    && let Ok(parsed) = url::Url::parse(&u.url)
                                {
                                    u.protocol = Some(parsed.scheme().to_ascii_lowercase());
                                }
                                f.urls.push(u);
                            }
                        }
                    }
                    "metaurl" => {
                        if let (Some(f), Some(mut mu)) = (cur_file.as_mut(), cur_metaurl.take()) {
                            if !text.is_empty() {
                                mu.url = text;
                            }
                            if !mu.url.is_empty() {
                                f.metaurls.push(mu);
                            }
                        }
                    }
                    _ => {}
                }
                active_tag.clear();
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(StacyError::Metalink(format!("XML parse error: {e}")));
            }
            _ => {}
        }
        buf.clear();
    }

    if files.is_empty() {
        return Err(StacyError::Metalink(
            "Metalink document contains no <file> entries".to_string(),
        ));
    }

    Ok(MetalinkDocument { files })
}

fn local_name(raw: &str) -> String {
    raw.rsplit(':').next().unwrap_or(raw).to_ascii_lowercase()
}

fn attr_str(e: &quick_xml::events::BytesStart<'_>, key: &str) -> Option<String> {
    for attr in e.attributes().flatten() {
        if attr.key.as_ref() == key {
            return attr
                .normalized_value(quick_xml::XmlVersion::default())
                .ok()
                .map(|c| c.into_owned());
        }
    }
    None
}
