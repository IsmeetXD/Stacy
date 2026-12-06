#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = stacy_bt::decode(data);
    let _ = stacy_bt::TorrentMeta::from_bytes(data);
    let _ = stacy_bt::parse_http_tracker_response(data);
});
