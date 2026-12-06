#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = stacy_core::parse_digest_header(s);
        let _ = stacy_core::sanitize_relative_path(s);
        let _ = stacy_core::sanitize_filename(s);
        let _ = stacy_core::Checksum::parse(s);
        let _ = stacy_core::parse_netrc(s);
        let _ = stacy_core::parse_speed_limit(s);
    }
});
