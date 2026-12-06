#![no_main]

use libfuzzer_sys::fuzz_target;
use stacy_bt::wire::{
    Handshake, PeerMessage, decode_bitfield, decode_ext_handshake, decode_ut_metadata_msg,
    decode_ut_pex_added,
};

fuzz_target!(|data: &[u8]| {
    let _ = PeerMessage::decode_frame(data);
    if let Ok(hs_arr) = <&[u8; 68]>::try_from(data) {
        let _ = Handshake::decode(hs_arr);
    }
    let _ = decode_ext_handshake(data);
    let _ = decode_ut_metadata_msg(data);
    let _ = decode_ut_pex_added(data);
    let _ = decode_bitfield(data, data.len().saturating_mul(8).min(4096));
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = stacy_bt::MagnetLink::parse(s);
    }
});
