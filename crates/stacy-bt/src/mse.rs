use std::pin::Pin;
use std::task::{Context, Poll};

use num_bigint::BigUint;
use rand::RngExt;
use stacy_core::{Result, StacyError, sha1_raw};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

/// Standard 768-bit BitTorrent MSE/PSE Diffie-Hellman prime (big-endian hex).
const DH_PRIME_HEX: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A63A36210000000000090563";
const VC: [u8; 8] = [0u8; 8];
const CRYPTO_RC4: u32 = 0x02;

#[derive(Clone)]
pub struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    pub fn new(key: &[u8]) -> Self {
        let mut s = [0u8; 256];
        for (idx, val) in s.iter_mut().enumerate() {
            *val = idx as u8;
        }
        let mut j: u8 = 0;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j as usize);
        }
        let mut rc4 = Self { s, i: 0, j: 0 };
        let mut discard = [0u8; 1024];
        rc4.apply(&mut discard);
        rc4
    }

    pub fn apply(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.s[self.i as usize]);
            self.s.swap(self.i as usize, self.j as usize);
            let k =
                self.s[(self.s[self.i as usize].wrapping_add(self.s[self.j as usize])) as usize];
            *b ^= k;
        }
    }
}

pub enum PeerStream {
    Plain(TcpStream),
    Encrypted {
        stream: TcpStream,
        enc: Box<Rc4>,
        dec: Box<Rc4>,
    },
}

impl AsyncRead for PeerStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Encrypted { stream, dec, .. } => {
                let before = buf.filled().len();
                let res = Pin::new(stream).poll_read(cx, buf);
                if let Poll::Ready(Ok(())) = &res {
                    let after = buf.filled().len();
                    if after > before {
                        dec.apply(&mut buf.filled_mut()[before..after]);
                    }
                }
                res
            }
        }
    }
}

impl AsyncWrite for PeerStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Encrypted { stream, enc, .. } => {
                let mut encrypted = buf.to_vec();
                let mut snapshot = enc.clone();
                snapshot.apply(&mut encrypted);
                match Pin::new(stream).poll_write(cx, &encrypted) {
                    Poll::Ready(Ok(n)) => {
                        let mut adv = buf[..n].to_vec();
                        enc.apply(&mut adv);
                        Poll::Ready(Ok(n))
                    }
                    other => other,
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Encrypted { stream, .. } => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Encrypted { stream, .. } => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

fn dh_prime() -> BigUint {
    BigUint::parse_bytes(DH_PRIME_HEX.as_bytes(), 16).expect("valid DH prime")
}

fn dh_keypair() -> (BigUint, [u8; 96]) {
    let p = dh_prime();
    let g = BigUint::from(2u8);
    let mut priv_bytes = [0u8; 20];
    rand::rng().fill(&mut priv_bytes);
    let xa = BigUint::from_bytes_be(&priv_bytes);
    let ya = g.modpow(&xa, &p);
    (xa, to_96_bytes(&ya))
}

fn dh_shared_secret(priv_exp: &BigUint, peer_pub: &[u8; 96]) -> [u8; 96] {
    let p = dh_prime();
    let yb = BigUint::from_bytes_be(peer_pub);
    let s = yb.modpow(priv_exp, &p);
    to_96_bytes(&s)
}

fn to_96_bytes(n: &BigUint) -> [u8; 96] {
    let raw = n.to_bytes_be();
    let mut out = [0u8; 96];
    let start = 96usize.saturating_sub(raw.len());
    let src_start = raw.len().saturating_sub(96);
    out[start..].copy_from_slice(&raw[src_start..]);
    out
}

fn derive_keys(s: &[u8; 96], info_hash: &[u8; 20], initiator: bool) -> (Rc4, Rc4) {
    let mut buf_a = Vec::with_capacity(4 + 96 + 20);
    buf_a.extend_from_slice(b"keyA");
    buf_a.extend_from_slice(s);
    buf_a.extend_from_slice(info_hash);
    let key_a = sha1_raw(&buf_a);

    let mut buf_b = Vec::with_capacity(4 + 96 + 20);
    buf_b.extend_from_slice(b"keyB");
    buf_b.extend_from_slice(s);
    buf_b.extend_from_slice(info_hash);
    let key_b = sha1_raw(&buf_b);

    if initiator {
        (Rc4::new(&key_a), Rc4::new(&key_b))
    } else {
        (Rc4::new(&key_b), Rc4::new(&key_a))
    }
}

fn hash_req(prefix: &[u8], data: &[u8]) -> [u8; 20] {
    let mut v = Vec::with_capacity(prefix.len() + data.len());
    v.extend_from_slice(prefix);
    v.extend_from_slice(data);
    sha1_raw(&v)
}

/// Performs an outbound BitTorrent MSE/PSE RC4 handshake.
pub async fn negotiate_outbound_mse(
    mut stream: TcpStream,
    info_hash: &[u8; 20],
) -> Result<PeerStream> {
    let (xa, ya_bytes) = dh_keypair();
    let pad_len = rand::rng().random_range(0..=64usize);
    let mut pad = vec![0u8; pad_len];
    rand::rng().fill(&mut pad[..]);

    let mut pe1 = Vec::with_capacity(96 + pad_len);
    pe1.extend_from_slice(&ya_bytes);
    pe1.extend_from_slice(&pad);
    stream.write_all(&pe1).await?;
    stream.flush().await?;

    let mut yb_bytes = [0u8; 96];
    stream.read_exact(&mut yb_bytes).await?;
    let s = dh_shared_secret(&xa, &yb_bytes);

    let (mut enc, mut dec) = derive_keys(&s, info_hash, true);

    let req1_hash = hash_req(b"req1", &s);
    let req2_hash = hash_req(b"req2", info_hash);
    let req3_hash = hash_req(b"req3", &s);
    let mut xor_hash = [0u8; 20];
    for i in 0..20 {
        xor_hash[i] = req2_hash[i] ^ req3_hash[i];
    }

    let mut enc_block = Vec::with_capacity(8 + 4 + 2 + 2);
    enc_block.extend_from_slice(&VC);
    enc_block.extend_from_slice(&CRYPTO_RC4.to_be_bytes());
    enc_block.extend_from_slice(&0u16.to_be_bytes()); // padC len = 0
    enc_block.extend_from_slice(&0u16.to_be_bytes()); // IA len = 0
    enc.apply(&mut enc_block);

    let mut pe3 = Vec::with_capacity(20 + 20 + enc_block.len());
    pe3.extend_from_slice(&req1_hash);
    pe3.extend_from_slice(&xor_hash);
    pe3.extend_from_slice(&enc_block);
    stream.write_all(&pe3).await?;
    stream.flush().await?;

    // Responder sends: ENCRYPT(VC[8] || crypto_select[4] || len(padD)[2] || padD)
    // Peer may send padding after yb_bytes before ENCRYPT(VC). Synchronize by scanning up to 512 bytes for encrypted VC.
    let mut probe_enc_vc = [0u8; 8];
    let mut dec_probe = dec.clone();
    dec_probe.apply(&mut probe_enc_vc);

    let mut window = Vec::with_capacity(528);
    let mut byte = [0u8; 1];
    let mut found = false;
    for _ in 0..528 {
        stream.read_exact(&mut byte).await?;
        window.push(byte[0]);
        if window.len() >= 8 && window[window.len() - 8..] == probe_enc_vc {
            found = true;
            break;
        }
    }
    if !found {
        return Err(StacyError::Protocol(
            "MSE sync failed on responder VC".to_string(),
        ));
    }
    // Advance real dec past VC
    let mut vc_plain = [0u8; 8];
    dec.apply(&mut vc_plain);

    let mut hdr = [0u8; 6];
    stream.read_exact(&mut hdr).await?;
    dec.apply(&mut hdr);
    let crypto_sel = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    if (crypto_sel & CRYPTO_RC4) == 0 {
        return Err(StacyError::Protocol(
            "MSE peer rejected RC4 encryption".to_string(),
        ));
    }
    let pad_d_len = u16::from_be_bytes([hdr[4], hdr[5]]) as usize;
    if pad_d_len > 512 {
        return Err(StacyError::Protocol("MSE padD too long".to_string()));
    }
    if pad_d_len > 0 {
        let mut pad_d = vec![0u8; pad_d_len];
        stream.read_exact(&mut pad_d).await?;
        dec.apply(&mut pad_d);
    }

    Ok(PeerStream::Encrypted {
        stream,
        enc: Box::new(enc),
        dec: Box::new(dec),
    })
}

/// Performs an inbound BitTorrent MSE/PSE RC4 handshake.
pub async fn negotiate_inbound_mse(
    mut stream: TcpStream,
    info_hash: &[u8; 20],
) -> Result<PeerStream> {
    let mut ya_bytes = [0u8; 96];
    stream.read_exact(&mut ya_bytes).await?;

    let (xb, yb_bytes) = dh_keypair();
    stream.write_all(&yb_bytes).await?;
    stream.flush().await?;

    let s = dh_shared_secret(&xb, &ya_bytes);
    let req1_hash = hash_req(b"req1", &s);

    // Scan up to 532 bytes for req1_hash
    let mut window = Vec::with_capacity(532);
    let mut byte = [0u8; 1];
    let mut found = false;
    for _ in 0..532 {
        stream.read_exact(&mut byte).await?;
        window.push(byte[0]);
        if window.len() >= 20 && window[window.len() - 20..] == req1_hash {
            found = true;
            break;
        }
    }
    if !found {
        return Err(StacyError::Protocol("MSE req1 sync failed".to_string()));
    }

    let mut xor_hash = [0u8; 20];
    stream.read_exact(&mut xor_hash).await?;
    let req2_expected = hash_req(b"req2", info_hash);
    let req3 = hash_req(b"req3", &s);
    let mut expected_xor = [0u8; 20];
    for i in 0..20 {
        expected_xor[i] = req2_expected[i] ^ req3[i];
    }
    if xor_hash != expected_xor {
        return Err(StacyError::Protocol("MSE info_hash mismatch".to_string()));
    }

    let (mut enc, mut dec) = derive_keys(&s, info_hash, false);
    let mut fixed = [0u8; 14];
    stream.read_exact(&mut fixed).await?;
    dec.apply(&mut fixed);
    if fixed[..8] != VC {
        return Err(StacyError::Protocol("MSE invalid VC".to_string()));
    }
    let crypto_provide = u32::from_be_bytes([fixed[8], fixed[9], fixed[10], fixed[11]]);
    if (crypto_provide & CRYPTO_RC4) == 0 {
        return Err(StacyError::Protocol(
            "MSE initiator did not offer RC4".to_string(),
        ));
    }
    let pad_c_len = u16::from_be_bytes([fixed[12], fixed[13]]) as usize;
    if pad_c_len > 512 {
        return Err(StacyError::Protocol("MSE padC too long".to_string()));
    }
    if pad_c_len > 0 {
        let mut pad_c = vec![0u8; pad_c_len];
        stream.read_exact(&mut pad_c).await?;
        dec.apply(&mut pad_c);
    }

    let mut ia_len_buf = [0u8; 2];
    stream.read_exact(&mut ia_len_buf).await?;
    dec.apply(&mut ia_len_buf);
    let ia_len = u16::from_be_bytes(ia_len_buf) as usize;
    if ia_len > 0 {
        let mut ia = vec![0u8; ia_len];
        stream.read_exact(&mut ia).await?;
        dec.apply(&mut ia);
    }

    let mut pe4 = Vec::with_capacity(14);
    pe4.extend_from_slice(&VC);
    pe4.extend_from_slice(&CRYPTO_RC4.to_be_bytes());
    pe4.extend_from_slice(&0u16.to_be_bytes());
    enc.apply(&mut pe4);
    stream.write_all(&pe4).await?;
    stream.flush().await?;

    Ok(PeerStream::Encrypted {
        stream,
        enc: Box::new(enc),
        dec: Box::new(dec),
    })
}
