//! A self-signed ECDSA P-256 certificate for the tests' TLS server: `driver.rs` and `tests/loopback.rs` both include
//! this file.

use tlskit::hash::Hash;
use tlskit::sha2::Sha256;
use tlskit::{ecdsa, p256};

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    match content.len() {
        n if n < 0x80 => v.push(u8::try_from(n).unwrap()),
        n if n < 0x100 => v.extend([0x81, u8::try_from(n).unwrap()]),
        n => v.extend([
            0x82,
            u8::try_from(n >> 8).unwrap(),
            u8::try_from(n & 0xff).unwrap(),
        ]),
    }
    v.extend_from_slice(content);
    v
}

fn name(cn: &str) -> Vec<u8> {
    let atv = tlv(
        0x30,
        &[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, cn.as_bytes())].concat(),
    );
    tlv(0x30, &tlv(0x31, &atv))
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut a = [0u8; 32];
    a.copy_from_slice(Sha256::digest(data).as_bytes());
    a
}

pub fn der_sign(key: &p256::SecretKey, content: &[u8], nonce: &[u8; 32]) -> Vec<u8> {
    let sig = ecdsa::p256::sign_with_nonce(key, &sha256(content), nonce).unwrap();
    ecdsa::p256::encode_der(&sig).unwrap()
}

/// A self-signed X.509 v3 certificate for `key`, by hand: this crate has no certificate writer.
pub fn self_signed(key: &p256::SecretKey, cn: &str, nonce: &[u8; 32]) -> Vec<u8> {
    let ecdsa_sha256 = tlv(
        0x30,
        &tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
    );
    let spki_alg = tlv(
        0x30,
        &[
            tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
            tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
        ]
        .concat(),
    );
    let mut bits = vec![0u8];
    bits.extend_from_slice(&key.public_key().to_sec1_uncompressed());
    let spki = tlv(0x30, &[spki_alg, tlv(0x03, &bits)].concat());
    let validity = tlv(
        0x30,
        &[tlv(0x17, b"260101000000Z"), tlv(0x17, b"360101000000Z")].concat(),
    );
    let tbs = tlv(
        0x30,
        &[
            tlv(0xa0, &tlv(0x02, &[2])),
            tlv(0x02, &[0x01, 0x23]),
            ecdsa_sha256.clone(),
            name(cn),
            validity,
            name(cn),
            spki,
        ]
        .concat(),
    );
    let mut sig_bits = vec![0u8];
    sig_bits.extend(der_sign(key, &tbs, nonce));
    tlv(0x30, &[tbs, ecdsa_sha256, tlv(0x03, &sig_bits)].concat())
}
