//! Standard RDP Security (MS-RDPBCGR 5.3). Vector provenance:
//!
//! * SPEC: MS-RDPBCGR 4.1.4 (the Server Security Data with a real proprietary certificate and
//!   its signature, verified here with the Terminal Services key of 5.3.3.1.1), 4.1.9 (Security
//!   Exchange), 4.1.10 (header only), 4.8 and 4.9 (the key pairs and sample inputs of the Java
//!   listings), 5.3.5.2 (the 168-to-192-bit expansion example), RFC 3174 (SHA-1), RFC 2202
//!   (HMAC-SHA1), RFC 6229 (RC4).
//! * DERIVED: the session keys, MAC signatures, ciphertexts and the key update were computed by
//!   an independent re-implementation of the 5.3.5.1, 5.3.6.1 and 5.3.7.1 formulas in Python
//!   (`hashlib` for MD5 and SHA-1, `pow` for the big integers). Same reading of the text, other
//!   code. The specification publishes no session key for any of its dumps: 4.1.10's ciphertext
//!   was made with a client random that 4.1.9 only gives encrypted under a key whose private
//!   half is not published, so it cannot be decrypted here.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::many_single_char_names
)]

use rdpkit::Error;
use rdpkit::credssp::crypto::Rc4;
use rdpkit::info::{
    HeaderForm, Mac, SEC_ENCRYPT, SEC_INFO_PKT, SEC_SECURE_CHECKSUM, SecurityExchange,
    SecurityHeader,
};
use rdpkit::security::{
    Des, EncryptionMethod, ProprietaryCertificate, Role, RsaPrivateKey, RsaPublicKey,
    SaltedCountMode, SecurityContext, TripleDes, certificate_signing_block, derive_fips_keys,
    derive_session_keys, expand_fips_key, fips_signature, hmac_sha1, mac_signature, sha1,
    terminal_services_signing_key,
};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

fn arr32(s: &str) -> [u8; 32] {
    hex(s).try_into().unwrap()
}

fn to_hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut acc, x| {
        write!(acc, "{x:02x}").unwrap();
        acc
    })
}

// 4.1.4: TS_UD_SC_SEC1::serverRandom and ::serverCertificate (184 octets), verbatim.
const SERVER_RANDOM: &str = "10 11 77 20 30 61 0a 12 e4 34 a1 1e f2 c3 9f 31
7d a4 5f 01 89 34 96 e0 ff 11 08 69 7f 1a c3 d2";
const SERVER_CERT: &str = "
01 00 00 00 01 00 00 00 01 00 00 00 06 00 5c 00
52 53 41 31 48 00 00 00 00 02 00 00 3f 00 00 00
01 00 01 00 cb 81 fe ba 6d 61 c3 55 05 d5 5f 2e
87 f8 71 94 d6 f1 a5 cb f1 5f 0c 3d f8 70 02 96
c4 fb 9b c8 3c 2d 55 ae e8 ff 32 75 ea 68 79 e5
a2 01 fd 31 a0 b1 1f 55 a6 1f c1 f6 d1 83 88 63
26 56 12 bc 00 00 00 00 00 00 00 00 08 00 48 00
e9 e1 d6 28 46 8b 4e f5 0a df fd ee 21 99 ac b4
e1 8f 5f 81 57 82 ef 9d 96 52 63 27 18 29 db b3
4a fd 9a da 42 ad b5 69 21 89 0e 1d c0 4c 1a a8
aa 71 3e 0f 54 b9 9a e4 99 68 3f 6c d6 76 84 61
00 00 00 00 00 00 00 00";

// 4.8: the 512-bit key pair and the sample client random.
const KEY48_MODULUS: &str = "
37 a8 70 fe 9a b9 a8 54 cb 98 79 44 7a b9 eb 38 06 ea 26 a1 47 ea 19 70 5d f3 52 88 70 21 b5 9e
50 b4 e1 f5 1a d8 2d 51 4d 1a ad 79 7c 89 46 b0 cc 66 74 02 d8 28 5d 9d d7 ca fc 60 0f 38 f9 b3";
const KEY48_D: &str = "
c1 07 e7 d4 d3 38 8d 36 f5 9e 8b 96 0d 55 65 08 28 25 a3 2e c7 68 d6 44 85 2d 32 f6 72 a8 9b ba
5e 82 82 f0 5c 0c eb 6b 12 6a a7 45 15 ce 41 e0 03 e5 e6 6d df fd 58 61 0b 07 a4 7b b3 f3 71 94";
const CLIENT_RANDOM: &str = "ff ee 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 ff";
// DERIVED: CLIENT_RANDOM ^ 0x10001 mod KEY48_MODULUS (Python pow), 64 octets little-endian.
const KEY48_CIPHERTEXT: &str = "c0129666be28607bb0b403feda386ab9399d10a276b88b4ce4259a229ee00134d4c13738b7ef500955c5b335179ebd9e45933cd85de67ca9c3702e18f2237109";

// 5.3.3.1.1: the TS private exponent (used only to sign the 4.9 sample).
const TS_D: &str = "
87 a7 19 32 da 11 87 55 58 00 16 16 25 65 68 f8 24 3e e6 fa e9 67 49 94 cf 92 cc 33 99 e8 08 60
17 9a 12 9f 24 dd b1 24 99 c7 3a b8 0a 7b 0d dd 35 07 79 17 0b 51 9b b3 c7 10 01 13 e7 3f f3 5f";
// 4.9: the sample "hash" block (63 octets).
const SIGN_BLOCK_49: &str = "f5 cc 18 ee 45 e9 4d a6 79 02 ca 76 51 33 e1 7f 00
ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff
ff ff ff ff ff ff ff ff ff ff ff ff ff 01";
// DERIVED: SIGN_BLOCK_49 ^ TS_D mod the TS modulus (Python pow).
const SIGNED_49: &str = "0fc43bc6e7f59ea76d1959c2598c9bac3a1d8c420f011aae69f87dfa9551a6ff9d75b67132cd35bfe6f36595bd3ae2f10d1319e6103519e22131e82900b7f70f";

// ---------------------------------------------------------------------------------------------
// Hashes and ciphers against their RFCs
// ---------------------------------------------------------------------------------------------

#[test]
fn sha1_matches_rfc3174_vectors() {
    assert_eq!(
        to_hex(&sha1(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    assert_eq!(
        to_hex(&sha1(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
    );
    assert_eq!(
        to_hex(&sha1(&vec![b'a'; 1_000_000])),
        "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
    );
    let block = b"01234567012345670123456701234567";
    let ten: Vec<u8> = block
        .iter()
        .chain(block)
        .copied()
        .cycle()
        .take(640)
        .collect();
    assert_eq!(
        to_hex(&sha1(&ten)),
        "dea356a2cddd90c7a7ecedc5ebb563934f460452"
    );
}

#[test]
fn hmac_sha1_matches_rfc2202_vectors() {
    assert_eq!(
        to_hex(&hmac_sha1(&[0x0b; 20], b"Hi There")),
        "b617318655057264e28bc0b6fb378c8ef146be00"
    );
    assert_eq!(
        to_hex(&hmac_sha1(b"Jefe", b"what do ya want for nothing?")),
        "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
    );
    assert_eq!(
        to_hex(&hmac_sha1(&[0xaa; 20], &[0xdd; 50])),
        "125d7342b9ac11cd91a39af48aa17b4f63f175d3"
    );
    // key longer than the block size
    assert_eq!(
        to_hex(&hmac_sha1(
            &[0xaa; 80],
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        )),
        "aa4ae5e15272d00e95705637ce8a3b55ed402112"
    );
}

#[test]
fn rc4_primitive_matches_rfc6229() {
    // key 0x0102030405, stream offset 0
    let ks = Rc4::new(&[1, 2, 3, 4, 5]).apply(&[0; 16]);
    assert_eq!(to_hex(&ks), "b2396305f03dc027ccc3524a0a1118a8");
}

#[test]
fn fips_key_expansion_matches_the_5_3_5_2_example() {
    // The text shows only the first five octets: D1 5E C4 7E DA -> 51 3D 10 76 26 (after parity).
    let mut k = [0u8; 21];
    k[..5].copy_from_slice(&[0xD1, 0x5E, 0xC4, 0x7E, 0xDA]);
    let out = expand_fips_key(&k);
    assert_eq!(&out[..5], &[0x51, 0x3D, 0x10, 0x76, 0x26]);
    for b in out {
        assert_eq!(b.count_ones() % 2, 1, "odd parity");
    }
}

#[test]
fn fips_keys_are_symmetric_and_the_signature_is_an_hmac_prefix() {
    let keys = derive_fips_keys(&arr32(CLIENT_RANDOM), &arr32(SERVER_RANDOM));
    assert_ne!(keys.client_to_server, keys.server_to_client);
    for b in keys.client_to_server.iter().chain(&keys.server_to_client) {
        assert_eq!(b.count_ones() % 2, 1);
    }
    let sig = fips_signature(&keys.hmac, b"data", 7);
    let full = hmac_sha1(
        &keys.hmac,
        &[b"data".as_slice(), &7u32.to_le_bytes()].concat(),
    );
    assert_eq!(sig, full[..8]);
    // derive_session_keys is the non-FIPS derivation; the FIPS context is built from
    // derive_fips_keys.
    assert_eq!(
        SecurityContext::new(Role::Client, EncryptionMethod::Fips, &[1; 32], &[2; 32])
            .unwrap()
            .method(),
        EncryptionMethod::Fips
    );
    assert!(derive_session_keys(EncryptionMethod::Fips, &[1; 32], &[2; 32]).is_err());
}

// ---------------------------------------------------------------------------------------------
// RSA, the certificate and the Security Exchange
// ---------------------------------------------------------------------------------------------

#[test]
fn server_certificate_of_4_1_4_parses_and_its_signature_verifies() {
    let cert = ProprietaryCertificate::parse(&hex(SERVER_CERT)).unwrap();
    assert!(!cert.temporary);
    assert_eq!(cert.public_key.bit_len(), 512);
    assert_eq!(cert.public_key.exponent(), 0x0001_0001);
    cert.verify_signature().unwrap();
}

#[test]
fn certificate_signature_fails_when_anything_signed_changes() {
    let good = hex(SERVER_CERT);
    // one bit of the modulus
    let mut c = good.clone();
    c[40] ^= 1;
    assert!(
        ProprietaryCertificate::parse(&c)
            .unwrap()
            .verify_signature()
            .is_err()
    );
    // the t bit of dwVersion is part of the signed first field
    let mut c = good.clone();
    c[3] |= 0x80;
    let cert = ProprietaryCertificate::parse(&c).unwrap();
    assert!(cert.temporary);
    assert!(cert.verify_signature().is_err());
    // one bit of the signature
    let mut c = good;
    c[120] ^= 0x10;
    assert!(
        ProprietaryCertificate::parse(&c)
            .unwrap()
            .verify_signature()
            .is_err()
    );
}

#[test]
fn certificate_parse_rejects_malformed_input_without_panicking() {
    let good = hex(SERVER_CERT);
    for n in 0..good.len() {
        assert!(
            ProprietaryCertificate::parse(&good[..n]).is_err(),
            "prefix {n}"
        );
    }
    let mut c = good.clone();
    c.push(0);
    assert!(ProprietaryCertificate::parse(&c).is_err());
    let mut c = good.clone();
    c[0] = 2;
    assert_eq!(
        ProprietaryCertificate::parse(&c).unwrap_err(),
        Error::Unsupported("X.509 certificate chain")
    );
    let mut c = good.clone();
    c[0] = 3;
    assert!(matches!(
        ProprietaryCertificate::parse(&c),
        Err(Error::Invalid(_))
    ));
    for (idx, v) in [(4usize, 2u8), (8, 2), (12, 7), (16, 0x53), (24, 0xff)] {
        let mut c = good.clone();
        c[idx] = v;
        assert!(ProprietaryCertificate::parse(&c).is_err(), "byte {idx}");
    }
    // bitlen 0, huge bitlen
    for bitlen in [0u32, 0xffff_fff8, 256] {
        let mut c = good.clone();
        c[24..28].copy_from_slice(&bitlen.to_le_bytes());
        assert!(ProprietaryCertificate::parse(&c).is_err());
    }
    // non-zero modulus padding
    let mut c = good;
    c[16 + 20 + 64] = 1;
    assert!(ProprietaryCertificate::parse(&c).is_err());
}

#[test]
fn terminal_services_key_is_valid_and_signs_the_4_9_sample() {
    let ts = terminal_services_signing_key();
    assert_eq!(ts.bit_len(), 512);
    assert_eq!(ts.exponent(), 0xc088_7b5b);
    let private = RsaPrivateKey::new(ts.modulus(), &hex(TS_D)).unwrap();
    let block = hex(SIGN_BLOCK_49);
    let sig = private.private_op(&block).unwrap();
    assert_eq!(to_hex(&sig), SIGNED_49);
    // verification (encryption with the public key) recovers the block
    let back = ts.public_op(&sig).unwrap();
    assert_eq!(&back[..63], &block[..]);
    assert_eq!(back[63], 0);
}

#[test]
fn certificate_signing_block_has_the_5_3_3_1_2_layout() {
    let b = certificate_signing_block(b"anything");
    assert_eq!(b[16], 0);
    assert!(b[17..62].iter().all(|x| *x == 0xff));
    assert_eq!(b[62], 1);
    // equals the 4.9 sample's fill
    assert_eq!(&hex(SIGN_BLOCK_49)[16..], &b[16..]);
}

#[test]
fn rsa_encrypts_the_4_8_client_random() {
    let modulus = hex(KEY48_MODULUS);
    let public = RsaPublicKey::new(&modulus, 0x0001_0001).unwrap();
    let enc = public.encrypt_client_random(&arr32(CLIENT_RANDOM)).unwrap();
    assert_eq!(enc.len(), 72, "bitlen / 8 + 8");
    assert_eq!(&enc[64..], &[0; 8]);
    assert_eq!(to_hex(&enc[..64]), KEY48_CIPHERTEXT);
    let private = RsaPrivateKey::new(&modulus, &hex(KEY48_D)).unwrap();
    assert_eq!(
        private.decrypt_client_random(&enc).unwrap(),
        arr32(CLIENT_RANDOM)
    );
    // also without the padding
    assert_eq!(
        private.decrypt_client_random(&enc[..64]).unwrap(),
        arr32(CLIENT_RANDOM)
    );
    // a wrong length or a wrong padding is refused
    assert!(private.decrypt_client_random(&enc[..63]).is_err());
    let mut bad = enc;
    bad[70] = 1;
    assert!(private.decrypt_client_random(&bad).is_err());
}

#[test]
fn rsa_refuses_bad_moduli_and_operands() {
    let modulus = hex(KEY48_MODULUS);
    assert!(RsaPublicKey::new(&modulus[..60], 65537).is_err());
    assert!(RsaPublicKey::new(&[0xff; 260], 65537).is_err());
    let mut even = modulus.clone();
    even[0] &= 0xfe;
    assert!(RsaPublicKey::new(&even, 65537).is_err());
    // a zero top octet is allowed (the specification fixes the octet count, not the top bit)
    let mut zero_top = modulus.clone();
    zero_top[63] = 0;
    assert!(RsaPublicKey::new(&zero_top, 65537).is_ok());
    // but a modulus of 1 is not
    let mut one = vec![0u8; 64];
    one[0] = 1;
    assert!(RsaPublicKey::new(&one, 65537).is_err());
    assert!(RsaPublicKey::new(&modulus, 2).is_err());
    assert!(RsaPrivateKey::new(&modulus, &[0; 64]).is_err());
    assert!(RsaPrivateKey::new(&modulus, &[1; 65]).is_err());
    let public = RsaPublicKey::new(&modulus, 65537).unwrap();
    // an operand equal to the modulus, and a too-long one
    assert!(public.public_op(&modulus).is_err());
    assert!(public.public_op(&[0; 65]).is_err());
}

#[test]
fn rsa_handles_1024_and_2048_bit_moduli() {
    // m^e mod n with e = 3 and a small message equals m^3 when m^3 < n: a check that needs no
    // second implementation. 0x20001 ^ 3 = 0x8_0006_0001_0000_0001 would be wrong; use 5^3.
    for bytes in [128usize, 256] {
        let mut n = vec![0xffu8; bytes];
        n[0] = 0xfd; // odd, large
        let public = RsaPublicKey::new(&n, 3).unwrap();
        let out = public.public_op(&[5]).unwrap();
        assert_eq!(out.len(), bytes);
        assert_eq!(out[0], 125);
        assert!(out[1..].iter().all(|b| *b == 0));
        // 2^16 cubed = 2^48: crosses limb boundaries
        let out = public.public_op(&[0, 0, 1]).unwrap();
        assert_eq!(&out[..8], &[0, 0, 0, 0, 0, 0, 1, 0]);
        assert!(out[8..].iter().all(|b| *b == 0));
    }
}

#[test]
fn security_exchange_carries_the_encrypted_client_random() {
    let public = RsaPublicKey::new(&hex(KEY48_MODULUS), 0x0001_0001).unwrap();
    let pdu = public
        .security_exchange(&arr32(CLIENT_RANDOM), true)
        .unwrap();
    let bytes = pdu.encode().unwrap();
    // same shape as 4.1.9: flags 0x0201, flagsHi 0, length 0x48, 64 + 8 octets
    assert_eq!(&bytes[..8], &[0x01, 0x02, 0, 0, 0x48, 0, 0, 0]);
    assert_eq!(bytes.len(), 8 + 72);
    assert_eq!(SecurityExchange::decode(&bytes).unwrap(), pdu);
}

#[test]
fn security_exchange_dump_of_4_1_9_fits_the_certificate_of_4_1_4() {
    let dump = hex("01 02 00 00 48 00 00 00 91 ac 0c 8f 64 8c 39 f4 e7 ff
0a 3b 79 11 5c 13 51 2a cb 72 8f 9d b7 42 2e f7 08 4c 8e ae 55 99 62 d2 81 81 e4 66 c8 05 ea d4
73 06 3f c8 5f af 2a fd fc f1 64 b3 3f 0a 15 1d db 2c 10 9d 30 11 00 00 00 00 00 00 00 00");
    let pdu = SecurityExchange::decode(&dump).unwrap();
    assert!(pdu.license_encrypt);
    let cert = ProprietaryCertificate::parse(&hex(SERVER_CERT)).unwrap();
    assert_eq!(
        pdu.encrypted_client_random.len(),
        cert.public_key.bit_len() / 8
    );
    // the ciphertext is a valid residue modulo the certificate's modulus (public_op refuses
    // anything not below it)
    cert.public_key
        .public_op(&pdu.encrypted_client_random)
        .unwrap();
}

// ---------------------------------------------------------------------------------------------
// Session keys, MAC, RC4 and the key update (DERIVED vectors, see the header)
// ---------------------------------------------------------------------------------------------

struct Vector {
    method: EncryptionMethod,
    mac: &'static str,
    client_enc: &'static str,
    server_enc: &'static str,
    // (salted, packet 0, packet 4096)
    packets: [(bool, &'static str, &'static str); 2],
}

fn vectors() -> [Vector; 3] {
    [
        Vector {
            method: EncryptionMethod::Bit128,
            mac: "ec531a8b7aad52da47918d3e3ac7eb10",
            client_enc: "98d1265c3a1ba2469d7a2acfbc0fafd9",
            server_enc: "b99465830113eabd70a17644c9bc8a24",
            packets: [
                (
                    false,
                    "480000006d88655d8feb53f68e34ebe18b3fbdf96759ed623f9658786c7863b8abee3c56490c54864373391e",
                    "480000006d88655d8feb53f6acd79b3d7804ff03e1d2309d65673e8953412f08959450555c1445b678f47dab",
                ),
                (
                    true,
                    "48080000234b5cd6cb7b7c898e34ebe18b3fbdf96759ed623f9658786c7863b8abee3c56490c54864373391e",
                    "48080000e39f4456f874137eacd79b3d7804ff03e1d2309d65673e8953412f08959450555c1445b678f47dab",
                ),
            ],
        },
        Vector {
            method: EncryptionMethod::Bit56,
            mac: "d1531a8b7aad52da",
            client_enc: "d1d1265c3a1ba246",
            server_enc: "d19465830113eabd",
            packets: [
                (
                    false,
                    "4800000093b2b6a35faca0324377955f6978f73f46fd327c078a2b27bc2e0e3221cc6c5e3efd9a2fb0cae70e",
                    "4800000093b2b6a35faca0322ac0f792702c5a2f8d60cb2bd272551bddf7d765a43bd0bb98594d92d369aafa",
                ),
                (
                    true,
                    "4808000092d1babd097c83234377955f6978f73f46fd327c078a2b27bc2e0e3221cc6c5e3efd9a2fb0cae70e",
                    "4808000022b3db7596728f732ac0f792702c5a2f8d60cb2bd272551bddf7d765a43bd0bb98594d92d369aafa",
                ),
            ],
        },
        Vector {
            method: EncryptionMethod::Bit40,
            mac: "d1269e8b7aad52da",
            client_enc: "d1269e5c3a1ba246",
            server_enc: "d1269e830113eabd",
            packets: [
                (
                    false,
                    "4800000069c2127a5b114ea7696c0fe256467053b1d3542828126133c5a39ad116e10f145b24d1303cac7561",
                    "4800000069c2127a5b114ea7ef90398ed74d449ae43df95df9bcac899c1fff334e988258e4b127c5d3ca6e0c",
                ),
                (
                    true,
                    "4808000079bbd6f28709816f696c0fe256467053b1d3542828126133c5a39ad116e10f145b24d1303cac7561",
                    "4808000008d12a009d0893eaef90398ed74d449ae43df95df9bcac899c1fff334e988258e4b127c5d3ca6e0c",
                ),
            ],
        },
    ]
}

#[test]
fn session_keys_match_the_independent_derivation() {
    let (cr, sr) = (arr32(CLIENT_RANDOM), arr32(SERVER_RANDOM));
    for v in vectors() {
        let k = derive_session_keys(v.method, &cr, &sr).unwrap();
        assert_eq!(to_hex(k.mac_key()), v.mac, "{:?}", v.method);
        assert_eq!(to_hex(k.client_to_server_key()), v.client_enc);
        assert_eq!(to_hex(k.server_to_client_key()), v.server_enc);
    }
}

#[test]
fn key_strength_reductions_use_the_table_1_salts() {
    let (cr, sr) = (arr32(CLIENT_RANDOM), arr32(SERVER_RANDOM));
    let k128 = derive_session_keys(EncryptionMethod::Bit128, &cr, &sr).unwrap();
    let k56 = derive_session_keys(EncryptionMethod::Bit56, &cr, &sr).unwrap();
    let k40 = derive_session_keys(EncryptionMethod::Bit40, &cr, &sr).unwrap();
    assert_eq!(k128.mac_key().len(), 16);
    assert_eq!(k56.mac_key().len(), 8);
    assert_eq!(k56.mac_key()[0], 0xd1);
    assert_eq!(&k56.mac_key()[1..], &k128.mac_key()[1..8]);
    assert_eq!(&k40.mac_key()[..3], &[0xd1, 0x26, 0x9e]);
    assert_eq!(&k40.mac_key()[3..], &k128.mac_key()[3..8]);
}

#[test]
fn protected_packets_match_the_independent_derivation_and_the_key_update() {
    let (cr, sr) = (arr32(CLIENT_RANDOM), arr32(SERVER_RANDOM));
    let payload: Vec<u8> = (0..32).collect();
    for v in vectors() {
        for (salted, first, after_update) in v.packets {
            let mut client = SecurityContext::new(Role::Client, v.method, &cr, &sr).unwrap();
            let mut server = SecurityContext::new(Role::Server, v.method, &cr, &sr).unwrap();
            client.set_salted_mac(salted);
            let p0 = client.protect(SEC_INFO_PKT, &payload).unwrap();
            assert_eq!(to_hex(&p0), first, "{:?} salted={salted}", v.method);
            let (h, plain) = server.unprotect(&p0).unwrap();
            assert_eq!(plain, payload);
            assert_eq!(h.flags & SEC_SECURE_CHECKSUM != 0, salted);
            assert_eq!(h.flags & SEC_ENCRYPT, SEC_ENCRYPT);
            for _ in 1..4096 {
                let p = client.protect(SEC_INFO_PKT, &payload).unwrap();
                assert_eq!(server.unprotect(&p).unwrap().1, payload);
            }
            // the 4,097th packet is encrypted with the updated key
            let p = client.protect(SEC_INFO_PKT, &payload).unwrap();
            assert_eq!(to_hex(&p), after_update, "{:?} salted={salted}", v.method);
            assert_eq!(server.unprotect(&p).unwrap().1, payload);
        }
    }
}

#[test]
fn both_directions_work_and_use_different_keys() {
    let (cr, sr) = (arr32(CLIENT_RANDOM), arr32(SERVER_RANDOM));
    let mut client =
        SecurityContext::new(Role::Client, EncryptionMethod::Bit128, &cr, &sr).unwrap();
    let mut server =
        SecurityContext::new(Role::Server, EncryptionMethod::Bit128, &cr, &sr).unwrap();
    let c2s = client.protect(0, b"to the server").unwrap();
    let s2c = server.protect(0, b"to the client").unwrap();
    assert_eq!(server.unprotect(&c2s).unwrap().1, b"to the server");
    assert_eq!(client.unprotect(&s2c).unwrap().1, b"to the client");
    // the client cannot read its own packet back
    let mut other = SecurityContext::new(Role::Client, EncryptionMethod::Bit128, &cr, &sr).unwrap();
    let again = other.protect(0, b"to the server").unwrap();
    assert!(other.unprotect(&again).is_err());
    // a long run in both directions across two key updates
    for i in 0..9000u32 {
        let m = i.to_le_bytes();
        let p = client.protect(SEC_INFO_PKT, &m).unwrap();
        assert_eq!(server.unprotect(&p).unwrap().1, m);
        let p = server.protect(0, &m).unwrap();
        assert_eq!(client.unprotect(&p).unwrap().1, m);
    }
}

#[test]
fn salted_flag_of_the_packet_decides_how_it_is_verified() {
    let (cr, sr) = (arr32(CLIENT_RANDOM), arr32(SERVER_RANDOM));
    let mut client =
        SecurityContext::new(Role::Client, EncryptionMethod::Bit128, &cr, &sr).unwrap();
    let mut server =
        SecurityContext::new(Role::Server, EncryptionMethod::Bit128, &cr, &sr).unwrap();
    let a = client.protect(0, b"plain mac").unwrap();
    client.set_salted_mac(true);
    let b = client.protect(0, b"salted mac").unwrap();
    assert_eq!(server.unprotect(&a).unwrap().1, b"plain mac");
    assert_eq!(server.unprotect(&b).unwrap().1, b"salted mac");
    // clearing the flag on a salted packet breaks the MAC
    let mut client =
        SecurityContext::new(Role::Client, EncryptionMethod::Bit128, &cr, &sr).unwrap();
    let mut server =
        SecurityContext::new(Role::Server, EncryptionMethod::Bit128, &cr, &sr).unwrap();
    client.set_salted_mac(true);
    let mut p = client.protect(0, b"x").unwrap();
    p[1] &= !0x08;
    assert_eq!(
        server.unprotect(&p).unwrap_err(),
        Error::Invalid("MAC signature")
    );
}

#[test]
fn mac_signature_is_the_documented_construction() {
    // Re-derive the 5.3.6.1 construction from the primitives for one input.
    let key = [7u8; 16];
    let data = b"abc";
    let mut inner = key.to_vec();
    inner.extend_from_slice(&[0x36; 40]);
    inner.extend_from_slice(&3u32.to_le_bytes());
    inner.extend_from_slice(data);
    let sha = sha1(&inner);
    let mut outer = key.to_vec();
    outer.extend_from_slice(&[0x5c; 48]);
    outer.extend_from_slice(&sha);
    let md5 = rdpkit::credssp::crypto::md5(&outer);
    assert_eq!(mac_signature(&key, data, None).unwrap(), md5[..8]);
    assert_ne!(
        mac_signature(&key, data, Some(0)).unwrap(),
        mac_signature(&key, data, None).unwrap()
    );
    assert_ne!(
        mac_signature(&key, data, Some(0)).unwrap(),
        mac_signature(&key, data, Some(1)).unwrap()
    );
}

#[test]
fn the_4_1_10_security_header_decodes_as_a_non_fips_header() {
    let bytes = hex("48 00 00 00 45 ca 46 fa 5e a7 be bc 74 21");
    let (h, rest) = SecurityHeader::decode(&bytes, HeaderForm::NonFips).unwrap();
    assert_eq!(h.flags, SEC_INFO_PKT | SEC_ENCRYPT);
    assert_eq!(
        h.mac,
        Mac::NonFips(hex("45ca46fa5ea7bebc").try_into().unwrap())
    );
    assert_eq!(rest, [0x74, 0x21]);
}

// ---------------------------------------------------------------------------------------------
// Failure handling
// ---------------------------------------------------------------------------------------------

fn pair() -> (SecurityContext, SecurityContext) {
    let (cr, sr) = (arr32(CLIENT_RANDOM), arr32(SERVER_RANDOM));
    (
        SecurityContext::new(Role::Client, EncryptionMethod::Bit128, &cr, &sr).unwrap(),
        SecurityContext::new(Role::Server, EncryptionMethod::Bit128, &cr, &sr).unwrap(),
    )
}

#[test]
fn tampering_is_detected() {
    let payload = b"some payload bytes".to_vec();
    let (mut c, _) = pair();
    let good = c.protect(SEC_INFO_PKT, &payload).unwrap();
    // flip each octet after the flags in turn: ciphertext and signature octets must fail
    for i in 4..good.len() {
        let (_, mut s) = pair();
        let mut bad = good.clone();
        bad[i] ^= 0x01;
        assert_eq!(
            s.unprotect(&bad).unwrap_err(),
            Error::Invalid("MAC signature"),
            "octet {i}"
        );
    }
}

#[test]
fn truncated_and_unencrypted_input_is_handled() {
    let (mut c, mut s) = pair();
    let good = c.protect(0, b"hello").unwrap();
    for n in 0..12 {
        assert!(s.unprotect(&good[..n]).is_err(), "prefix {n}");
    }
    // a packet without SEC_ENCRYPT has a Basic header and passes through untouched
    let (h, rest) = s.unprotect(&[0x80, 0x00, 0x00, 0x00, 9, 8, 7]).unwrap();
    assert_eq!(h, SecurityHeader::basic(0x0080));
    assert_eq!(rest, [9, 8, 7]);
    // an empty encrypted payload is fine
    let (mut c, mut s) = pair();
    let p = c.protect(0, &[]).unwrap();
    assert_eq!(p.len(), 12);
    assert_eq!(s.unprotect(&p).unwrap().1, Vec::<u8>::new());
}

#[test]
fn arbitrary_bytes_never_panic() {
    let mut x = 0x1234_5678_9abc_def0u64;
    let (_, mut s) = pair();
    for _ in 0..2000 {
        x = x
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let len = usize::try_from((x >> 33) % 80).unwrap();
        let mut buf: Vec<u8> = (0..len)
            .map(|i| u8::try_from((x >> (i % 7 * 8)) & 0xff).unwrap())
            .collect();
        if buf.len() >= 2 && x & 1 == 0 {
            buf[0] |= 0x08;
        }
        let _ = s.unprotect(&buf);
        let _ = ProprietaryCertificate::parse(&buf);
        let _ = RsaPublicKey::from_blob(&buf);
    }
}

#[test]
fn rsa_public_key_blob_round_trips_from_the_certificate() {
    let cert = hex(SERVER_CERT);
    let key = RsaPublicKey::from_blob(&cert[16..16 + 92]).unwrap();
    assert_eq!(
        key,
        ProprietaryCertificate::parse(&cert).unwrap().public_key
    );
    let mut bad = cert[16..16 + 92].to_vec();
    bad[4] = 0x47; // keylen
    assert!(RsaPublicKey::from_blob(&bad).is_err());
    let mut bad = cert[16..16 + 92].to_vec();
    bad[12] = 0x40; // datalen
    assert!(RsaPublicKey::from_blob(&bad).is_err());
}

// ---------------------------------------------------------------------------------------------
// Redaction
// ---------------------------------------------------------------------------------------------

#[test]
fn key_material_is_redacted_in_debug_output() {
    let (cr, sr) = (arr32(CLIENT_RANDOM), arr32(SERVER_RANDOM));
    let keys = derive_session_keys(EncryptionMethod::Bit128, &cr, &sr).unwrap();
    let private = RsaPrivateKey::new(&hex(KEY48_MODULUS), &hex(KEY48_D)).unwrap();
    let fips = derive_fips_keys(&cr, &sr);
    let mut ctx = SecurityContext::new(Role::Client, EncryptionMethod::Bit128, &cr, &sr).unwrap();
    let mut shown = vec![
        format!("{keys:?}"),
        format!("{keys:#?}"),
        format!("{private:?}"),
        format!("{fips:?}"),
        format!("{ctx:?}"),
        format!("{ctx:#?}"),
    ];
    // errors carry fixed text only
    shown.push(format!(
        "{}",
        ctx.unprotect(&[0x08, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9])
            .unwrap_err()
    ));
    shown.push(format!(
        "{:?}",
        RsaPrivateKey::new(&[1; 64], &[0; 4]).unwrap_err()
    ));
    let secrets: Vec<String> = vec![
        to_hex(keys.mac_key()),
        to_hex(keys.client_to_server_key()),
        to_hex(keys.server_to_client_key()),
        KEY48_D
            .split_whitespace()
            .take(8)
            .collect::<Vec<_>>()
            .join(""),
        to_hex(&fips.hmac),
        to_hex(&fips.client_to_server),
    ];
    for text in &shown {
        for secret in &secrets {
            assert!(!text.contains(secret.as_str()), "{text} leaks {secret}");
        }
        // nor as a decimal list of octets
        assert!(!text.contains("236, 83, 26"), "{text}");
    }
    assert!(shown[0].contains("redacted"));
    assert!(shown[2].contains("redacted"));
    assert!(shown[4].contains("redacted"));
}

/// C6. A protected packet whose `SEC_ENCRYPT` bit an attacker cleared. `unprotect` returns it as a
/// clear packet (its documented contract: no MAC, no error); `unprotect_expecting` with a PDU that
/// must be encrypted refuses it, and the context does not move, so the genuine packet still works.
#[test]
fn c6_stripped_sec_encrypt_is_refused_when_encryption_is_required() {
    use rdpkit::security::{EncryptionPolicy, PduKind};
    let (mut client, mut server) = pair();
    let genuine = client.protect(SEC_INFO_PKT, b"client info").unwrap();
    let mut stripped = genuine.clone();
    stripped[0] &= !SEC_ENCRYPT.to_le_bytes()[0];

    // The documented contract: accepted as a clear packet, payload is whatever follows the header.
    let (h, payload) = server.unprotect(&stripped).unwrap();
    assert_eq!(h.flags & SEC_ENCRYPT, 0);
    assert_ne!(payload, b"client info");

    for kind in [
        PduKind::ClientInfo,
        PduKind::Redirection,
        PduKind::ClientData,
    ] {
        assert_eq!(kind.encryption(), EncryptionPolicy::Required);
        assert_eq!(
            server
                .unprotect_expecting(&stripped, kind.encryption())
                .unwrap_err(),
            Error::Invalid("PDU must be encrypted")
        );
    }
    for kind in [PduKind::Licensing, PduKind::ServerData] {
        assert_eq!(kind.encryption(), EncryptionPolicy::Optional);
        server
            .unprotect_expecting(&stripped, kind.encryption())
            .unwrap();
    }
    // Refusals did not advance the RC4 stream: the real packet still decrypts.
    let (_, plain) = server
        .unprotect_expecting(&genuine, EncryptionPolicy::Required)
        .unwrap();
    assert_eq!(plain, b"client info");
    // A short buffer is still Truncated, before any policy applies.
    assert_eq!(
        server
            .unprotect_expecting(&[0x08], EncryptionPolicy::Required)
            .unwrap_err(),
        Error::Truncated
    );
}

/// C6. `set_strict_mac_form`: the receiver follows its own salted-MAC choice, and a mismatching
/// packet is refused before the stream moves.
#[test]
fn c6_strict_mac_form_follows_set_salted_mac() {
    // Default: the packet's flag decides (unchanged).
    let (mut client, mut server) = pair();
    server.set_salted_mac(true);
    let p = client.protect(0, b"plain").unwrap();
    assert_eq!(server.unprotect(&p).unwrap().1, b"plain");

    // Strict, receiver configured salted, packet plain: refused.
    let (mut client, mut server) = pair();
    server.set_salted_mac(true);
    server.set_strict_mac_form(true);
    let plain = client.protect(0, b"plain").unwrap();
    assert_eq!(
        server.unprotect(&plain).unwrap_err(),
        Error::Invalid("MAC form differs from the negotiated one")
    );
    // The refusal changed nothing: with the form check off the same packet verifies.
    server.set_strict_mac_form(false);
    assert_eq!(server.unprotect(&plain).unwrap().1, b"plain");

    // Strict, receiver configured plain, packet salted: refused; matching packets pass.
    let (mut client, mut server) = pair();
    server.set_strict_mac_form(true);
    client.set_salted_mac(true);
    let salted = client.protect(0, b"salted").unwrap();
    assert!(server.unprotect(&salted).is_err());
    client.set_salted_mac(false);
    let (mut client, mut server) = pair();
    server.set_strict_mac_form(true);
    let ok = client.protect(0, b"ok").unwrap();
    assert_eq!(server.unprotect(&ok).unwrap().1, b"ok");
}

/// F1. The Standard Security Redirection dump of 4.5 has the flags 0x0C00 (`SEC_REDIRECTION_PKT`
/// and `SEC_SECURE_CHECKSUM`, no `SEC_ENCRYPT`) with a 12-octet non-FIPS header and an encrypted
/// body; 2.2.8.1.1.2.1 says the flag means the PDU is encrypted. A protected packet whose
/// `SEC_ENCRYPT` bit is cleared, as in that dump, is read in the encrypted form under both
/// policies, and a packet that is not a redirection PDU is still refused when its bit is cleared.
#[test]
fn f1_sec_redirection_pkt_implies_the_encrypted_form_without_sec_encrypt() {
    use rdpkit::redirect::SEC_REDIRECTION_PKT;
    use rdpkit::security::EncryptionPolicy;
    for salted in [false, true] {
        for policy in [EncryptionPolicy::Required, EncryptionPolicy::Optional] {
            let (mut client, mut server) = pair();
            client.set_salted_mac(salted);
            let mut wire = client
                .protect(SEC_REDIRECTION_PKT, b"redirection body")
                .unwrap();
            // The dump's shape: SEC_ENCRYPT clear.
            let flags = u16::from_le_bytes([wire[0], wire[1]]) & !SEC_ENCRYPT;
            assert_eq!(
                flags,
                if salted { 0x0C00 } else { 0x0400 },
                "the dump has 0x0C00"
            );
            wire[..2].copy_from_slice(&flags.to_le_bytes());
            let (h, plain) = server.unprotect_expecting(&wire, policy).unwrap();
            assert_eq!(plain, b"redirection body", "salted={salted} {policy:?}");
            assert_eq!(h.flags, flags);
            assert!(matches!(h.mac, Mac::NonFips(_)));
            // The stream moved on: a second packet in the same form follows.
            let mut again = client.protect(SEC_REDIRECTION_PKT, b"second").unwrap();
            let f = u16::from_le_bytes([again[0], again[1]]) & !SEC_ENCRYPT;
            again[..2].copy_from_slice(&f.to_le_bytes());
            assert_eq!(server.unprotect(&again).unwrap().1, b"second");
        }
    }
    // A tampered body of such a packet fails the MAC (the flag does not turn verification off).
    let (mut client, mut server) = pair();
    let mut wire = client
        .protect(SEC_REDIRECTION_PKT, b"redirection body")
        .unwrap();
    wire[0] &= !SEC_ENCRYPT.to_le_bytes()[0];
    let last = wire.len() - 1;
    wire[last] ^= 1;
    assert_eq!(
        server.unprotect(&wire).unwrap_err(),
        Error::Invalid("MAC signature")
    );
    // Other flags do not imply it: a Client Info packet with the bit cleared stays a clear one.
    let (mut client, mut server) = pair();
    let mut info = client.protect(SEC_INFO_PKT, b"client info").unwrap();
    info[0] &= !SEC_ENCRYPT.to_le_bytes()[0];
    assert_eq!(
        server
            .unprotect_expecting(&info, EncryptionPolicy::Required)
            .unwrap_err(),
        Error::Invalid("PDU must be encrypted")
    );
}

/// F2. Which packets the salted MAC's `EncryptionCount` counts is open (5.3.6.1.1 calls it
/// cumulative). The default counts every packet; `SaltedOnly` counts only salted ones. Each mode
/// is pinned against `mac_signature` with the count it names, and a peer in the other mode fails.
#[test]
fn f2_salted_count_mode_cumulative_and_salted_only() {
    let (cr, sr) = (arr32(CLIENT_RANDOM), arr32(SERVER_RANDOM));
    let mac_key = derive_session_keys(EncryptionMethod::Bit128, &cr, &sr)
        .unwrap()
        .mac_key()
        .to_vec();
    let new = |role, mode: Option<SaltedCountMode>| {
        let mut c = SecurityContext::new(role, EncryptionMethod::Bit128, &cr, &sr).unwrap();
        if let Some(m) = mode {
            c.set_salted_count_mode(m);
        }
        c
    };
    let payload = b"salted payload";
    // Three plain packets, then a salted one, from a client in `mode`; returns the wire packets.
    let send = |mode: Option<SaltedCountMode>| {
        let mut client = new(Role::Client, mode);
        let mut out = Vec::new();
        for _ in 0..3 {
            out.push(client.protect(0, b"plain").unwrap());
        }
        client.set_salted_mac(true);
        out.push(client.protect(0, payload).unwrap());
        out.push(client.protect(0, payload).unwrap());
        out
    };
    let mac_of = |wire: &[u8]| -> [u8; 8] { wire[4..12].try_into().unwrap() };

    // Default (and explicit Cumulative): the first salted packet carries count 3, the next 4.
    for mode in [None, Some(SaltedCountMode::Cumulative)] {
        let wire = send(mode);
        assert_eq!(
            mac_of(&wire[3]),
            mac_signature(&mac_key, payload, Some(3)).unwrap()
        );
        assert_eq!(
            mac_of(&wire[4]),
            mac_signature(&mac_key, payload, Some(4)).unwrap()
        );
        let mut server = new(Role::Server, mode);
        for w in &wire {
            server.unprotect(w).unwrap();
        }
    }
    // SaltedOnly: count 0 for the first salted packet, then 1.
    let wire = send(Some(SaltedCountMode::SaltedOnly));
    assert_eq!(
        mac_of(&wire[3]),
        mac_signature(&mac_key, payload, Some(0)).unwrap()
    );
    assert_eq!(
        mac_of(&wire[4]),
        mac_signature(&mac_key, payload, Some(1)).unwrap()
    );
    let mut server = new(Role::Server, Some(SaltedCountMode::SaltedOnly));
    for w in &wire {
        server.unprotect(w).unwrap();
    }
    // A receiver in the other mode refuses the first salted packet.
    let mut server = new(Role::Server, None);
    for w in &wire[..3] {
        server.unprotect(w).unwrap();
    }
    assert_eq!(
        server.unprotect(&wire[3]).unwrap_err(),
        Error::Invalid("MAC signature")
    );
    // The two modes agree while no plain packet precedes the salted ones.
    let mut a = new(Role::Client, None);
    let mut b = new(Role::Client, Some(SaltedCountMode::SaltedOnly));
    a.set_salted_mac(true);
    b.set_salted_mac(true);
    assert_eq!(
        a.protect(0, payload).unwrap(),
        b.protect(0, payload).unwrap()
    );
}

/// The FIPS packet path of 5.3.6.2 on top of Triple DES. The X.509 chain half of the old stub is
/// the separate `Unsupported("X.509 certificate chain")` test above.
#[test]
fn fips_triple_des_packet_path() {
    let (mut c, mut s) = fips_pair();
    let w = c
        .protect(SEC_INFO_PKT, b"through 3DES-CBC and HMAC-SHA1")
        .unwrap();
    assert_eq!(&w[4..6], &[0x10, 0]);
    assert_eq!(
        s.unprotect(&w).unwrap().1,
        b"through 3DES-CBC and HMAC-SHA1"
    );
}

/// (modulus, exponent, input, expected) little-endian hex, from an independent Python `pow`.
const PRIV_VECTORS: &[(&str, &str, &str, &str)] = &[
    (
        "2f5ee72a9f9d2b9ca36a874f9d34ff02f74eecbaaf856ce04445f621808a15e7b6d69e8120ad953c4d79e98be3a97b3c8dd12d02687c314dfec065796573ca8e89",
        "b8fcb4da89da525549ba1da7d191af26a095cd27cf292a133956de8f4da121117cd0a2af8a4a7255bf567b4f1c2432aa6aeb84ace22f065f33b38e7f222a84e9",
        "72497439c4f03071a38518addc601f88c1de354af0961e6d3bc1fa1c4ce22d62d949ca8bed4e37ac416072a4be3ddf91242fd1d86f4ca42217a77f60f18540792c",
        "2f968d51f64e9f3c440f50de77470e673141dd5129ada140d086b4766a44f8b9925994aaed6ea929671da69b9a987c800e8da1503b7a425450627cab80f2425d62",
    ),
    (
        "a71d4459f9f54c3378f35d470d6038c9c5a83e783c140f799beecaf11245c93382a3836df2f357546eab30388d06f8f298ef2414e05c6e19744e0fdb8b1453b75593c700",
        "33d7bb44db0ceb6d481bc35ab3ebf3614ebd7b9aa52dabcce4e1f975bd292547ed5a36c61efa2b43e8750274351fd326026d1a4681a68e77570517c9e76c0080",
        "a26640657636053282715277627acd4eebdefb2eeb8d46af5a848160e8823189da562db2db4699e326a3a6ca315f56bba7eba71e9630501ca684cedd65751411149b8b00",
        "1d131604bce39279e793368fde5e966d5940ca4c6cb3f88b19e3caf79040212f2d816f4a39d9bcd305cc7958d52e2a89a4520a1ce76058f952c4d8b8af7cf75d70995800",
    ),
    (
        "892d9f521b2b01297050fd896f67e58d7a2f5312ebeb3bb80ccf3bed1827cce6aee6f6a0959c3e733758b9914680cfcd859b7f3f7383a73aae0511ab8e76ab677b3501548aedd316a2c707ce8834eb23c99482e0d9ac1ff8ba66e86cb1a958a3f55ae5730bf5b72d7749d2872748bce6277f0fde8f6ef43151e8be697f831fd0",
        "c09bf1106a000761d5cee19c2a8bc3d5053a99e2ca5d2a6b441098abf1bd4967ee401b82195b2a13eb03d21dd915569223a49e481d0288e65d089743feab002701452d34c3917fbe259c5112f484716b783df40b2f65cb7b91f27c708d65be293d9a5006721d071b22ccc13a8b80bb78a25a10ca2e5a5a509311bc682c7bacac",
        "dc000a6d21a3c344f949ff4fda57f8e45104df645ec8d782f34e68e0a1fe82364357e0010db70e93b7a734cde0b31344bb8b239d94a4a7a2bc9c1bbb1c43a85af4e3b00a92a17c94fe3197f9504aee9e97feb2d7370e7f44c69fd0062c9ce94a8912b7a2b8f2b8645559ac6790198ca4a83dd8b75f3e5c6bb6a1fd13fd0cf7bb",
        "2150978887462e415945428ca545f189a54907beab966ac02631413a7817da2d59c9ed357af92e96a98fd5cae09780a93eebdb8ebbf9f6d6f75e96cc27eedd28fec9def1565daa6ab368e08434b4f74d3f1745b0f68ad5b9a99cad06e4981e20828c9548e140ea759557d7920150bee4a53be44c26b9ebe553745f126004660c",
    ),
    (
        "712ab867c5e8ea59e10e73b5f9070ab48feb76dbb1717356fce97d9c7156bb8e99584b6d5b4d543a43c3faa578dec6fc9945ac72ca18ede004529a0180ec44efffeebec2fed0552a0f9903ee639ef308801a87af04b57657cdcdcf1b352c8933de0a55f97326a82dca219e9eb44523f437bf396b9c2e298f8679b7d506529087",
        "00749dc46f9c531aef99748ce777fa84e97689281b750672d00375dc7e04cc6524122935b78ed84ce586814196adbb17c77c1d17cabf789c1a270f0ffd6e68322b8434e3ca45e699b4c09ecfa39406dc8511c5ffef88d2da1e2a4b1ff34e69f38cb7f55732a7d97a856894eb7a1a445527cfe0cc22f3fd862fd7f01cb70468da",
        "702ab867c5e8ea59e10e73b5f9070ab48feb76dbb1717356fce97d9c7156bb8e99584b6d5b4d543a43c3faa578dec6fc9945ac72ca18ede004529a0180ec44efffeebec2fed0552a0f9903ee639ef308801a87af04b57657cdcdcf1b352c8933de0a55f97326a82dca219e9eb44523f437bf396b9c2e298f8679b7d506529087",
        "0100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    ),
    (
        "a384733fb03214b2f894af9de693fe7ba5a09b54d0c76c03955fa1d5a2935ad896336483e14dd908cd10ff6ad1d9a3a25bb7dc787e6d0e7e1cc12a6930511e4d2c56e9cd60c67555757100813eae3380fb0dc1d10eed6edaa64e418b5a0404da3ecae2b508ba5e0b1a15f7c3c58a83e71212185e2a35b8317d35e43e2ef5742a6d10edac36fccfe32adae69d5f1d8244d6dd562eb5faa5cc37b0238c53973ca2614b7dd7c4804b37d498dee08b406ab31359c74979c301d6697f1fb990f9d4397d8189545537dc5f054e547817dbc11d8f8d829996572f39a7847d3790622845125eb171243b05ddcab8b9ad2d13821822900f466b6561b855e9920696ccd8bd",
        "3aa18fc8592503b6514cfe5d9530f50241df175cb277b8500d0ae3d7df687ef4b7726a1b2751975ecbe7e6a12411218ee114b6ed0a5d55757980253193d6decefbb82d0804d713e79466737b84991ca612f702525c736ab5ce4ea56e5f42c31f343a95e5d4919d85b62ba53e06667d448ced043ce8470543b4e29487a34ce07ab9f1123f9a525fb63bf1153371b9d8ef5c82879025edaa431b73b56627acfd0a373bad47ac78c0230f8742c2a845ffa4085e8a36787d778180d420e378f1e7870c8e56d519b1061b5fd321bbf860e9f57ece79db2abaaa847812bd1151a85af6cb0c8f48bf3f571e373a01d5ac14da07d9d36e64765331791111a4265f377f85",
        "c329bf74c5626c405cfb4e176940f93b9cae1f8c882b6785efe6f0754a2f349a9f9c77f96997e00a775082f16c35ce7aaa8ef0c4fc9f42461812a4bf9d38264371519c3d90e465b6f29c4bfbc41950c81b765e98f6ea1f1c39ee8882b31818b47bf6f8030098af0f85db155a3969a06ffd6d7ee529ae47db4eda08af3214a8d86290330a715a3961e99670476f1c114233f568656acafea9475615f15b944584eb6c36ede016e39d72c30ed146a248e46d7edc3b22a28b1524465c47cb4d1cc6908275fa2cbd3bc5d9b93365bbb940526ddc4c58f9ac44d5c48423785fab967f1fe41e4af6b14f65328ef68171eab286a1a9a30a7c89446de0430134b1c73c8a",
        "27c58cf40a26719396acf9884c76ce362cddab692b9bf504fb3a52be29eea469d333d759bc58b02a55d75413eec7ae74e3253bf73a7fcf3b29af154dce90a6c78eb52d7b28bfc04ebc058c9abb2930dc2dba1f1e8daf554efe741f19b6a0e05562f9f235fed748186abcce0fa520825e6a725cee1187f4a2bf1b05bed99756f5c69f4878734345fd987fdb3fbf4f6fb1981c4716eac927a27046d485f94abb9744848e882b8fa9323a18e0192a17dad295c8c2b0d77b6c93fe58e980aa7ec35af72a31b4242e59d0bab69b8a0668991e2cb0aebe2867727c8e07aa19b45d80b2ca801b09ff00f05a1aa227635320de13f8d555f3b0a55bec392a086e17d96018",
    ),
    (
        "e7424837b9b7f24982485489dbcb9cddddaab121243be81df32a5eb480b31a0642c800161bbeb9ad15ba5293f110d05fb739ff0f8a41792800cf2e1fd191fe4e9f10f8ec53571848fe0b5a544f0a27da607e19b3372d8e616bc87c3fdf45760482810fb2027edcdd77f745475591bd8932ac219e1bbd95c9e0487402371cdf1dc2e60b513d0638187f87788fadc1e5af1ed0e2eb36c4686883396f857eedb8d12df4bfa5a1b08c29ea68c5096b0211944ab3ae9fc08dc77703f0149af1bf5cb75c3f32deb1402f5af9bd6db686664598047d0394667af7b35c7503d3e8e2321285c4307c91e1fed5366c6607bc95bbfdb9d3af17cfe81ac581ccb06a9121dca9",
        "011dc0941878041eb7303c58ecaa5134a60568fc778a15cf675ec13cd80b2c0e9e466e43e8acee2d5a03c03e2186fd985249c336114d1dea49c1f2a3691492395bf5bdf0392c297ed761158672a9a6666d0e820f1657ef9988d8e93bac59fa968a7653ef2de60062a33a1895d41e23cdb000f5d4224b12feb29a823bce2e4af14888f53c635b2221c60bba839d5547eb9c1a3665f4a7e55c91e392567707bcadb8236c4c482359b8e8c82c89b09865d13adf7f1e17539382db6a396ecf0204e79e56c3ea713ac97cc2b84f73fc918337c66c75cd6c43ac8a213e77601edad77e754bbd1115e608f9f90da1e55db965a5d2b3de98aeaf88915872747619eae2f9",
        "01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    ),
    (
        "8bdca9a18b7192441c65009a6c7de564f19815cee33ebd0cf6958fe5e9b00baa28e885c1fb83f0a190d77ebf1390cd41edb7757cace971411f997ad0d506383ecbdc52c0a8137dbbc6af8a4a6da093c2c08e7033b11cb8dfd1c1a43dda3716b617bd2674e4740fca4c33f7f48f9344957c6be0ff65020e94931218769e0a7c1f1f2805b76765179d06590eb6c48a5569e86d3d5a69265df0486e947c318a6f36b5d9d2df0a7c638f87387543b6ef98a637be015f3b8278593025a177c3b3326a99bf027919411b063163129fb509b5319ffd48ec41ef4964f88b4663779e4438a8d9b4e0a7abd6ed5a1cb6daef1f4ae45844e802040ff9e3ddf0f15073158cd0",
        "9f9331a3301f5038ae8470e5c216e33bab5c8065f5a26e27c3a6018d1d4cabc889f66c7eb72c1f1d989d7228be2e6609fce31e2e86ae9ca4a7f4c7119dbb40f956a0c8d8ccece38fc7002439ffbf30ebbd3ab735e14a56032fb344664dbee95e08e537a01e39f9a65118c4600ae0da75382bc2c71bb7a30cbefe633a67e468db0651d2ea67557d700664070e8ffe1cab0eb9b7d57bce95bcddf849f44dcdcd62f1065725f6084dee7537fb23fb6eacb987b02fa082c470bb6597731f3e6807d70bc8289dac4c45a7ff54f17445b0d44912051d8f820cec9e6bfaf3f173c284e36a847a7d4b16e70c7dd84301f9e0e95f3bd7606cb45a387171da50d70ae0f2e9",
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    ),
    (
        "117405c573ab5a8c45d3453cb483dabe45cd62978b229216d383d89b40ecc80c18e092a983cf4b4a77fbf1c4c62d7b6113903707ee20ac8a81d391e11bcbd4df3d4f12894b75383dba429c2e44cb9e52a8a99e4ce04cfeabd09d3b47b413b733ba853ef8",
        "2a1a",
        "52fd359807f2f8d9f61f1a8191be0f5b470a1dca8ecbc3e52a43b233a9f702df057059d7b301ff83e1abb14f0d743204c38be56e2c5c2f9ffaad0e1038b4e5f7891d0e05f7a150fd498178524dae0e01d3ed1126d9cdf58086023f1efeea712a00d5e64f",
        "44f5f343a8cd856da86d22c38edddb341c4fa7183839931a285fd44b8ef8559cc1eae7a90c238ac1313c328a25c34851bfd5d808b7341cae4f651bd6fcfd54dcd6b41ea8663c4ef8d089d8c59c622f9ae053b049219c849e919272ee51b112e1acfd80a7",
    ),
    (
        "21fef03543be995afdba7914774e0e46f126403c230ea4bc2c6c24ddf86f394c3fdfc49c2f9dcdeb972d0d0f9d16a5938eaf8bd12b53c59c857042d1ee185393",
        "c08f31f4eeff82f65f98a26d5cd2eee24547632d8aea2fa2fe22d3ef068b02d9a0bdfc0e3b211da8fb859212c7085a8044eaefb351827c81d5f0c2d47fd05284",
        "02000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "b07a077d9d7f874a9ee79a67dce87c51ea382a5c8dce9a7fb8f09233c491defc92375d83cbf7633f71713c39783978731a3254c1926322be8ad0a3cfd2afca11",
    ),
];

// ---------------------------------------------------------------------------------------------
// Big-integer arithmetic: the fixed-window private path and the branch-free reduction
// ---------------------------------------------------------------------------------------------

#[test]
fn rsa_private_op_matches_independent_python_pow() {
    // Odd lengths (65, 100 octets), a zero top octet (68), n - 1, 1, 0 and 2 as inputs, exponents
    // as long as the modulus and a 13-bit one. The expected values come from Python's `pow`
    // (`tools/provenance/rsa_private_op_python_pow.py` re-verifies them).
    for (i, (n, d, m, want)) in PRIV_VECTORS.iter().enumerate() {
        let key = RsaPrivateKey::new(&hex(n), &hex(d)).unwrap();
        let got = key.private_op(&hex(m)).unwrap();
        assert_eq!(to_hex(&got), *want, "vector {i}");
    }
}

fn add_mod(a: &[u8], b: &[u8], n: &[u8]) -> Vec<u8> {
    let l = n.len();
    let mut s = vec![0u8; l + 1];
    let mut c = 0u16;
    for i in 0..l {
        let v = u16::from(a[i]) + u16::from(b[i]) + c;
        s[i] = v as u8;
        c = v >> 8;
    }
    s[l] = c as u8;
    let ge = s[l] != 0 || s[..l].iter().rev().cmp(n.iter().rev()) != std::cmp::Ordering::Less;
    if ge {
        let mut br = 0i16;
        for i in 0..l {
            let v = i16::from(s[i]) - i16::from(n[i]) - br;
            s[i] = v as u8;
            br = i16::from(v < 0);
        }
    }
    s.truncate(l);
    s
}

fn mul_mod(a: &[u8], b: &[u8], n: &[u8]) -> Vec<u8> {
    let mut r = vec![0u8; n.len()];
    for byte in b.iter().rev() {
        for bit in (0..8).rev() {
            r = add_mod(&r, &r, n);
            if (byte >> bit) & 1 == 1 {
                r = add_mod(&r, a, n);
            }
        }
    }
    r
}

fn pow_mod_reference(base: &[u8], exp: &[u8], n: &[u8]) -> Vec<u8> {
    let mut r = vec![0u8; n.len()];
    r[0] = 1;
    for byte in exp.iter().rev() {
        for bit in (0..8).rev() {
            r = mul_mod(&r, &r, n);
            if (byte >> bit) & 1 == 1 {
                r = mul_mod(&r, base, n);
            }
        }
    }
    r
}

struct XorShift(u64);
impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

#[test]
fn both_exponent_paths_agree_with_a_schoolbook_reference() {
    // The public path (plain square-and-multiply, public exponent) and the private path
    // (fixed 4-bit windows, masked table scan) against a shift-and-add reference written here.
    let mut rng = XorShift(0x9e37_79b9_7f4a_7c15);
    for case in 0..12 {
        let len = if case % 2 == 0 { 64 } else { 65 };
        let mut n = rng.bytes(len);
        n[0] |= 1;
        if case % 3 == 0 {
            n[len - 1] = 0; // zero top octet
        } else {
            n[len - 1] |= 0x80;
        }
        let mut m = rng.bytes(len);
        // below n: clear the top octet (below any n whose top octet is non-zero); for the
        // zero-top moduli clear two octets
        m[len - 1] = 0;
        if n[len - 1] == 0 {
            m[len - 2] = 0;
        }
        let e = ((rng.next() as u32) & 0x000f_ffff) | 3;
        let e_bytes = e.to_le_bytes();
        let want = pow_mod_reference(&m, &e_bytes, &n);
        let public = RsaPublicKey::new(&n, e).unwrap();
        assert_eq!(public.public_op(&m).unwrap(), want, "public, case {case}");
        let private = RsaPrivateKey::new(&n, &e_bytes).unwrap();
        assert_eq!(
            private.private_op(&m).unwrap(),
            want,
            "private, case {case}"
        );
    }
}

#[test]
fn reduction_edges_survive_the_branch_free_final_subtraction() {
    // Moduli of all-ones limbs make t >= n and a set top limb of t likely; the two exponent
    // paths must agree with each other (and with the reference at 64 octets) on n-1, n-2, 1, 2.
    for len in [64usize, 68, 128] {
        let mut n = vec![0xffu8; len];
        n[0] = 0xf1;
        let mut nm1 = n.clone();
        nm1[0] -= 1;
        let mut nm2 = n.clone();
        nm2[0] -= 2;
        let mut one = vec![0u8; len];
        one[0] = 1;
        let mut two = vec![0u8; len];
        two[0] = 2;
        for m in [&nm1, &nm2, &one, &two] {
            for e in [3u32, 0x0001_0001, 0xffff_ffff] {
                let b = e.to_le_bytes();
                let a = RsaPublicKey::new(&n, e).unwrap().public_op(m).unwrap();
                let c = RsaPrivateKey::new(&n, &b).unwrap().private_op(m).unwrap();
                assert_eq!(a, c, "len {len} e {e:#x}");
                if len == 64 {
                    assert_eq!(a, pow_mod_reference(m, &b, &n));
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// decrypt_client_random: one error
// ---------------------------------------------------------------------------------------------

#[test]
fn decrypt_client_random_refuses_everything_with_one_error() {
    let modulus = hex(KEY48_MODULUS);
    let public = RsaPublicKey::new(&modulus, 0x0001_0001).unwrap();
    let private = RsaPrivateKey::new(&modulus, &hex(KEY48_D)).unwrap();
    let good = public.encrypt_client_random(&arr32(CLIENT_RANDOM)).unwrap();
    let mut bad_pad = good.clone();
    bad_pad[70] = 1;
    // a plaintext wider than 32 octets: encrypt 33 octets
    let mut wide = vec![0u8; 64];
    wide[..33].fill(0x11);
    let mut wide_ct = public.public_op(&wide).unwrap();
    wide_ct.resize(72, 0);
    // an operand not below the modulus
    let mut over = modulus.clone();
    over.resize(72, 0);
    let all: [Vec<u8>; 5] = [
        bad_pad,
        wide_ct,
        over,
        good[..63].to_vec(),
        good[..71].to_vec(),
    ];
    for (i, buf) in all.iter().enumerate() {
        assert_eq!(
            private.decrypt_client_random(buf).unwrap_err(),
            Error::Invalid("client random"),
            "case {i}"
        );
    }
    assert!(private.decrypt_client_random(&good).is_ok());
}

// ---------------------------------------------------------------------------------------------
// Certificate and key blob leniency (2.2.1.4.3.1.1, 2.2.1.4.3.1.1.1)
// ---------------------------------------------------------------------------------------------

#[test]
fn signature_blob_of_64_octets_is_accepted_and_verifies() {
    // The text fixes no signature length; the 4.1.4 sample has 72 (8 zero octets of padding).
    let good = hex(SERVER_CERT);
    assert_eq!(good.len(), 184);
    let mut c = good[..176].to_vec();
    c[110] = 64;
    let cert = ProprietaryCertificate::parse(&c).unwrap();
    cert.verify_signature().unwrap();
    // a non-zero octet past the 64th is not the same integer
    let mut c = good.clone();
    c[176] = 1;
    assert!(ProprietaryCertificate::parse(&c).is_err());
    // an empty signature blob
    let mut c = good[..112].to_vec();
    c[110] = 0;
    assert!(ProprietaryCertificate::parse(&c).is_err());
    // a 63-octet blob is the integer with a zero top octet: it parses, and does not verify
    let mut c = good[..175].to_vec();
    c[110] = 63;
    assert!(
        ProprietaryCertificate::parse(&c)
            .unwrap()
            .verify_signature()
            .is_err()
    );
}

fn key_blob(modulus: &[u8], bitlen: u32) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&0x3141_5352u32.to_le_bytes());
    b.extend_from_slice(&(bitlen / 8 + 8).to_le_bytes());
    b.extend_from_slice(&bitlen.to_le_bytes());
    b.extend_from_slice(&(bitlen / 8 - 1).to_le_bytes());
    b.extend_from_slice(&65537u32.to_le_bytes());
    b.extend_from_slice(modulus);
    b.extend_from_slice(&[0; 8]);
    b
}

#[test]
fn key_blob_bit_length_need_only_be_a_multiple_of_8() {
    let mut n = vec![0xa5u8; 65];
    n[0] |= 1;
    n[64] = 0x01; // below the modulus bound used for the input below
    let key = RsaPublicKey::from_blob(&key_blob(&n, 520)).unwrap();
    assert_eq!(key.bit_len(), 520);
    let out = key.public_op(&[7]).unwrap();
    assert_eq!(out.len(), 65);
    let mut seven = vec![0u8; 65];
    seven[0] = 7;
    assert_eq!(out, pow_mod_reference(&seven, &65537u32.to_le_bytes(), &n));
    // a zero top octet: the octet count is what the blob fixes
    let mut z = n.clone();
    z[64] = 0;
    assert!(RsaPublicKey::from_blob(&key_blob(&z, 520)).is_ok());
    // not a multiple of 8, below 512 and above 2048 stay refused (implementation limits)
    assert!(RsaPublicKey::from_blob(&key_blob(&n[..64], 516)).is_err());
    assert!(RsaPublicKey::from_blob(&key_blob(&n[..32], 256)).is_err());
}

#[test]
fn dw_version_t_bit_is_kept() {
    // 2.2.1.4.3.1 defines dwVersion as a 31-bit version and the t bit; 2.2.1.4.3.1.1 says the
    // field "MUST be set to" 0x00000001. The parser follows the first and reports the bit.
    let mut c = hex(SERVER_CERT);
    c[3] |= 0x80;
    assert!(ProprietaryCertificate::parse(&c).unwrap().temporary);
}

// ---------------------------------------------------------------------------------------------
// DES, Triple DES and the FIPS packet path (MS-RDPBCGR 5.3.6.2)
// ---------------------------------------------------------------------------------------------
//
// SPEC vectors: the four tables below are Tables A.1 to A.4 of NIST SP 800-20 (the Triple DES
// known-answer tests, "Tables A.1 through A.4 were used with single DES. They will work with the
// triple DES Validation Modes that are backwards compatible with their single counterparts",
// Appendix A), extracted by a script from the document text and not edited. The DES tables in
// `src/security.rs` were extracted from FIPS 46-3 the same way. DERIVED: the FIPS packet tests
// recompute the expected octets from `derive_fips_keys`, `fips_signature` and `TripleDes`; they
// pin the structure of 5.3.6.2, not a published dump, because the specification has none for the
// FIPS packet path.

/// SP 800-20 Table A.1: (plaintext, ciphertext) with KEY1 = KEY2 = KEY3 = 01 01 01 01 01 01 01 01.
const KAT_A1: &[(&str, &str)] = &[
    ("8000000000000000", "95f8a5e5dd31d900"),
    ("4000000000000000", "dd7f121ca5015619"),
    ("2000000000000000", "2e8653104f3834ea"),
    ("1000000000000000", "4bd388ff6cd81d4f"),
    ("0800000000000000", "20b9e767b2fb1456"),
    ("0400000000000000", "55579380d77138ef"),
    ("0200000000000000", "6cc5defaaf04512f"),
    ("0100000000000000", "0d9f279ba5d87260"),
    ("0080000000000000", "d9031b0271bd5a0a"),
    ("0040000000000000", "424250b37c3dd951"),
    ("0020000000000000", "b8061b7ecd9a21e5"),
    ("0010000000000000", "f15d0f286b65bd28"),
    ("0008000000000000", "add0cc8d6e5deba1"),
    ("0004000000000000", "e6d5f82752ad63d1"),
    ("0002000000000000", "ecbfe3bd3f591a5e"),
    ("0001000000000000", "f356834379d165cd"),
    ("0000800000000000", "2b9f982f20037fa9"),
    ("0000400000000000", "889de068a16f0be6"),
    ("0000200000000000", "e19e275d846a1298"),
    ("0000100000000000", "329a8ed523d71aec"),
    ("0000080000000000", "e7fce22557d23c97"),
    ("0000040000000000", "12a9f5817ff2d65d"),
    ("0000020000000000", "a484c3ad38dc9c19"),
    ("0000010000000000", "fbe00a8a1ef8ad72"),
    ("0000008000000000", "750d079407521363"),
    ("0000004000000000", "64feed9c724c2faf"),
    ("0000002000000000", "f02b263b328e2b60"),
    ("0000001000000000", "9d64555a9a10b852"),
    ("0000000800000000", "d106ff0bed5255d7"),
    ("0000000400000000", "e1652c6b138c64a5"),
    ("0000000200000000", "e428581186ec8f46"),
    ("0000000100000000", "aeb5f5ede22d1a36"),
    ("0000000080000000", "e943d7568aec0c5c"),
    ("0000000040000000", "df98c8276f54b04b"),
    ("0000000020000000", "b160e4680f6c696f"),
    ("0000000010000000", "fa0752b07d9c4ab8"),
    ("0000000008000000", "ca3a2b036dbc8502"),
    ("0000000004000000", "5e0905517bb59bcf"),
    ("0000000002000000", "814eeb3b91d90726"),
    ("0000000001000000", "4d49db1532919c9f"),
    ("0000000000800000", "25eb5fc3f8cf0621"),
    ("0000000000400000", "ab6a20c0620d1c6f"),
    ("0000000000200000", "79e90dbc98f92cca"),
    ("0000000000100000", "866ecedd8072bb0e"),
    ("0000000000080000", "8b54536f2f3e64a8"),
    ("0000000000040000", "ea51d3975595b86b"),
    ("0000000000020000", "caffc6ac4542de31"),
    ("0000000000010000", "8dd45a2ddf90796c"),
    ("0000000000008000", "1029d55e880ec2d0"),
    ("0000000000004000", "5d86cb23639dbea9"),
    ("0000000000002000", "1d1ca853ae7c0c5f"),
    ("0000000000001000", "ce332329248f3228"),
    ("0000000000000800", "8405d1abe24fb942"),
    ("0000000000000400", "e643d78090ca4207"),
    ("0000000000000200", "48221b9937748a23"),
    ("0000000000000100", "dd7c0bbd61fafd54"),
    ("0000000000000080", "2fbc291a570db5c4"),
    ("0000000000000040", "e07c30d7e4e26e12"),
    ("0000000000000020", "0953e2258e8e90a1"),
    ("0000000000000010", "5b711bc4ceebf2ee"),
    ("0000000000000008", "cc083f1e6d9e85f6"),
    ("0000000000000004", "d2fd8867d50d2dfe"),
    ("0000000000000002", "06e7ea22ce92708f"),
    ("0000000000000001", "166b40b44aba4bd6"),
];

/// SP 800-20 Table A.2: (key, ciphertext) of the all-zero plaintext.
const KAT_A2: &[(&str, &str)] = &[
    ("8001010101010101", "95a8d72813daa94d"),
    ("4001010101010101", "0eec1487dd8c26d5"),
    ("2001010101010101", "7ad16ffb79c45926"),
    ("1001010101010101", "d3746294ca6a6cf3"),
    ("0801010101010101", "809f5f873c1fd761"),
    ("0401010101010101", "c02faffec989d1fc"),
    ("0201010101010101", "4615aa1d33e72f10"),
    ("0180010101010101", "2055123350c00858"),
    ("0140010101010101", "df3b99d6577397c8"),
    ("0120010101010101", "31fe17369b5288c9"),
    ("0110010101010101", "dfdd3cc64dae1642"),
    ("0108010101010101", "178c83ce2b399d94"),
    ("0104010101010101", "50f636324a9b7f80"),
    ("0102010101010101", "a8468ee3bc18f06d"),
    ("0101800101010101", "a2dc9e92fd3cde92"),
    ("0101400101010101", "cac09f797d031287"),
    ("0101200101010101", "90ba680b22aeb525"),
    ("0101100101010101", "ce7a24f350e280b6"),
    ("0101080101010101", "882bff0aa01a0b87"),
    ("0101040101010101", "25610288924511c2"),
    ("0101020101010101", "c71516c29c75d170"),
    ("0101018001010101", "5199c29a52c9f059"),
    ("0101014001010101", "c22f0a294a71f29f"),
    ("0101012001010101", "ee371483714c02ea"),
    ("0101011001010101", "a81fbd448f9e522f"),
    ("0101010801010101", "4f644c92e192dfed"),
    ("0101010401010101", "1afa9a66a6df92ae"),
    ("0101010201010101", "b3c1cc715cb879d8"),
    ("0101010180010101", "19d032e64ab0bd8b"),
    ("0101010140010101", "3cfaa7a7dc8720dc"),
    ("0101010120010101", "b7265f7f447ac6f3"),
    ("0101010110010101", "9db73b3c0d163f54"),
    ("0101010108010101", "8181b65babf4a975"),
    ("0101010104010101", "93c9b64042eaa240"),
    ("0101010102010101", "5570530829705592"),
    ("0101010101800101", "8638809e878787a0"),
    ("0101010101400101", "41b9a79af79ac208"),
    ("0101010101200101", "7a9be42f2009a892"),
    ("0101010101100101", "29038d56ba6d2745"),
    ("0101010101080101", "5495c6abf1e5df51"),
    ("0101010101040101", "ae13dbd561488933"),
    ("0101010101020101", "024d1ffa8904e389"),
    ("0101010101018001", "d1399712f99bf02e"),
    ("0101010101014001", "14c1d7c1cffec79e"),
    ("0101010101012001", "1de5279dae3bed6f"),
    ("0101010101011001", "e941a33f85501303"),
    ("0101010101010801", "da99dbbc9a03f379"),
    ("0101010101010401", "b7fc92f91d8e92e9"),
    ("0101010101010201", "ae8e5caa3ca04e85"),
    ("0101010101010180", "9cc62df43b6eed74"),
    ("0101010101010140", "d863dbb5c59a91a0"),
    ("0101010101010120", "a1ab2190545b91d7"),
    ("0101010101010110", "0875041e64c570f7"),
    ("0101010101010108", "5a594528bebef1cc"),
    ("0101010101010104", "fcdb3291de21f0c0"),
    ("0101010101010102", "869efd7f9f265a09"),
];

/// SP 800-20 Table A.3: (key, ciphertext) of the all-zero plaintext.
const KAT_A3: &[(&str, &str)] = &[
    ("1046913489980131", "88d55e54f54c97b4"),
    ("1007103489988020", "0c0cc00c83ea48fd"),
    ("10071034c8980120", "83bc8ef3a6570183"),
    ("1046103489988020", "df725dcad94ea2e9"),
    ("1086911519190101", "e652b53b550be8b0"),
    ("1086911519580101", "af527120c485cbb0"),
    ("5107b01519580101", "0f04ce393db926d5"),
    ("1007b01519190101", "c9f00ffc74079067"),
    ("3107915498080101", "7cfd82a593252b4e"),
    ("3107919498080101", "cb49a2f9e91363e3"),
    ("10079115b9080140", "00b588be70d23f56"),
    ("3107911598080140", "406a9a6ab43399ae"),
    ("1007d01589980101", "6cb773611dca9ada"),
    ("9107911589980101", "67fd21c17dbb5d70"),
    ("9107d01589190101", "9592cb4110430787"),
    ("1007d01598980120", "a6b7ff68a318ddd3"),
    ("1007940498190101", "4d102196c914ca16"),
    ("0107910491190401", "2dfa9f4573594965"),
    ("0107910491190101", "b46604816c0e0774"),
    ("0107940491190401", "6e7e6221a4f34e87"),
    ("19079210981a0101", "aa85e74643233199"),
    ("1007911998190801", "2e5a19db4d1962d6"),
    ("10079119981a0801", "23a866a809d30894"),
    ("1007921098190101", "d812d961f017d320"),
    ("100791159819010b", "055605816e58608f"),
    ("1004801598190101", "abd88e8b1b7716f1"),
    ("1004801598190102", "537ac95be69da1e1"),
    ("1004801598190108", "aed0f6ae3c25cdd8"),
    ("1002911598100104", "b3e35a5ee53e7b8d"),
    ("1002911598190104", "61c79c71921a2ef8"),
    ("1002911598100201", "e2f5728f0995013c"),
    ("1002911698100101", "1aeac39a61f0a464"),
];

/// SP 800-20 Table A.4: (key, plaintext, ciphertext).
const KAT_A4: &[(&str, &str, &str)] = &[
    ("7ca110454a1a6e57", "01a1d6d039776742", "690f5b0d9a26939b"),
    ("0131d9619dc1376e", "5cd54ca83def57da", "7a389d10354bd271"),
    ("07a1133e4a0b2686", "0248d43806f67172", "868ebb51cab4599a"),
    ("3849674c2602319e", "51454b582ddf440a", "7178876e01f19b2a"),
    ("04b915ba43feb5b6", "42fd443059577fa2", "af37fb421f8c4095"),
    ("0113b970fd34f2ce", "059b5e0851cf143a", "86a560f10ec6d85b"),
    ("0170f175468fb5e6", "0756d8e0774761d2", "0cd3da020021dc09"),
    ("43297fad38e373fe", "762514b829bf486a", "ea676b2cb7db2b7a"),
    ("07a7137045da2a16", "3bdd119049372802", "dfd64a815caf1a0f"),
    ("04689104c2fd3b2f", "26955f6835af609a", "5c513c9c4886c088"),
    ("37d06bb516cb7546", "164d5e404f275232", "0a2aeeae3ff4ab77"),
    ("1f08260d1ac2465e", "6b056e18759f5cca", "ef1bf03e5dfa575a"),
    ("584023641aba6176", "004bd6ef09176062", "88bf0db6d70dee56"),
    ("025816164629b007", "480d39006ee762f2", "a1f9915541020b56"),
    ("49793ebc79b3258f", "437540c8698f3cfa", "6fbf1cafcffd0556"),
    ("4fb05e1515ab73a7", "072d43a077075292", "2f22e49bab7ca1ac"),
    ("49e95d6d4ca229bf", "02fe55778117f12a", "5a6b612cc26cce4a"),
    ("018310dc409b26d6", "1d9d5c5018f728c2", "5f4c038ed12b2e41"),
    ("1c587f1c13924fef", "305532286d6f295a", "63fac0d034d9f793"),
];

fn h8(s: &str) -> [u8; 8] {
    hex(s).try_into().unwrap()
}

fn tdea_key(k: [u8; 8]) -> [u8; 24] {
    let mut out = [0u8; 24];
    for part in out.chunks_exact_mut(8) {
        part.copy_from_slice(&k);
    }
    out
}

#[test]
fn des_matches_the_sp_800_20_variable_plaintext_table() {
    assert_eq!(KAT_A1.len(), 64);
    let key = h8("0101010101010101");
    let (des, tdea) = (Des::new(&key), TripleDes::new(&tdea_key(key)));
    for (i, (p, c)) in KAT_A1.iter().enumerate() {
        let (p, c) = (h8(p), h8(c));
        assert_eq!(tdea.encrypt_block(p), c, "A.1 round {i}");
        assert_eq!(des.encrypt_block(p), c, "A.1 round {i} single DES");
        assert_eq!(tdea.decrypt_block(c), p, "A.1 round {i} decrypt");
        assert_eq!(des.decrypt_block(c), p, "A.1 round {i} single DES decrypt");
    }
}

#[test]
fn des_matches_the_sp_800_20_variable_key_and_permutation_tables() {
    assert_eq!((KAT_A2.len(), KAT_A3.len()), (56, 32));
    for (name, table) in [("A.2", KAT_A2), ("A.3", KAT_A3)] {
        for (i, (k, c)) in table.iter().enumerate() {
            let (k, c) = (h8(k), h8(c));
            let tdea = TripleDes::new(&tdea_key(k));
            assert_eq!(tdea.encrypt_block([0; 8]), c, "{name} round {i}");
            assert_eq!(
                Des::new(&k).encrypt_block([0; 8]),
                c,
                "{name} round {i} single"
            );
            assert_eq!(tdea.decrypt_block(c), [0; 8], "{name} round {i} decrypt");
        }
    }
}

#[test]
fn des_matches_the_sp_800_20_substitution_table_test() {
    assert_eq!(KAT_A4.len(), 19);
    for (i, (k, p, c)) in KAT_A4.iter().enumerate() {
        let (k, p, c) = (h8(k), h8(p), h8(c));
        assert_eq!(
            TripleDes::new(&tdea_key(k)).encrypt_block(p),
            c,
            "A.4 row {i}"
        );
        assert_eq!(Des::new(&k).decrypt_block(c), p, "A.4 row {i} decrypt");
    }
}

#[test]
fn des_ignores_the_parity_bits() {
    // The eighth bit of every octet is a parity bit that PC-1 drops (FIPS 46-3, Appendix 1).
    let k = h8("133457799bbcdff1");
    let flipped = k.map(|b| b ^ 1);
    assert_eq!(
        Des::new(&k).encrypt_block(h8("0123456789abcdef")),
        Des::new(&flipped).encrypt_block(h8("0123456789abcdef"))
    );
}

#[test]
fn tdea_with_distinct_keys_follows_the_ede_definition() {
    // FIPS 46-3: O = E_K3(D_K2(E_K1(I))). Independent consequences of that definition, checked
    // against single DES: K1 = K2 collapses to E_K3, K2 = K3 collapses to E_K1.
    let (a, b, c) = (
        h8("0123456789abcdef"),
        h8("fedcba9876543210"),
        h8("89abcdef01234567"),
    );
    let join = |x: [u8; 8], y: [u8; 8], z: [u8; 8]| [x, y, z].concat().try_into().unwrap();
    let p = h8("4e6f772069732074");
    assert_eq!(
        TripleDes::new(&join(a, a, c)).encrypt_block(p),
        Des::new(&c).encrypt_block(p)
    );
    assert_eq!(
        TripleDes::new(&join(a, b, b)).encrypt_block(p),
        Des::new(&a).encrypt_block(p)
    );
    let t = TripleDes::new(&join(a, b, c));
    let by_parts =
        Des::new(&c).encrypt_block(Des::new(&b).decrypt_block(Des::new(&a).encrypt_block(p)));
    assert_eq!(t.encrypt_block(p), by_parts);
    assert_ne!(by_parts, p);
    assert_eq!(t.decrypt_block(by_parts), p);
}

#[test]
fn tcbc_follows_the_sp_800_20_iv_reading_and_chains() {
    // Table A.1's heading column reads "PLAINTEXT or IV (depending on mode)": in CBC mode the
    // zero plaintext under that IV gives the same ciphertext (the IV is XORed into the block).
    let key = tdea_key(h8("0101010101010101"));
    let t = TripleDes::new(&key);
    for (iv, c) in KAT_A1 {
        assert_eq!(t.cbc_encrypt(h8(iv), &[0; 8]).unwrap(), h8(c));
    }
    // Chaining: block two is E(P2 xor C1), with distinct keys.
    let k: [u8; 24] = (0..24u8)
        .map(|i| i.wrapping_mul(37).wrapping_add(5))
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let t = TripleDes::new(&k);
    let iv = h8("1234567890abcdef");
    let data: Vec<u8> = (0..24u8).collect();
    let ct = t.cbc_encrypt(iv, &data).unwrap();
    let mut prev = iv;
    for (i, chunk) in data.chunks(8).enumerate() {
        let mut b = [0u8; 8];
        for j in 0..8 {
            b[j] = chunk[j] ^ prev[j];
        }
        prev = t.encrypt_block(b);
        assert_eq!(&ct[i * 8..i * 8 + 8], &prev, "block {i}");
    }
    assert_eq!(t.cbc_decrypt(iv, &ct).unwrap(), data);
    assert_eq!(
        t.cbc_encrypt(iv, &[0; 7]).unwrap_err(),
        Error::Invalid("Triple DES CBC input is not a multiple of 8")
    );
    assert!(t.cbc_decrypt(iv, &[0; 9]).is_err());
    assert_eq!(t.cbc_encrypt(iv, &[]).unwrap(), Vec::<u8>::new());
}

fn fips_pair() -> (SecurityContext, SecurityContext) {
    let (cr, sr) = (arr32(CLIENT_RANDOM), arr32(SERVER_RANDOM));
    (
        SecurityContext::new(Role::Client, EncryptionMethod::Fips, &cr, &sr).unwrap(),
        SecurityContext::new(Role::Server, EncryptionMethod::Fips, &cr, &sr).unwrap(),
    )
}

/// The fixed IV of 5.3.6.2: the chaining value of the first packet of a direction.
const TEST_FIPS_IV: [u8; 8] = [0x12, 0x34, 0x56, 0x78, 0x90, 0xAB, 0xCD, 0xEF];

/// The octets 5.3.6.2 prescribes for a packet of a direction, built from the pieces: the signature over
/// the unpadded data and the count, zero padding to 8, TDEA-CBC under `iv`. The IV is the fixed one for the
/// first packet of a direction and the last ciphertext block of the previous packet after that (a Windows
/// Server 2025 chains: `docs/notes/live-std-security.md`).
fn expected_fips_packet_iv(
    key: &[u8; 24],
    hmac: &[u8; 20],
    flags: u16,
    data: &[u8],
    count: u32,
    iv: [u8; 8],
) -> Vec<u8> {
    let pad = (8 - data.len() % 8) % 8;
    let mut padded = data.to_vec();
    padded.resize(data.len() + pad, 0);
    let cipher = TripleDes::new(key).cbc_encrypt(iv, &padded).unwrap();
    let mut out = Vec::new();
    out.extend_from_slice(&(flags | SEC_ENCRYPT).to_le_bytes());
    out.extend_from_slice(&[0, 0, 0x10, 0, 1, pad as u8]);
    out.extend_from_slice(&fips_signature(hmac, data, count));
    out.extend_from_slice(&cipher);
    out
}

/// [`expected_fips_packet_iv`] for the first packet of a direction.
fn expected_fips_packet(
    key: &[u8; 24],
    hmac: &[u8; 20],
    flags: u16,
    data: &[u8],
    count: u32,
) -> Vec<u8> {
    expected_fips_packet_iv(key, hmac, flags, data, count, TEST_FIPS_IV)
}

#[test]
fn fips_packets_have_the_5_3_6_2_layout() {
    let (cr, sr) = (arr32(CLIENT_RANDOM), arr32(SERVER_RANDOM));
    let keys = derive_fips_keys(&cr, &sr);
    let (mut client, mut server) = fips_pair();
    assert_eq!(client.method(), EncryptionMethod::Fips);
    let mut iv = TEST_FIPS_IV;
    for n in 0..=17usize {
        let data: Vec<u8> = (0..n as u8).map(|i| i ^ 0x5a).collect();
        let wire = client.protect(SEC_INFO_PKT, &data).unwrap();
        // The client's packet number n (EncryptionCount n) under the client-to-server key, chained
        // from the previous packet's last ciphertext block.
        assert_eq!(
            wire,
            expected_fips_packet_iv(
                &keys.client_to_server,
                &keys.hmac,
                SEC_INFO_PKT,
                &data,
                n as u32,
                iv
            ),
            "length {n}"
        );
        if let Some(last) = wire[16..].last_chunk::<8>() {
            iv = *last;
        }
        // length 0x0010, version 1, padlen = octets to the next multiple of 8 (0 when aligned).
        assert_eq!(&wire[4..6], &[0x10, 0]);
        assert_eq!(wire[6], 1);
        assert_eq!(usize::from(wire[7]), (8 - n % 8) % 8);
        assert_eq!(wire.len(), 16 + n.div_ceil(8) * 8);
        let (h, plain) = server.unprotect(&wire).unwrap();
        assert_eq!(plain, data);
        assert_eq!(h.flags, SEC_INFO_PKT | SEC_ENCRYPT);
        assert!(matches!(h.mac, Mac::Fips { version: 1, .. }));
    }
}

#[test]
fn fips_round_trips_both_ways_and_the_directions_use_their_own_keys() {
    let (cr, sr) = (arr32(CLIENT_RANDOM), arr32(SERVER_RANDOM));
    let keys = derive_fips_keys(&cr, &sr);
    let (mut client, mut server) = fips_pair();
    let mut down_iv = TEST_FIPS_IV;
    for i in 0..5u8 {
        let up = vec![i; 11 + usize::from(i)];
        let down = vec![i.wrapping_mul(3); 8 * usize::from(i)];
        let w = client.protect(0, &up).unwrap();
        assert_eq!(server.unprotect(&w).unwrap().1, up);
        let w = server.protect(0, &down).unwrap();
        assert_eq!(
            w,
            expected_fips_packet_iv(
                &keys.server_to_client,
                &keys.hmac,
                0,
                &down,
                u32::from(i),
                down_iv
            )
        );
        if let Some(last) = w[16..].last_chunk::<8>() {
            down_iv = *last;
        }
        assert_eq!(client.unprotect(&w).unwrap().1, down);
    }
    // A packet fed back to its own sender is refused (other direction's key).
    let w = client.protect(0, b"loop").unwrap();
    assert!(client.unprotect(&w).is_err());
}

#[test]
fn fips_same_payload_gives_a_new_cipher_and_a_new_signature() {
    // The text of 5.3.6.2 ("prior to performing an encryption or decryption operation") reads as an IV
    // per packet, which a Windows Server 2025 does not do: it chains CBC across packets
    // (`docs/notes/live-std-security.md`). Equal payloads therefore differ in the ciphertext as well as in the
    // signature (which carries the count).
    let (mut client, _) = fips_pair();
    let a = client.protect(0, b"same payload!!!!").unwrap();
    let b = client.protect(0, b"same payload!!!!").unwrap();
    assert_ne!(a[16..], b[16..]);
    assert_ne!(a[8..16], b[8..16]);
}

#[test]
fn fips_chains_cbc_across_packets_and_a_per_packet_iv_is_refused() {
    // What the Windows Server 2025 lab guest does (2026-12-05): the first packet of a direction starts
    // from the fixed IV, the next from the last ciphertext block of the one before. A peer built the
    // other way (the IV restarted for every packet) is refused at its second packet. Keys are the test
    // randoms of this file, not a captured session.
    let (cr, sr) = (arr32(CLIENT_RANDOM), arr32(SERVER_RANDOM));
    let keys = derive_fips_keys(&cr, &sr);
    let first = expected_fips_packet(&keys.server_to_client, &keys.hmac, 0, b"first", 0);
    let chained_iv: [u8; 8] = first[16..].last_chunk::<8>().copied().unwrap();
    let second = expected_fips_packet_iv(
        &keys.server_to_client,
        &keys.hmac,
        0,
        b"second",
        1,
        chained_iv,
    );
    let restarted = expected_fips_packet(&keys.server_to_client, &keys.hmac, 0, b"second", 1);
    assert_ne!(second, restarted);
    let (mut client, _) = fips_pair();
    assert_eq!(client.unprotect(&first).unwrap().1, b"first");
    assert_eq!(
        client.unprotect(&restarted).unwrap_err(),
        Error::Invalid("MAC signature")
    );
    assert_eq!(client.unprotect(&second).unwrap().1, b"second");
    // The same holds for what this side sends.
    let (mut c, _) = fips_pair();
    let w1 = c.protect(0, b"first").unwrap();
    let w2 = c.protect(0, b"second").unwrap();
    assert_eq!(
        w1,
        expected_fips_packet(&keys.client_to_server, &keys.hmac, 0, b"first", 0)
    );
    let iv: [u8; 8] = w1[16..].last_chunk::<8>().copied().unwrap();
    assert_eq!(
        w2,
        expected_fips_packet_iv(&keys.client_to_server, &keys.hmac, 0, b"second", 1, iv)
    );
}

#[test]
fn fips_accepts_a_full_block_of_padding_on_aligned_data() {
    // A Windows Server 2025 sends `padlen` 8 for a payload that is already a multiple of 8 (its 16-octet
    // licensing PDU came as 24 octets of ciphertext, MAC over the 16 data octets). The text of 5.3.6.2 does not
    // say; this side sends 0 for aligned data, and the lab server accepted both. The padding octets
    // the server sent were not all equal, so their values are not checked. Test keys and test padding.
    let (cr, sr) = (arr32(CLIENT_RANDOM), arr32(SERVER_RANDOM));
    let keys = derive_fips_keys(&cr, &sr);
    let data = [0x5au8; 16];
    let mut padded = data.to_vec();
    padded.extend_from_slice(&[7, 1, 4, 1, 5, 9, 2, 6]);
    let cipher = TripleDes::new(&keys.server_to_client)
        .cbc_encrypt(TEST_FIPS_IV, &padded)
        .unwrap();
    let mut wire = Vec::new();
    wire.extend_from_slice(&SEC_ENCRYPT.to_le_bytes());
    wire.extend_from_slice(&[0, 0, 0x10, 0, 1, 8]);
    wire.extend_from_slice(&fips_signature(&keys.hmac, &data, 0));
    wire.extend_from_slice(&cipher);
    let (mut client, _) = fips_pair();
    assert_eq!(client.unprotect(&wire).unwrap().1, data);
    // More than a block of padding is still refused.
    let mut bad = wire.clone();
    bad[7] = 9;
    let (mut client, _) = fips_pair();
    assert_eq!(
        client.unprotect(&bad).unwrap_err(),
        Error::Invalid("FIPS padlen")
    );
}

#[test]
fn fips_tampering_replay_and_reordering_are_refused() {
    let data = b"some FIPS protected payload".to_vec();
    let (mut c, mut s) = fips_pair();
    let good = c.protect(SEC_INFO_PKT, &data).unwrap();
    // Every octet after the flags either breaks the packet or is outside the MAC by design:
    // `flagsHi` and `version` are not covered (the text says SHOULD for the version).
    for i in 4..good.len() {
        if i == 6 {
            continue;
        }
        let mut bad = good.clone();
        bad[i] ^= 0x01;
        assert!(s.unprotect(&bad).is_err(), "octet {i}");
    }
    // The refused packets changed nothing: the genuine one still verifies, once.
    assert_eq!(s.unprotect(&good).unwrap().1, data);
    assert_eq!(
        s.unprotect(&good).unwrap_err(),
        Error::Invalid("MAC signature")
    );
    // padlen that is out of range or longer than the data
    let next = c.protect(0, b"x").unwrap();
    for pad in [9u8, 255] {
        let mut bad = next.clone();
        bad[7] = pad;
        assert_eq!(
            s.unprotect(&bad).unwrap_err(),
            Error::Invalid("FIPS padlen")
        );
    }
    // 8 is a full block (as a Windows server sends for aligned data): in range, but not what was signed here.
    let mut bad = next.clone();
    bad[7] = 8;
    assert_eq!(
        s.unprotect(&bad).unwrap_err(),
        Error::Invalid("MAC signature")
    );
    // length field other than 0x0010
    let mut bad = next.clone();
    bad[4] = 0x0c;
    assert_eq!(
        s.unprotect(&bad).unwrap_err(),
        Error::Invalid("FIPS security header length")
    );
    // ciphertext that is not a whole number of blocks, and a truncated header
    let mut bad = next.clone();
    bad.push(0);
    assert!(s.unprotect(&bad).is_err());
    assert_eq!(s.unprotect(&next[..10]).unwrap_err(), Error::Truncated);
    // reordering: packet three before packet two fails, and then two and three still work
    let two = c.protect(0, b"two").unwrap();
    let three = c.protect(0, b"three").unwrap();
    assert!(s.unprotect(&three).is_err());
    assert_eq!(s.unprotect(&next).unwrap().1, b"x");
    assert_eq!(s.unprotect(&two).unwrap().1, b"two");
    assert_eq!(s.unprotect(&three).unwrap().1, b"three");
}

#[test]
fn fips_wrong_keys_and_stripped_encryption_flag_are_refused() {
    use rdpkit::security::EncryptionPolicy;
    let (mut c, mut s) = fips_pair();
    let w = c.protect(SEC_INFO_PKT, b"client info").unwrap();
    let mut stripped = w.clone();
    stripped[0] &= !SEC_ENCRYPT.to_le_bytes()[0];
    assert!(
        s.unprotect_expecting(&stripped, EncryptionPolicy::Required)
            .is_err()
    );
    let mut other = SecurityContext::new(
        Role::Server,
        EncryptionMethod::Fips,
        &[9; 32],
        &arr32(SERVER_RANDOM),
    )
    .unwrap();
    assert!(other.unprotect(&w).is_err());
    assert_eq!(s.unprotect(&w).unwrap().1, b"client info");
}

#[test]
fn fips_does_not_update_its_keys_after_4096_packets() {
    // 5.3.7: no key update under FIPS. Packet 4097 still matches the first-key construction.
    let (cr, sr) = (arr32(CLIENT_RANDOM), arr32(SERVER_RANDOM));
    let keys = derive_fips_keys(&cr, &sr);
    let (mut c, mut s) = fips_pair();
    let mut iv = TEST_FIPS_IV;
    for _ in 0..4096 {
        let w = c.protect(0, b"k").unwrap();
        iv = w[16..].last_chunk::<8>().copied().unwrap();
        s.unprotect(&w).unwrap();
    }
    let w = c.protect(0, b"after").unwrap();
    assert_eq!(
        w,
        expected_fips_packet_iv(&keys.client_to_server, &keys.hmac, 0, b"after", 4096, iv)
    );
    assert_eq!(s.unprotect(&w).unwrap().1, b"after");
}

#[test]
fn fips_key_material_is_redacted_in_debug_output() {
    let (cr, sr) = (arr32(CLIENT_RANDOM), arr32(SERVER_RANDOM));
    let keys = derive_fips_keys(&cr, &sr);
    let (client, _) = fips_pair();
    let tdea = TripleDes::new(&keys.client_to_server);
    let des = Des::new(&h8("0123456789abcdef"));
    let shown = [
        format!("{client:?}"),
        format!("{client:#?}"),
        format!("{tdea:?}"),
        format!("{tdea:#?}"),
        format!("{des:?}"),
    ];
    let secrets = [
        to_hex(&keys.client_to_server),
        to_hex(&keys.server_to_client),
        to_hex(&keys.hmac),
        to_hex(&keys.client_to_server[..8]),
        "0123456789abcdef".to_string(),
    ];
    for text in &shown {
        for secret in &secrets {
            assert!(!text.contains(secret.as_str()), "{text} leaks {secret}");
        }
        assert!(text.contains("redacted"), "{text}");
    }
    // Errors carry fixed text only.
    let e = format!("{:?}", tdea.cbc_encrypt([0; 8], &[1; 5]).unwrap_err());
    for secret in &secrets {
        assert!(!e.contains(secret.as_str()));
    }
}

#[test]
fn rsa_public_exponents_must_be_odd() {
    // RFC 8017 3.1: a valid e satisfies GCD(e, lambda(n)) = 1, and lambda(n) of a product of odd
    // primes is even, so e is odd. 2 was already refused (below 3); every even exponent is now.
    let modulus = hex(KEY48_MODULUS);
    for e in [4u32, 6, 0x10000, 0x0001_0002, u32::MAX - 1] {
        assert_eq!(
            RsaPublicKey::new(&modulus, e).unwrap_err(),
            rdpkit::Error::Invalid("RSA public exponent"),
            "e = {e}"
        );
    }
    for e in [3u32, 5, 17, 65537, u32::MAX] {
        assert!(RsaPublicKey::new(&modulus, e).is_ok(), "e = {e}");
    }
}

#[test]
#[ignore = "not implemented: other servers or settings (X.509 certificate form, salted MAC count, FIPS padding values) to settle the open readings of docs/notes/live-std-security.md"]
fn standard_security_against_other_servers_is_confirmed() {}
