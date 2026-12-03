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

use rdpkit::Error;
use rdpkit::credssp::crypto::Rc4;
use rdpkit::info::{
    HeaderForm, Mac, SEC_ENCRYPT, SEC_INFO_PKT, SEC_SECURE_CHECKSUM, SecurityExchange,
    SecurityHeader,
};
use rdpkit::security::{
    EncryptionMethod, ProprietaryCertificate, Role, RsaPrivateKey, RsaPublicKey, SaltedCountMode,
    SecurityContext, certificate_signing_block, derive_fips_keys, derive_session_keys,
    expand_fips_key, fips_signature, hmac_sha1, mac_signature, sha1, terminal_services_signing_key,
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
    // derive_session_keys is the non-FIPS derivation; the context refuses FIPS.
    assert_eq!(
        SecurityContext::new(Role::Client, EncryptionMethod::Fips, &[1; 32], &[2; 32]).unwrap_err(),
        Error::Unsupported("FIPS (Triple DES) encryption")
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
    let mut zero_top = modulus.clone();
    zero_top[63] = 0;
    assert!(RsaPublicKey::new(&zero_top, 65537).is_err());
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

#[test]
#[ignore = "not implemented: Triple DES and the FIPS packet path (no DES source read; padding rule not stated); X.509 chains"]
fn fips_triple_des_packet_path() {}
