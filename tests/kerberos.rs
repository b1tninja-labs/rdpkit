//! Rows for the Kerberos client (`src/kerberos.rs`).
//!
//! Specification vectors, by reference:
//!
//! * RFC 3961 A.1: `n-fold`.
//! * RFC 3962 Appendix B: PBKDF2-HMAC-SHA1 outputs, AES string-to-key (which exercises `DK` and
//!   AES), and the CBC-CTS vectors (which exercise AES encryption and the stealing layout).
//! * RFC 4757 2: `String2Key("foo")` for RC4-HMAC.
//! * RFC 4120 5.2.3: the `KerberosTime` example.
//!
//! There is no specification vector for a whole `encrypt` output (RFC 3961 and 3962 give none that
//! was readable), for any RFC 4120 message encoding, for an RFC 4121 token, or for RC4-HMAC
//! `encrypt`. Everything marked "derived" below is hand-derived from the rules or is
//! self-consistency between this crate's own encoder and decoder; a misreading shared by both
//! sides would pass.

#![allow(clippy::doc_markdown)]

use rdpkit::Error;
use rdpkit::kerberos::{
    ApRep, ApReq, ApReqParams, AsClient, AsParams, AsPolicy, Authenticator, AuthorizationDatum,
    Checksum, ClientSecret, ETYPE_AES128_CTS_HMAC_SHA1_96, ETYPE_AES256_CTS_HMAC_SHA1_96,
    ETYPE_RC4_HMAC, EncApRepPart, EncKdcRepPart, EncType, EncryptedData, EncryptionKey,
    EtypeInfoEntry, Exchange, GssContext, HostAddress, KDC_ERR_PREAUTH_REQUIRED, KdcRep, KdcReq,
    KdcReqBody, KerberosTime, KrbError, LastReqEntry, OID_MS_KERBEROS_V5, PA_ENC_TIMESTAMP,
    PA_ETYPE_INFO, PA_ETYPE_INFO2, PaData, PaEncTsEnc, PrincipalName, Rc4Usage9, Reply, TOK_AP_REP,
    TOK_AP_REQ, TgsParams, Ticket, TicketGrant, build_ap_req, build_tgs_req, crypto,
    decode_method_data, default_salt, flag, gss_flag, gss_frame, gss_unframe, name_type,
    process_ap_rep, process_tgs_rep, process_tgs_rep_for, string_to_key, usage,
};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

fn to_hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut acc, x| {
        use std::fmt::Write;
        write!(acc, "{x:02x}").unwrap();
        acc
    })
}

// ---------------------------------------------------------------------------------------------
// Crypto vectors
// ---------------------------------------------------------------------------------------------

#[test]
fn kerberos_n_fold_rfc3961_a1() {
    // RFC 3961 A.1; the 56-fold, 168-fold and 192-fold cases included.
    assert_eq!(to_hex(&crypto::n_fold(b"012345", 8)), "be072631276b1955");
    assert_eq!(to_hex(&crypto::n_fold(b"password", 7)), "78a07b6caf85fa");
    assert_eq!(
        to_hex(&crypto::n_fold(b"Rough Consensus, and Running Code", 8)),
        "bb6ed30870b7f0e0"
    );
    assert_eq!(
        to_hex(&crypto::n_fold(b"password", 21)),
        "59e4a8ca7c0385c3c37b3f6d2000247cb6e6bd5b3e"
    );
    assert_eq!(
        to_hex(&crypto::n_fold(
            b"MASSACHVSETTS INSTITVTE OF TECHNOLOGY",
            24
        )),
        "db3b0d8f0b061e603282b308a50841229ad798fab9540c1b"
    );
    assert_eq!(
        to_hex(&crypto::n_fold(b"Q", 21)),
        "518a54a215a8452a518a54a215a8452a518a54a215"
    );
    assert_eq!(
        to_hex(&crypto::n_fold(b"ba", 21)),
        "fb25d531ae8974499f52fd92ea9857c4ba24cf297e"
    );
    assert_eq!(to_hex(&crypto::n_fold(b"kerberos", 8)), "6b65726265726f73");
    assert_eq!(
        to_hex(&crypto::n_fold(b"kerberos", 16)),
        "6b65726265726f737b9b5b2b93132b93"
    );
    assert_eq!(
        to_hex(&crypto::n_fold(b"kerberos", 21)),
        "8372c236344e5f1550cd0747e15d62ca7a5a3bcea4"
    );
    assert_eq!(
        to_hex(&crypto::n_fold(b"kerberos", 32)),
        "6b65726265726f737b9b5b2b93132b935c9bdcdad95c9899c4cae4dee6d6cae4"
    );
}

#[test]
fn kerberos_aes_cts_rfc3962_appendix_b() {
    let key = hex("63 68 69 63 6b 65 6e 20 74 65 72 69 79 61 6b 69");
    let cases: [(&str, &str); 5] = [
        (
            "49 20 77 6f 75 6c 64 20 6c 69 6b 65 20 74 68 65 20",
            "c6 35 35 68 f2 bf 8c b4 d8 a5 80 36 2d a7 ff 7f 97",
        ),
        (
            "49 20 77 6f 75 6c 64 20 6c 69 6b 65 20 74 68 65 20 47 65 6e 65 72 61 6c 20 47 61 75 27 73 20",
            "fc 00 78 3e 0e fd b2 c1 d4 45 d4 c8 ef f7 ed 22 97 68 72 68 d6 ec cc c0 c0 7b 25 e2 5e cf e5",
        ),
        (
            "49 20 77 6f 75 6c 64 20 6c 69 6b 65 20 74 68 65 20 47 65 6e 65 72 61 6c 20 47 61 75 27 73 20 43",
            "39 31 25 23 a7 86 62 d5 be 7f cb cc 98 eb f5 a8 97 68 72 68 d6 ec cc c0 c0 7b 25 e2 5e cf e5 84",
        ),
        (
            "49 20 77 6f 75 6c 64 20 6c 69 6b 65 20 74 68 65 20 47 65 6e 65 72 61 6c 20 47 61 75 27 73 20 43 \
             68 69 63 6b 65 6e 2c 20 70 6c 65 61 73 65 2c",
            "97 68 72 68 d6 ec cc c0 c0 7b 25 e2 5e cf e5 84 b3 ff fd 94 0c 16 a1 8c 1b 55 49 d2 f8 38 02 9e \
             39 31 25 23 a7 86 62 d5 be 7f cb cc 98 eb f5",
        ),
        (
            "49 20 77 6f 75 6c 64 20 6c 69 6b 65 20 74 68 65 20 47 65 6e 65 72 61 6c 20 47 61 75 27 73 20 43 \
             68 69 63 6b 65 6e 2c 20 70 6c 65 61 73 65 2c 20 61 6e 64 20 77 6f 6e 74 6f 6e 20 73 6f 75 70 2e",
            "97 68 72 68 d6 ec cc c0 c0 7b 25 e2 5e cf e5 84 39 31 25 23 a7 86 62 d5 be 7f cb cc 98 eb f5 a8 \
             48 07 ef e8 36 ee 89 a5 26 73 0d bc 2f 7b c8 40 9d ad 8b bb 96 c4 cd c0 3b c1 03 e1 a1 94 bb d8",
        ),
    ];
    for (input, output) in cases {
        let (input, output) = (hex(input), hex(output));
        assert_eq!(crypto::cts_encrypt(&key, &input).unwrap(), output);
        assert_eq!(crypto::cts_decrypt(&key, &output).unwrap(), input);
    }
    // The 32-octet case of the RFC (two full blocks) is the fifth vector's first 32 octets plus
    // 16: covered above; a single block is plain ECB.
    let one = [7u8; 16];
    let c = crypto::cts_encrypt(&key, &one).unwrap();
    assert_eq!(crypto::cts_decrypt(&key, &c).unwrap(), one);
    assert_eq!(
        crypto::cts_encrypt(&key, &one[..15]),
        Err(Error::Invalid("CTS input shorter than a block"))
    );
}

struct S2k {
    iterations: u32,
    password: Vec<u8>,
    salt: Vec<u8>,
    pbkdf2_128: &'static str,
    key_128: &'static str,
    pbkdf2_256: &'static str,
    key_256: &'static str,
}

fn s2k_vectors() -> Vec<S2k> {
    vec![
        S2k {
            iterations: 1,
            password: b"password".to_vec(),
            salt: b"ATHENA.MIT.EDUraeburn".to_vec(),
            pbkdf2_128: "cdedb5281bb2f801565a1122b2563515",
            key_128: "42263c6e89f4fc28b8df68ee09799f15",
            pbkdf2_256: "cdedb5281bb2f801565a1122b25635150ad1f7a04bb9f3a333ecc0e2e1f70837",
            key_256: "fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161",
        },
        S2k {
            iterations: 2,
            password: b"password".to_vec(),
            salt: b"ATHENA.MIT.EDUraeburn".to_vec(),
            pbkdf2_128: "01dbee7f4a9e243e988b62c73cda935d",
            key_128: "c651bf29e2300ac27fa469d693bdda13",
            pbkdf2_256: "01dbee7f4a9e243e988b62c73cda935da05378b93244ec8f48a99e61ad799d86",
            key_256: "a2e16d16b36069c135d5e9d2e25f896102685618b95914b467c67622225824ff",
        },
        S2k {
            iterations: 1200,
            password: b"password".to_vec(),
            salt: b"ATHENA.MIT.EDUraeburn".to_vec(),
            pbkdf2_128: "5c08eb61fdf71e4e4ec3cf6ba1f5512b",
            key_128: "4c01cd46d632d01e6dbe230a01ed642a",
            pbkdf2_256: "5c08eb61fdf71e4e4ec3cf6ba1f5512ba7e52ddbc5e5142f708a31e2e62b1e13",
            key_256: "55a6ac740ad17b4846941051e1e8b0a7548d93b0ab30a8bc3ff16280382b8c2a",
        },
        S2k {
            iterations: 5,
            password: b"password".to_vec(),
            salt: hex("12 34 56 78 78 56 34 12"),
            pbkdf2_128: "d1daa78615f287e6a1c8b120d7062a49",
            key_128: "e9b23d52273747dd5c35cb55be619d8e",
            pbkdf2_256: "d1daa78615f287e6a1c8b120d7062a493f98d203e6be49a6adf4fa574b6e64ee",
            key_256: "97a4e786be20d81a382d5ebc96d5909cabcdadc87ca48f574504159f16c36e31",
        },
        S2k {
            iterations: 1200,
            password: vec![b'X'; 64],
            salt: b"pass phrase equals block size".to_vec(),
            pbkdf2_128: "139c30c0966bc32ba55fdbf212530ac9",
            key_128: "59d1bb789a828b1aa54ef9c2883f69ed",
            pbkdf2_256: "139c30c0966bc32ba55fdbf212530ac9c5ec59f1a452f5cc9ad940fea0598ed1",
            key_256: "89adee3608db8bc71f1bfbfe459486b05618b70cbae22092534e56c553ba4b34",
        },
        S2k {
            iterations: 1200,
            password: vec![b'X'; 65],
            salt: b"pass phrase exceeds block size".to_vec(),
            pbkdf2_128: "9ccad6d468770cd51b10e6a68721be61",
            key_128: "cb8005dc5f90179a7f02104c0018751d",
            pbkdf2_256: "9ccad6d468770cd51b10e6a68721be611a8b4d282601db3b36be9246915ec82a",
            key_256: "d78c5c9cb872a8c9dad4697f0bb5b2d21496c82beb2caeda2112fceea057401b",
        },
        S2k {
            iterations: 50,
            password: hex("f0 9d 84 9e"), // U+1D11E, "g-clef"
            salt: b"EXAMPLE.COMpianist".to_vec(),
            pbkdf2_128: "6b9cf26d45455a43a5b8bb276a403b39",
            key_128: "f149c1f2e154a73452d43e7fe62a56e5",
            pbkdf2_256: "6b9cf26d45455a43a5b8bb276a403b39e7fe37a0c41e02c281ff3069e1e94f52",
            key_256: "4b6d9839f84406df1f09cc166db4b83c571848b784a3d6bdc346589a3e393f9e",
        },
    ]
}

#[test]
fn kerberos_string_to_key_rfc3962_appendix_b() {
    for v in s2k_vectors() {
        let strip = |s: &str| s.replace(' ', "");
        let p128 = crypto::pbkdf2_hmac_sha1(&v.password, &v.salt, v.iterations, 16);
        assert_eq!(
            to_hex(&p128),
            strip(v.pbkdf2_128),
            "pbkdf2-128 iter {}",
            v.iterations
        );
        let p256 = crypto::pbkdf2_hmac_sha1(&v.password, &v.salt, v.iterations, 32);
        assert_eq!(
            to_hex(&p256),
            strip(v.pbkdf2_256),
            "pbkdf2-256 iter {}",
            v.iterations
        );
        let params = v.iterations.to_be_bytes();
        let k128 = string_to_key(
            ETYPE_AES128_CTS_HMAC_SHA1_96,
            &v.password,
            &v.salt,
            Some(&params),
        )
        .unwrap();
        assert_eq!(
            to_hex(k128.expose_value()),
            v.key_128,
            "aes128 iter {}",
            v.iterations
        );
        let k256 = string_to_key(
            ETYPE_AES256_CTS_HMAC_SHA1_96,
            &v.password,
            &v.salt,
            Some(&params),
        )
        .unwrap();
        assert_eq!(
            to_hex(k256.expose_value()),
            v.key_256,
            "aes256 iter {}",
            v.iterations
        );
    }
}

#[test]
fn kerberos_string_to_key_parameter_handling() {
    // No parameters means 4096 iterations (RFC 3962 4): same as the explicit 00 00 10 00.
    let a = string_to_key(ETYPE_AES128_CTS_HMAC_SHA1_96, b"pw", b"saltysalt", None).unwrap();
    let b = string_to_key(
        ETYPE_AES128_CTS_HMAC_SHA1_96,
        b"pw",
        b"saltysalt",
        Some(&[0, 0, 0x10, 0]),
    )
    .unwrap();
    assert_eq!(a, b);
    // Zero (2^32 iterations), an oversized count and a malformed parameter are refused.
    for params in [&[0u8, 0, 0, 0][..], &[0xff, 0xff, 0xff, 0xff][..]] {
        assert_eq!(
            string_to_key(ETYPE_AES128_CTS_HMAC_SHA1_96, b"pw", b"s", Some(params)),
            Err(Error::TooLong("string-to-key iteration count"))
        );
    }
    assert!(string_to_key(ETYPE_AES128_CTS_HMAC_SHA1_96, b"pw", b"s", Some(&[1, 2, 3])).is_err());
    assert_eq!(
        string_to_key(3, b"pw", b"s", None),
        Err(Error::Unsupported("encryption type"))
    );
}

#[test]
fn kerberos_rc4_string_to_key_rfc4757() {
    let k = string_to_key(ETYPE_RC4_HMAC, b"foo", b"ignored", None).unwrap();
    assert_eq!(to_hex(k.expose_value()), "ac8e657f83df82beea5d43bdaf7800cc");
    assert!(string_to_key(ETYPE_RC4_HMAC, &[0xff, 0xfe], b"", None).is_err());
}

#[test]
fn kerberos_time_rfc4120_example() {
    // RFC 4120 5.2.3: 19851106210627Z.
    let t = KerberosTime::parse(b"19851106210627Z").unwrap();
    assert_eq!(t.unix(), 500_159_187);
    assert_eq!(&t.to_string_der(), b"19851106210627Z");
    assert_eq!(
        &KerberosTime::from_unix(0).unwrap().to_string_der(),
        b"19700101000000Z"
    );
    assert_eq!(
        &KerberosTime::from_unix(253_402_300_799)
            .unwrap()
            .to_string_der(),
        b"99991231235959Z"
    );
    // A leap day survives; an impossible date, fractions, offsets and short forms do not.
    assert!(KerberosTime::parse(b"20240229120000Z").is_ok());
    for bad in [
        &b"20230229120000Z"[..],
        b"19851106210627.0Z",
        b"19851106210627+0000",
        b"851106210627Z",
        b"19851106210660Z",
        b"19851306210627Z",
        b"1985110621062Zz",
        b"19691231235959Z",
    ] {
        assert!(KerberosTime::parse(bad).is_err(), "{bad:?}");
    }
    assert!(KerberosTime::from_unix(-1).is_err());
    assert!(KerberosTime::from_unix(253_402_300_800).is_err());
}

// ---------------------------------------------------------------------------------------------
// encrypt / decrypt / checksum
// ---------------------------------------------------------------------------------------------

fn key_of(etype: i32, seed: u8) -> EncryptionKey {
    let len = EncType::from_code(etype).unwrap().key_len();
    EncryptionKey::new(
        etype,
        (0..len)
            .map(|i| seed.wrapping_add(u8::try_from(i).unwrap() * 7))
            .collect(),
    )
}

fn conf_for(etype: i32, seed: u8) -> Vec<u8> {
    let len = EncType::from_code(etype).unwrap().confounder_len();
    (0..len).map(|i| seed ^ u8::try_from(i).unwrap()).collect()
}

const ETYPES: [i32; 3] = [
    ETYPE_AES256_CTS_HMAC_SHA1_96,
    ETYPE_AES128_CTS_HMAC_SHA1_96,
    ETYPE_RC4_HMAC,
];

#[test]
fn kerberos_encrypt_decrypt_round_trip_all_types_and_lengths() {
    for etype in ETYPES {
        let key = key_of(etype, 3);
        for len in 0..70usize {
            let plain: Vec<u8> = (0..len)
                .map(|i| u8::try_from(i * 5 % 251).unwrap())
                .collect();
            let c = key
                .encrypt(usage::AS_REP_ENC_PART, &conf_for(etype, 9), &plain)
                .unwrap();
            assert_eq!(
                c.len(),
                match etype {
                    ETYPE_RC4_HMAC => 16 + 8 + len,
                    _ => 16 + len + 12,
                },
                "etype {etype} len {len}"
            );
            assert_eq!(key.decrypt(usage::AS_REP_ENC_PART, &c).unwrap(), plain);
        }
    }
}

#[test]
fn kerberos_decrypt_rejects_tampering_wrong_key_wrong_usage() {
    for etype in ETYPES {
        let key = key_of(etype, 3);
        let c = key
            .encrypt(2, &conf_for(etype, 1), b"the plaintext of this test")
            .unwrap();
        for i in 0..c.len() {
            let mut bad = c.clone();
            bad[i] ^= 0x01;
            assert!(key.decrypt(2, &bad).is_err(), "etype {etype} flip {i}");
        }
        for cut in 0..c.len() {
            assert!(
                key.decrypt(2, &c[..cut]).is_err(),
                "etype {etype} cut {cut}"
            );
        }
        assert!(key_of(etype, 4).decrypt(2, &c).is_err());
        assert!(key.decrypt(3, &c).is_err());
        assert!(key.encrypt(2, &[0u8; 3], b"x").is_err(), "short confounder");
    }
    // RC4-HMAC maps usages 3 and 9 to the same message type under the default policy (RFC 4757 3
    // text): interchangeable.
    let rc4 = key_of(ETYPE_RC4_HMAC, 5);
    let c = rc4
        .encrypt(3, &conf_for(ETYPE_RC4_HMAC, 1), b"abc")
        .unwrap();
    assert_eq!(rc4.decrypt(9, &c).unwrap(), b"abc");
    // ... which AES does not do.
    let aes = key_of(ETYPE_AES128_CTS_HMAC_SHA1_96, 5);
    let c = aes
        .encrypt(3, &conf_for(ETYPE_AES128_CTS_HMAC_SHA1_96, 1), b"abc")
        .unwrap();
    assert!(aes.decrypt(9, &c).is_err());
}

#[test]
fn kerberos_aes_encrypt_structure_matches_rfc3961_5_3() {
    // Derived: assemble the output by hand from the table of RFC 3961 5.3 and the primitives.
    let key = key_of(ETYPE_AES128_CTS_HMAC_SHA1_96, 11);
    let conf = conf_for(ETYPE_AES128_CTS_HMAC_SHA1_96, 2);
    let plain = b"hello kerberos".to_vec();
    let usage_no = 7u32;
    let mut constant = usage_no.to_be_bytes().to_vec();
    constant.push(0xaa);
    let ke = crypto::derive_key(key.expose_value(), &constant).unwrap();
    constant[4] = 0x55;
    let ki = crypto::derive_key(key.expose_value(), &constant).unwrap();
    let mut msg = conf.clone();
    msg.extend_from_slice(&plain);
    let mut expected = crypto::cts_encrypt(&ke, &msg).unwrap();
    expected.extend_from_slice(&rdpkit::security::hmac_sha1(&ki, &msg)[..12]);
    assert_eq!(key.encrypt(usage_no, &conf, &plain).unwrap(), expected);
    // And the checksum: HMAC(Kc, data)[1..96] with Kc = DK(key, usage | 0x99).
    constant[4] = 0x99;
    let kc = crypto::derive_key(key.expose_value(), &constant).unwrap();
    let mic = key.checksum(usage_no, b"data").unwrap();
    assert_eq!(mic, rdpkit::security::hmac_sha1(&kc, b"data")[..12]);
    assert!(key.verify_checksum(usage_no, b"data", &mic).is_ok());
    assert!(key.verify_checksum(usage_no, b"datb", &mic).is_err());
}

#[test]
fn kerberos_rc4_encrypt_structure_matches_rfc4757_5() {
    // Derived from the pseudo-code of RFC 4757 5 and 4, built from the HMAC-MD5 and RC4 primitives.
    use rdpkit::credssp::crypto::{hmac_md5, md5, rc4};
    let key = key_of(ETYPE_RC4_HMAC, 21);
    let conf = conf_for(ETYPE_RC4_HMAC, 6);
    let plain = b"rc4 plaintext".to_vec();
    let k1 = hmac_md5(key.expose_value(), &1u32.to_le_bytes());
    let mut msg = conf.clone();
    msg.extend_from_slice(&plain);
    let checksum = hmac_md5(&k1, &msg);
    let k3 = hmac_md5(&k1, &checksum);
    let mut expected = checksum.to_vec();
    expected.extend_from_slice(&rc4(&k3, &msg));
    assert_eq!(key.encrypt(1, &conf, &plain).unwrap(), expected);
    // CHKSUM(K, T, data) of RFC 4757 4.
    let ksign = hmac_md5(key.expose_value(), b"signaturekey\0");
    let mut tdata = 6u32.to_le_bytes().to_vec();
    tdata.extend_from_slice(b"data");
    assert_eq!(
        key.checksum(6, b"data").unwrap(),
        hmac_md5(&ksign, &md5(&tdata)).to_vec()
    );
}

#[test]
fn kerberos_enc_type_properties() {
    assert_eq!(EncType::from_code(18), Some(EncType::Aes256));
    assert_eq!(EncType::from_code(17), Some(EncType::Aes128));
    assert_eq!(EncType::from_code(23), Some(EncType::Rc4Hmac));
    assert_eq!(EncType::from_code(1), None);
    assert_eq!(EncType::Aes256.checksum_type(), 16);
    assert_eq!(EncType::Aes128.checksum_type(), 15);
    assert_eq!(EncType::Rc4Hmac.checksum_type(), -138);
    assert_eq!(EncType::Aes256.key_len(), 32);
    let bad = EncryptionKey::new(18, vec![0; 16]);
    assert_eq!(bad.enc_type(), Err(Error::Invalid("key length")));
    assert!(bad.encrypt(1, &[0; 16], b"x").is_err());
    assert_eq!(
        EncryptionKey::new(99, vec![0; 16]).enc_type(),
        Err(Error::Unsupported("encryption type"))
    );
}

// ---------------------------------------------------------------------------------------------
// DER
// ---------------------------------------------------------------------------------------------

const ASREQ_HEX: &str = "6a 81 87 30 81 84 a1 03 02 01 05 a2 03 02 01 0a a4 78 30 76 a0 07 03 05 00 40 01 00 10 a1 12 30 10 a0 03 02 01 01 a1 09 30 07 1b 05 61 6c 69 63 65 a2 0d 1b 0b 45 58 41 4d 50 4c 45 2e 43 4f 4d a3 20 30 1e a0 03 02 01 02 a1 17 30 15 1b 06 6b 72 62 74 67 74 1b 0b 45 58 41 4d 50 4c 45 2e 43 4f 4d a5 11 18 0f 32 30 33 37 30 31 30 31 30 30 30 30 30 30 5a a7 06 02 04 12 34 56 78 a8 0b 30 09 02 01 12 02 01 11 02 01 17";
const KRBERR_HEX: &str = "7e 81 9e 30 81 9b a0 03 02 01 05 a1 03 02 01 1e a4 11 18 0f 32 30 32 36 30 31 30 31 30 30 30 30 30 30 5a a5 05 02 03 01 e2 40 a6 03 02 01 19 a9 0d 1b 0b 45 58 41 4d 50 4c 45 2e 43 4f 4d aa 20 30 1e a0 03 02 01 02 a1 17 30 15 1b 06 6b 72 62 74 67 74 1b 0b 45 58 41 4d 50 4c 45 2e 43 4f 4d ac 3f 04 3d 30 3b 30 2e a1 03 02 01 13 a2 27 04 25 30 23 30 21 a0 03 02 01 12 a1 12 1b 10 45 58 41 4d 50 4c 45 2e 43 4f 4d 61 6c 69 63 65 a2 06 04 04 00 00 10 00 30 09 a1 03 02 01 02 a2 02 04 00";
const TICKET_HEX: &str = "61 60 30 5e a0 03 02 01 05 a1 0d 1b 0b 45 58 41 4d 50 4c 45 2e 43 4f 4d a2 22 30 20 a0 03 02 01 03 a1 19 30 17 1b 04 68 6f 73 74 1b 0f 73 72 76 2e 65 78 61 6d 70 6c 65 2e 63 6f 6d a3 24 30 22 a0 03 02 01 12 a1 03 02 01 03 a2 16 04 14 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13";
const APREQ_HEX: &str = "6e 81 8a 30 81 87 a0 03 02 01 05 a1 03 02 01 0e a2 07 03 05 00 20 00 00 00 a3 62 61 60 30 5e a0 03 02 01 05 a1 0d 1b 0b 45 58 41 4d 50 4c 45 2e 43 4f 4d a2 22 30 20 a0 03 02 01 03 a1 19 30 17 1b 04 68 6f 73 74 1b 0f 73 72 76 2e 65 78 61 6d 70 6c 65 2e 63 6f 6d a3 24 30 22 a0 03 02 01 12 a1 03 02 01 03 a2 16 04 14 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 a4 0e 30 0c a0 03 02 01 12 a2 05 04 03 01 02 03";

fn t(s: &str) -> KerberosTime {
    KerberosTime::parse(s.as_bytes()).unwrap()
}

fn ticket_fixture() -> Ticket {
    Ticket {
        realm: "EXAMPLE.COM".into(),
        sname: PrincipalName::new(name_type::SRV_HST, &["host", "srv.example.com"]),
        enc_part: EncryptedData {
            etype: 18,
            kvno: Some(3),
            cipher: (0..20).collect(),
        },
    }
}

#[test]
fn kerberos_der_exact_bytes_derived() {
    // The expected encodings were produced by an independent small DER writer from the ASN.1 of
    // RFC 4120 Appendix A (not by this crate); they are derived, not specification vectors.
    let req = KdcReq {
        exchange: Exchange::As,
        padata: vec![],
        req_body: KdcReqBody {
            kdc_options: flag::FORWARDABLE | flag::RENEWABLE_OK | flag::CANONICALIZE,
            cname: Some(PrincipalName::new(name_type::PRINCIPAL, &["alice"])),
            realm: "EXAMPLE.COM".into(),
            sname: Some(PrincipalName::krbtgt("EXAMPLE.COM")),
            from: None,
            till: t("20370101000000Z"),
            rtime: None,
            nonce: 0x1234_5678,
            etype: vec![18, 17, 23],
            addresses: None,
            enc_authorization_data: None,
            additional_tickets: None,
        },
    };
    assert_eq!(req.encode().unwrap(), hex(ASREQ_HEX));
    assert_eq!(KdcReq::decode(&hex(ASREQ_HEX)).unwrap(), req);

    assert_eq!(ticket_fixture().encode().unwrap(), hex(TICKET_HEX));
    assert_eq!(Ticket::decode(&hex(TICKET_HEX)).unwrap(), ticket_fixture());

    let ap = ApReq {
        ap_options: flag::MUTUAL_REQUIRED,
        ticket: ticket_fixture(),
        authenticator: EncryptedData {
            etype: 18,
            kvno: None,
            cipher: vec![1, 2, 3],
        },
    };
    assert_eq!(ap.encode().unwrap(), hex(APREQ_HEX));
    assert_eq!(ApReq::decode(&hex(APREQ_HEX)).unwrap(), ap);

    let e = KrbError::decode(&hex(KRBERR_HEX)).unwrap();
    assert_eq!(e.error_code, KDC_ERR_PREAUTH_REQUIRED);
    assert_eq!(e.stime, t("20260101000000Z"));
    assert_eq!(e.susec, 123_456);
    assert_eq!(e.realm, "EXAMPLE.COM");
    assert_eq!(e.encode().unwrap(), hex(KRBERR_HEX));
    let info = e.etype_info().unwrap();
    assert_eq!(
        info,
        vec![EtypeInfoEntry {
            etype: 18,
            salt: Some(b"EXAMPLE.COMalice".to_vec()),
            s2kparams: Some(vec![0, 0, 0x10, 0]),
        }]
    );
}

#[test]
fn kerberos_pa_enc_ts_exact_bytes_derived() {
    let p = PaEncTsEnc {
        patimestamp: t("19851106210627Z"),
        pausec: Some(123),
    };
    let mut expected = hex("30 18 a0 11 18 0f");
    expected.extend_from_slice(b"19851106210627Z");
    expected.extend_from_slice(&hex("a1 03 02 01 7b"));
    assert_eq!(p.encode().unwrap(), expected);
    assert_eq!(PaEncTsEnc::decode(&expected).unwrap(), p);
}

fn grant_fixture(etype: i32) -> EncKdcRepPart {
    EncKdcRepPart {
        exchange: Exchange::As,
        key: key_of(etype, 40),
        last_req: vec![LastReqEntry {
            lr_type: 0,
            lr_value: t("20260101000000Z"),
        }],
        nonce: 0xdead_beef,
        key_expiration: Some(t("20270101000000Z")),
        flags: flag::FORWARDABLE | flag::INITIAL | flag::PRE_AUTHENT | flag::RENEWABLE,
        authtime: t("20260101000000Z"),
        starttime: Some(t("20260101000001Z")),
        endtime: t("20260101100000Z"),
        renew_till: Some(t("20260108000000Z")),
        srealm: "EXAMPLE.COM".into(),
        sname: PrincipalName::krbtgt("EXAMPLE.COM"),
        caddr: Some(vec![HostAddress {
            addr_type: 2,
            address: vec![10, 0, 0, 1],
        }]),
    }
}

#[test]
#[allow(clippy::too_many_lines)] // one round trip per message type
fn kerberos_der_round_trips_every_message() {
    let part = grant_fixture(18);
    assert_eq!(
        EncKdcRepPart::decode(&part.encode().unwrap()).unwrap(),
        part
    );
    let tgs_part = EncKdcRepPart {
        exchange: Exchange::Tgs,
        ..part
    };
    assert_eq!(
        EncKdcRepPart::decode(&tgs_part.encode().unwrap()).unwrap(),
        tgs_part
    );

    for exchange in [Exchange::As, Exchange::Tgs] {
        let rep = KdcRep {
            exchange,
            padata: vec![PaData {
                padata_type: PA_ETYPE_INFO2,
                padata_value: vec![1, 2, 3],
            }],
            crealm: "EXAMPLE.COM".into(),
            cname: PrincipalName::new(name_type::PRINCIPAL, &["alice"]),
            ticket: ticket_fixture(),
            enc_part: EncryptedData {
                etype: 17,
                kvno: None,
                cipher: vec![9; 40],
            },
        };
        assert_eq!(KdcRep::decode(&rep.encode().unwrap()).unwrap(), rep);
        let no_pa = KdcRep {
            padata: vec![],
            ..rep
        };
        assert_eq!(KdcRep::decode(&no_pa.encode().unwrap()).unwrap(), no_pa);
    }

    let body = KdcReqBody {
        kdc_options: 0xffff_ffff,
        cname: None,
        realm: "R".into(),
        sname: Some(PrincipalName::new(name_type::SRV_HST, &["a", "b"])),
        from: Some(t("20260101000000Z")),
        till: t("20260102000000Z"),
        rtime: Some(t("20260103000000Z")),
        nonce: u32::MAX,
        etype: vec![],
        addresses: Some(vec![HostAddress {
            addr_type: 2,
            address: vec![1],
        }]),
        enc_authorization_data: Some(EncryptedData {
            etype: 18,
            kvno: Some(0),
            cipher: vec![],
        }),
        additional_tickets: Some(vec![ticket_fixture(), ticket_fixture()]),
    };
    let req = KdcReq {
        exchange: Exchange::Tgs,
        padata: vec![PaData {
            padata_type: 1,
            padata_value: vec![],
        }],
        req_body: body,
    };
    assert_eq!(KdcReq::decode(&req.encode().unwrap()).unwrap(), req);

    let auth = Authenticator {
        crealm: "EXAMPLE.COM".into(),
        cname: PrincipalName::new(name_type::PRINCIPAL, &["alice"]),
        cksum: Some(Checksum {
            cksumtype: -138,
            checksum: vec![5; 16],
        }),
        cusec: 999_999,
        ctime: t("20260101000000Z"),
        subkey: Some(key_of(17, 1)),
        seq_number: Some(u32::MAX),
        authorization_data: Some(vec![AuthorizationDatum {
            ad_type: 1,
            ad_data: vec![1, 2],
        }]),
    };
    assert_eq!(
        Authenticator::decode(&auth.encode().unwrap()).unwrap(),
        auth
    );

    let rep = ApRep {
        enc_part: EncryptedData {
            etype: 18,
            kvno: None,
            cipher: vec![1; 30],
        },
    };
    assert_eq!(ApRep::decode(&rep.encode().unwrap()).unwrap(), rep);
    let part = EncApRepPart {
        ctime: t("20260101000000Z"),
        cusec: 5,
        subkey: Some(key_of(18, 2)),
        seq_number: Some(7),
    };
    assert_eq!(EncApRepPart::decode(&part.encode().unwrap()).unwrap(), part);

    let e = KrbError {
        ctime: Some(t("20260101000000Z")),
        cusec: Some(1),
        stime: t("20260101000001Z"),
        susec: 2,
        error_code: -5,
        crealm: Some("A".into()),
        cname: Some(PrincipalName::new(name_type::PRINCIPAL, &["x"])),
        realm: "B".into(),
        sname: PrincipalName::krbtgt("B"),
        e_text: Some("text".into()),
        e_data: Some(vec![1, 2, 3]),
    };
    assert_eq!(KrbError::decode(&e.encode().unwrap()).unwrap(), e);
}

#[test]
fn kerberos_der_integer_edges() {
    // Hand-derived: 02 02 ff 76 is -138, 02 05 00 ff ff ff ff is 4294967295.
    let neg = KrbError {
        ctime: None,
        cusec: None,
        stime: t("20260101000000Z"),
        susec: 0,
        error_code: -138,
        crealm: None,
        cname: None,
        realm: "R".into(),
        sname: PrincipalName::krbtgt("R"),
        e_text: None,
        e_data: None,
    };
    let der = neg.encode().unwrap();
    assert!(der.windows(6).any(|w| w == hex("a6 04 02 02 ff 76")));
    assert_eq!(KrbError::decode(&der).unwrap().error_code, -138);
    let big = EncApRepPart {
        ctime: t("20260101000000Z"),
        cusec: 0,
        subkey: None,
        seq_number: Some(u32::MAX),
    };
    let der = big.encode().unwrap();
    assert!(
        der.windows(9)
            .any(|w| w == hex("a3 07 02 05 00 ff ff ff ff"))
    );
}

/// Replace `from` by `to` (same length) in `msg`, fixing no lengths.
fn patch(msg: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    assert_eq!(from.len(), to.len());
    let at = msg
        .windows(from.len())
        .position(|w| w == from)
        .expect("pattern present");
    let mut out = msg.to_vec();
    out[at..at + to.len()].copy_from_slice(to);
    out
}

#[test]
fn kerberos_der_rejects_malformed() {
    let asreq = hex(ASREQ_HEX);
    // Wrong protocol version, wrong msg-type, wrong application tag.
    assert!(
        KdcReq::decode(&patch(
            &asreq,
            &hex("a1 03 02 01 05"),
            &hex("a1 03 02 01 04")
        ))
        .is_err()
    );
    assert!(
        KdcReq::decode(&patch(
            &asreq,
            &hex("a2 03 02 01 0a"),
            &hex("a2 03 02 01 0c")
        ))
        .is_err()
    );
    let mut bad_tag = asreq.clone();
    bad_tag[0] = 0x6b;
    assert!(KdcReq::decode(&bad_tag).is_err());
    assert!(KdcRep::decode(&asreq).is_err());
    // Trailing octet.
    let mut trailing = asreq.clone();
    trailing.push(0);
    assert!(KdcReq::decode(&trailing).is_err());
    // Non-minimal INTEGER: 02 04 00 00 00 78 has two redundant leading zero octets.
    let nonminimal_int = patch(
        &asreq,
        &hex("a7 06 02 04 12 34 56 78"),
        &hex("a7 06 02 04 00 00 00 78"),
    );
    assert!(KdcReq::decode(&nonminimal_int).is_err());
    // Non-minimal length: 6a 81 87 -> 6a 82 00 87.
    let mut long_form = hex("6a 82 00 87");
    long_form.extend_from_slice(&asreq[3..]);
    assert!(KdcReq::decode(&long_form).is_err());
    // Indefinite length.
    assert!(KdcReq::decode(&hex("6a 80 30 00 00 00")).is_err());
    // KerberosTime with a '.' where a digit belongs.
    assert!(KdcReq::decode(&patch(&asreq, b"20370101000000Z", b"2037010100000.Z")).is_err());
    // A GeneralString that is not UTF-8.
    assert!(KdcReq::decode(&patch(&asreq, b"alice", &[b'a', 0xff, b'i', b'c', b'e'])).is_err());
    // A negative value where the nonce wants a UInt32.
    assert!(
        KdcReq::decode(&patch(
            &asreq,
            &hex("02 04 12 34 56 78"),
            &hex("02 04 92 34 56 78")
        ))
        .is_err()
    );
    // Fields out of order: re-tag [1] cname as [9], which now comes before [2].
    let mut out_of_order = asreq.clone();
    let at = out_of_order
        .windows(2)
        .position(|w| w == [0xa1, 0x12])
        .unwrap();
    out_of_order[at] = 0xa9;
    assert!(KdcReq::decode(&out_of_order).is_err());
    // Empty input.
    assert!(KdcReq::decode(&[]).is_err());
    assert!(KdcRep::decode(&[]).is_err());
    assert!(Ticket::decode(&[]).is_err());
    assert!(KrbError::decode(&[0x7e]).is_err());
    // A length that claims four gigabytes: refused without allocating.
    assert!(KdcReq::decode(&hex("6a 84 ff ff ff ff 30")).is_err());
}

#[test]
fn kerberos_der_tolerates_known_extension_fields_only_in_order() {
    // An extension field after the last known one (RFC 6806 puts one at [12] of EncKDCRepPart,
    // per this crate's reading; unverified) is skipped; anything else trailing is an error.
    let part = grant_fixture(18);
    let der = part.encode().unwrap();
    // 79 82 hh ll 30 82 hh ll body
    assert_eq!(der[0], 0x79);
    assert_eq!(der[1], 0x82);
    assert_eq!(der[4], 0x30);
    assert_eq!(der[5], 0x82);
    let seq_body = der[8..].to_vec();
    let wrap = |tag: u8, body: &[u8]| -> Vec<u8> {
        let mut v = vec![tag, 0x82];
        v.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        v.extend_from_slice(body);
        v
    };
    let with = |extra: &[u8]| -> Vec<u8> {
        let mut b = seq_body.clone();
        b.extend_from_slice(extra);
        wrap(0x79, &wrap(0x30, &b))
    };
    assert_eq!(EncKdcRepPart::decode(&with(&[])).unwrap(), part);
    assert_eq!(
        EncKdcRepPart::decode(&with(&hex("ac 03 04 01 00"))).unwrap(),
        part
    );
    // Not context-tagged, or a number at or below the last known one.
    assert!(EncKdcRepPart::decode(&with(&hex("04 01 00"))).is_err());
    assert!(EncKdcRepPart::decode(&with(&hex("ab 03 04 01 00"))).is_err());
}

#[test]
fn kerberos_der_bounds() {
    let mut req = KdcReq::decode(&hex(ASREQ_HEX)).unwrap();
    req.req_body.etype = vec![18; 65];
    assert_eq!(req.encode(), Err(Error::TooLong("SEQUENCE OF")));
    req.req_body.etype = vec![18; 64];
    assert!(KdcReq::decode(&req.encode().unwrap()).is_ok());
    req.req_body.cname = Some(PrincipalName::new(1, &["a"; 17]));
    assert_eq!(req.encode(), Err(Error::TooLong("name-string")));

    // A METHOD-DATA of 64 entries decodes, 65 does not (hand-built).
    let entry = hex("30 0a a1 03 02 01 01 a2 03 04 01 00");
    for (count, ok) in [(64usize, true), (65, false)] {
        let mut body = Vec::new();
        for _ in 0..count {
            body.extend_from_slice(&entry);
        }
        let mut md = vec![0x30, 0x82];
        md.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        md.extend_from_slice(&body);
        assert_eq!(decode_method_data(&md).is_ok(), ok, "{count} entries");
    }
    // Oversized messages and blobs.
    assert!(KdcReq::decode(&vec![0u8; (1 << 20) + 1]).is_err());
    let ap = ApRep {
        enc_part: EncryptedData {
            etype: 18,
            kvno: None,
            cipher: vec![0; (1 << 20) + 1],
        },
    };
    assert!(ApRep::decode(&ap.encode().unwrap()).is_err());
    assert!(key_of(18, 1).decrypt(1, &vec![0; (1 << 20) + 100]).is_err());
    assert!(
        key_of(18, 1)
            .encrypt(1, &[0; 16], &vec![0; (1 << 20) + 1])
            .is_err()
    );
}

#[test]
fn kerberos_decoders_never_panic_on_damage() {
    let part = grant_fixture(18).encode().unwrap();
    let auth = Authenticator {
        crealm: "EXAMPLE.COM".into(),
        cname: PrincipalName::new(name_type::PRINCIPAL, &["alice"]),
        cksum: None,
        cusec: 1,
        ctime: t("20260101000000Z"),
        subkey: Some(key_of(17, 1)),
        seq_number: Some(1),
        authorization_data: None,
    }
    .encode()
    .unwrap();
    let rep = KdcRep {
        exchange: Exchange::As,
        padata: vec![],
        crealm: "X".into(),
        cname: PrincipalName::new(1, &["u"]),
        ticket: ticket_fixture(),
        enc_part: EncryptedData {
            etype: 18,
            kvno: None,
            cipher: vec![1; 5],
        },
    }
    .encode()
    .unwrap();
    let samples: Vec<Vec<u8>> = vec![
        hex(ASREQ_HEX),
        hex(KRBERR_HEX),
        hex(TICKET_HEX),
        hex(APREQ_HEX),
        part,
        auth,
        rep,
    ];
    let all = |b: &[u8]| {
        let _ = KdcReq::decode(b);
        let _ = KdcRep::decode(b);
        let _ = EncKdcRepPart::decode(b);
        let _ = Ticket::decode(b);
        let _ = ApReq::decode(b);
        let _ = ApRep::decode(b);
        let _ = Authenticator::decode(b);
        let _ = EncApRepPart::decode(b);
        let _ = KrbError::decode(b);
        let _ = PaEncTsEnc::decode(b);
        let _ = decode_method_data(b);
        let _ = gss_unframe(b);
    };
    for s in &samples {
        for cut in 0..s.len() {
            all(&s[..cut]);
        }
        for i in 0..s.len() {
            for flip in [0x01u8, 0x80, 0xff] {
                let mut m = s.clone();
                m[i] ^= flip;
                all(&m);
            }
        }
    }
    // Every strict prefix of a well-formed message is an error for its own decoder.
    let req = hex(ASREQ_HEX);
    for cut in 0..req.len() {
        assert!(KdcReq::decode(&req[..cut]).is_err(), "cut {cut}");
    }
    let err = hex(KRBERR_HEX);
    for cut in 0..err.len() {
        assert!(KrbError::decode(&err[..cut]).is_err(), "cut {cut}");
    }
}

// ---------------------------------------------------------------------------------------------
// A test KDC and acceptor, built from this crate's own primitives. Nothing here is a vector from
// a specification or a capture: it proves the client's messages are the ones its own decoders and
// key schedule accept, and that every check the client makes can fail.
// ---------------------------------------------------------------------------------------------

const REALM: &str = "EXAMPLE.COM";
const PASSWORD: &str = "Zx9-DISTINCT-pw-42";
const NOW: &str = "20260601120000Z";

struct Kdc {
    etype: i32,
    client_key: EncryptionKey,
    tgs_key: EncryptionKey,
    session: EncryptionKey,
    service_key: EncryptionKey,
    service_session: EncryptionKey,
    clock: KerberosTime,
}

impl Kdc {
    fn new(etype: i32) -> Self {
        let salt = default_salt(REALM, &PrincipalName::new(name_type::PRINCIPAL, &["alice"]));
        Self {
            etype,
            client_key: string_to_key(etype, PASSWORD.as_bytes(), &salt, Some(&[0, 0, 0x10, 0]))
                .unwrap(),
            tgs_key: key_of(etype, 60),
            session: key_of(etype, 70),
            service_key: key_of(etype, 80),
            service_session: key_of(etype, 90),
            clock: t(NOW),
        }
    }

    fn error(&self, code: i32, e_data: Option<Vec<u8>>) -> Vec<u8> {
        KrbError {
            ctime: None,
            cusec: None,
            stime: self.clock,
            susec: 0,
            error_code: code,
            crealm: None,
            cname: None,
            realm: REALM.into(),
            sname: PrincipalName::krbtgt(REALM),
            e_text: None,
            e_data,
        }
        .encode()
        .unwrap()
    }

    fn preauth_required(&self) -> Vec<u8> {
        let info = EtypeInfoEntry::encode_list(
            &[EtypeInfoEntry {
                etype: self.etype,
                salt: Some(b"EXAMPLE.COMalice".to_vec()),
                s2kparams: Some(vec![0, 0, 0x10, 0]),
            }],
            true,
        )
        .unwrap();
        // METHOD-DATA by hand: SEQUENCE { PA-DATA { [1] 19, [2] OCTET STRING info } }.
        let mut pa = hex("a1 03 02 01 13 a2");
        pa.push(u8::try_from(info.len() + 2).unwrap());
        pa.push(0x04);
        pa.push(u8::try_from(info.len()).unwrap());
        pa.extend_from_slice(&info);
        let mut md = vec![0x30, u8::try_from(pa.len() + 2).unwrap(), 0x30];
        md.push(u8::try_from(pa.len()).unwrap());
        md.extend_from_slice(&pa);
        self.error(KDC_ERR_PREAUTH_REQUIRED, Some(md))
    }

    fn kdc_rep(
        &self,
        exchange: Exchange,
        req: &KdcReq,
        enc_key: &EncryptionKey,
        enc_usage: u32,
        nonce: u32,
    ) -> Vec<u8> {
        let ticket = Ticket {
            realm: REALM.into(),
            sname: req.req_body.sname.clone().unwrap(),
            enc_part: EncryptedData {
                etype: self.etype,
                kvno: Some(2),
                cipher: if exchange == Exchange::As {
                    self.tgs_key
                        .encrypt(2, &conf_for(self.etype, 5), self.session.expose_value())
                        .unwrap()
                } else {
                    self.service_key
                        .encrypt(
                            2,
                            &conf_for(self.etype, 5),
                            self.service_session.expose_value(),
                        )
                        .unwrap()
                },
            },
        };
        let (key, flags) = if exchange == Exchange::As {
            (
                self.session.clone(),
                flag::FORWARDABLE | flag::INITIAL | flag::PRE_AUTHENT,
            )
        } else {
            (self.service_session.clone(), flag::FORWARDABLE)
        };
        let part = EncKdcRepPart {
            exchange,
            key,
            last_req: vec![],
            nonce,
            key_expiration: None,
            flags,
            authtime: self.clock,
            starttime: Some(self.clock),
            endtime: t("20260601220000Z"),
            renew_till: None,
            srealm: REALM.into(),
            sname: req.req_body.sname.clone().unwrap(),
            caddr: None,
        };
        KdcRep {
            exchange,
            padata: vec![],
            crealm: REALM.into(),
            cname: PrincipalName::new(name_type::PRINCIPAL, &["alice"]),
            ticket,
            enc_part: EncryptedData {
                etype: enc_key.keytype,
                kvno: None,
                cipher: enc_key
                    .encrypt(
                        enc_usage,
                        &conf_for(enc_key.keytype, 6),
                        &part.encode().unwrap(),
                    )
                    .unwrap(),
            },
        }
        .encode()
        .unwrap()
    }

    /// Answer an AS-REQ the way a KDC that insists on pre-authentication does.
    fn answer_as(&self, req: &[u8]) -> Vec<u8> {
        let req = KdcReq::decode(req).unwrap();
        assert_eq!(req.exchange, Exchange::As);
        let Some(pa) = req
            .padata
            .iter()
            .find(|p| p.padata_type == PA_ENC_TIMESTAMP)
        else {
            return self.preauth_required();
        };
        let enc = {
            let body = pa.padata_value.clone();
            // PA-ENC-TIMESTAMP is an EncryptedData; decode it with the ticket's helper types by
            // re-parsing: etype [0], cipher [2].
            let ed = parse_encrypted_data(&body);
            assert_eq!(ed.etype, self.etype);
            ed
        };
        let plain = self
            .client_key
            .decrypt(usage::AS_REQ_PA_ENC_TIMESTAMP, &enc.cipher)
            .expect("pre-authentication decrypts under the client key");
        let ts = PaEncTsEnc::decode(&plain).unwrap();
        assert!(ts.patimestamp.unix().abs_diff(self.clock.unix()) < 300);
        self.kdc_rep(
            Exchange::As,
            &req,
            &self.client_key,
            usage::AS_REP_ENC_PART,
            req.req_body.nonce,
        )
    }

    /// Answer a TGS-REQ: check the authenticator and its checksum as a KDC must.
    fn answer_tgs(&self, req: &[u8], expect_subkey: bool) -> Vec<u8> {
        let req = KdcReq::decode(req).unwrap();
        assert_eq!(req.exchange, Exchange::Tgs);
        assert!(req.req_body.cname.is_none());
        let pa = &req.padata[0];
        assert_eq!(pa.padata_type, 1);
        let ap = ApReq::decode(&pa.padata_value).unwrap();
        assert_eq!(ap.ap_options, 0);
        // The ticket is the TGT: its encrypted part carries the session key.
        let sk = self.tgs_key.decrypt(2, &ap.ticket.enc_part.cipher).unwrap();
        assert_eq!(sk, self.session.expose_value());
        let auth = Authenticator::decode(
            &self
                .session
                .decrypt(usage::TGS_REQ_AUTH, &ap.authenticator.cipher)
                .unwrap(),
        )
        .unwrap();
        let ck = auth.cksum.expect("TGS authenticator carries a checksum");
        assert_eq!(
            ck.cksumtype,
            EncType::from_code(self.etype).unwrap().checksum_type()
        );
        self.session
            .verify_checksum(
                usage::TGS_REQ_AUTH_CKSUM,
                &req.req_body.encode().unwrap(),
                &ck.checksum,
            )
            .expect("checksum covers the DER of req-body");
        assert!(auth.ctime.unix().abs_diff(self.clock.unix()) < 300);
        assert_eq!(auth.subkey.is_some(), expect_subkey);
        let (key, key_usage) = match &auth.subkey {
            Some(k) => (k.clone(), usage::TGS_REP_ENC_PART_SUBKEY),
            None => (self.session.clone(), usage::TGS_REP_ENC_PART_SESSION),
        };
        self.kdc_rep(Exchange::Tgs, &req, &key, key_usage, req.req_body.nonce)
    }
}

/// `EncryptedData` fields without access to the crate's private parser: etype [0], kvno [1]?,
/// cipher [2]. Assumes short-form and 0x81/0x82 lengths as the crate emits them.
fn parse_encrypted_data(der: &[u8]) -> EncryptedData {
    fn tlv(b: &[u8]) -> (u8, &[u8], &[u8]) {
        let tag = b[0];
        let (len, off) = match b[1] {
            n if n < 0x80 => (usize::from(n), 2),
            0x81 => (usize::from(b[2]), 3),
            0x82 => (usize::from(u16::from_be_bytes([b[2], b[3]])), 4),
            _ => panic!("length form"),
        };
        (tag, &b[off..off + len], &b[off + len..])
    }
    let (tag, mut body, rest) = tlv(der);
    assert_eq!(tag, 0x30);
    assert_eq!(rest.len(), 0);
    let mut etype = 0;
    let mut kvno = None;
    let mut cipher = Vec::new();
    while !body.is_empty() {
        let (tag, inner, next) = tlv(body);
        let (_, value, _) = tlv(inner);
        match tag {
            0xa0 => etype = i32::from(value[value.len() - 1]),
            0xa1 => kvno = Some(i32::from(value[value.len() - 1])),
            0xa2 => cipher = value.to_vec(),
            _ => panic!("unexpected field"),
        }
        body = next;
    }
    EncryptedData {
        etype,
        kvno,
        cipher,
    }
}

fn run_as(kdc: &Kdc, etypes: Vec<i32>) -> TicketGrant {
    let mut params = AsParams::for_tgt("alice", REALM, t("20260601220000Z"), 0x0bad_cafe);
    params.etypes = etypes;
    // The helper serves KDCs of every type, an RC4-only one included: the hint may pick RC4 here
    // (the default policy would not; see kerberos_as_hint_policy_*).
    let mut client = AsClient::new(params, ClientSecret::password(PASSWORD))
        .unwrap()
        .with_policy(AsPolicy {
            allow_rc4: true,
            ..AsPolicy::default()
        });
    // 1. No pre-authentication: the KDC asks for it and says which key.
    let first = client.build_as_req().unwrap();
    let reply = kdc.answer_as(&first);
    let err = client.process_error(&reply).unwrap();
    assert_eq!(err.error_code, KDC_ERR_PREAUTH_REQUIRED);
    // 2. With the encrypted timestamp.
    let second = client
        .build_as_req_preauth(t(NOW), 250_000, &conf_for(kdc.etype, 7))
        .unwrap();
    let rep = kdc.answer_as(&second);
    match client.process_as_rep(&rep).unwrap() {
        Reply::Granted(g) => g,
        Reply::Error(e) => panic!("KDC error {}", e.error_code),
    }
}

#[test]
fn kerberos_as_exchange_all_types() {
    for etype in ETYPES {
        let kdc = Kdc::new(etype);
        let grant = run_as(
            &kdc,
            vec![
                ETYPE_AES256_CTS_HMAC_SHA1_96,
                ETYPE_AES128_CTS_HMAC_SHA1_96,
                ETYPE_RC4_HMAC,
            ],
        );
        assert_eq!(grant.session_key, kdc.session, "etype {etype}");
        assert_eq!(grant.crealm, REALM);
        assert_eq!(grant.sname, PrincipalName::krbtgt(REALM));
        assert_eq!(grant.authtime, t(NOW));
        assert!(grant.flags & flag::INITIAL != 0 && grant.flags & flag::PRE_AUTHENT != 0);
        assert_eq!(grant.ticket.realm, REALM);
    }
}

#[test]
fn kerberos_as_exchange_with_a_key_instead_of_a_password() {
    let kdc = Kdc::new(ETYPE_AES256_CTS_HMAC_SHA1_96);
    let params = AsParams::for_tgt("alice", REALM, t("20260601220000Z"), 1);
    let mut client = AsClient::new(params, ClientSecret::key(kdc.client_key.clone())).unwrap();
    let err = client
        .process_error(&kdc.answer_as(&client.build_as_req().unwrap()))
        .unwrap();
    assert_eq!(err.error_code, KDC_ERR_PREAUTH_REQUIRED);
    let req = client
        .build_as_req_preauth(t(NOW), 1, &conf_for(18, 1))
        .unwrap();
    let rep = kdc.answer_as(&req);
    // The nonce differs from the first request's? No: same params, same nonce.
    assert!(matches!(
        client.process_as_rep(&rep).unwrap(),
        Reply::Granted(_)
    ));
    // A key of another type is refused rather than used.
    let other = ClientSecret::key(key_of(ETYPE_AES128_CTS_HMAC_SHA1_96, 1));
    let mut c2 = AsClient::new(AsParams::for_tgt("alice", REALM, t(NOW), 2), other).unwrap();
    c2.process_error(&kdc.preauth_required()).unwrap();
    assert!(
        c2.build_as_req_preauth(t(NOW), 1, &conf_for(18, 1))
            .is_err()
    );
}

#[test]
fn kerberos_as_rep_checks_fail_when_they_should() {
    let kdc = Kdc::new(ETYPE_AES256_CTS_HMAC_SHA1_96);
    let mk = || {
        let params = AsParams::for_tgt("alice", REALM, t("20260601220000Z"), 0x0bad_cafe);
        let mut c = AsClient::new(params, ClientSecret::password(PASSWORD)).unwrap();
        c.process_error(&kdc.preauth_required()).unwrap();
        let req = c.build_as_req_preauth(t(NOW), 5, &conf_for(18, 3)).unwrap();
        (c, kdc.answer_as(&req))
    };
    let (client, good) = mk();
    assert!(matches!(
        client.process_as_rep(&good).unwrap(),
        Reply::Granted(_)
    ));

    // Wrong password: the key differs, the integrity check fails.
    let params = AsParams::for_tgt("alice", REALM, t("20260601220000Z"), 0x0bad_cafe);
    let mut wrong =
        AsClient::new(params.clone(), ClientSecret::password("not the password")).unwrap();
    wrong.process_error(&kdc.preauth_required()).unwrap();
    assert_eq!(
        wrong.process_as_rep(&good),
        Err(Error::Invalid("integrity check"))
    );

    // A different nonce in the request than in the reply (replayed reply).
    let mut other_nonce = params.clone();
    other_nonce.nonce ^= 1;
    let mut c = AsClient::new(other_nonce, ClientSecret::password(PASSWORD)).unwrap();
    c.process_error(&kdc.preauth_required()).unwrap();
    assert_eq!(c.process_as_rep(&good), Err(Error::Invalid("nonce")));

    // An encryption type that was not requested.
    let mut only_rc4 = params.clone();
    only_rc4.etypes = vec![ETYPE_RC4_HMAC];
    let c = AsClient::new(only_rc4, ClientSecret::password(PASSWORD)).unwrap();
    assert_eq!(
        c.process_as_rep(&good),
        Err(Error::Invalid("encryption type not requested"))
    );

    // Damaged reply, a TGS-REP, a KRB-ERROR (returned, not an Err).
    let mut bad = good.clone();
    let n = bad.len();
    bad[n - 3] ^= 1;
    assert!(client.process_as_rep(&bad).is_err());
    assert_eq!(
        client.process_as_rep(&hex(ASREQ_HEX)).unwrap_err(),
        Error::Invalid("KDC-REP tag")
    );
    match client
        .process_as_rep(&kdc.error(KDC_ERR_PREAUTH_FAILED_CODE, None))
        .unwrap()
    {
        Reply::Error(e) => assert_eq!(e.error_code, KDC_ERR_PREAUTH_FAILED_CODE),
        Reply::Granted(_) => panic!("granted"),
    }
    // Unusable parameters.
    let mut none = params.clone();
    none.etypes = vec![];
    assert!(AsClient::new(none, ClientSecret::password(PASSWORD)).is_err());
    let mut unknown = params;
    unknown.etypes = vec![3];
    assert!(AsClient::new(unknown, ClientSecret::password(PASSWORD)).is_err());
    // Confounder of the wrong length, microseconds out of range.
    let (c, _) = mk();
    assert!(c.build_as_req_preauth(t(NOW), 1, &[0; 3]).is_err());
    assert!(
        c.build_as_req_preauth(t(NOW), 1_000_000, &conf_for(18, 1))
            .is_err()
    );
}

const KDC_ERR_PREAUTH_FAILED_CODE: i32 = rdpkit::kerberos::KDC_ERR_PREAUTH_FAILED;

#[test]
fn kerberos_preauth_uses_the_salt_and_iteration_count_the_kdc_gave() {
    // The KDC says: salt "EXAMPLE.COMalice", 4096 iterations. A client left to the default salt
    // would use the same, so change the hint: a different salt must give a different key and the
    // KDC (which uses the default) must then reject the timestamp.
    let kdc = Kdc::new(ETYPE_AES128_CTS_HMAC_SHA1_96);
    let mut c = AsClient::new(
        AsParams::for_tgt("alice", REALM, t(NOW), 3),
        ClientSecret::password(PASSWORD),
    )
    .unwrap()
    // The hint below asks for 7 iterations, under the default floor.
    .with_policy(AsPolicy {
        min_s2k_iterations: 1,
        ..AsPolicy::default()
    });
    let info = EtypeInfoEntry::encode_list(
        &[EtypeInfoEntry {
            etype: ETYPE_AES128_CTS_HMAC_SHA1_96,
            salt: Some(b"OTHER.SALT".to_vec()),
            s2kparams: Some(vec![0, 0, 0, 7]),
        }],
        true,
    )
    .unwrap();
    let mut pa = hex("a1 03 02 01 13 a2");
    pa.push(u8::try_from(info.len() + 2).unwrap());
    pa.extend_from_slice(&[0x04, u8::try_from(info.len()).unwrap()]);
    pa.extend_from_slice(&info);
    let mut md = vec![
        0x30,
        u8::try_from(pa.len() + 2).unwrap(),
        0x30,
        u8::try_from(pa.len()).unwrap(),
    ];
    md.extend_from_slice(&pa);
    let err = kdc.error(KDC_ERR_PREAUTH_REQUIRED, Some(md));
    c.process_error(&err).unwrap();
    let req =
        KdcReq::decode(&c.build_as_req_preauth(t(NOW), 0, &conf_for(17, 1)).unwrap()).unwrap();
    // The request is for the type the hint named, first of those requested.
    let ed = parse_encrypted_data(&req.padata[0].padata_value);
    assert_eq!(ed.etype, ETYPE_AES128_CTS_HMAC_SHA1_96);
    let expected =
        string_to_key(17, PASSWORD.as_bytes(), b"OTHER.SALT", Some(&[0, 0, 0, 7])).unwrap();
    let plain = expected
        .decrypt(usage::AS_REQ_PA_ENC_TIMESTAMP, &ed.cipher)
        .expect("encrypted under the key from the hinted salt and iteration count");
    assert_eq!(PaEncTsEnc::decode(&plain).unwrap().patimestamp, t(NOW));
    assert!(
        kdc.client_key
            .decrypt(usage::AS_REQ_PA_ENC_TIMESTAMP, &ed.cipher)
            .is_err()
    );
}

fn tgs_params(kdc: &Kdc, subkey: Option<EncryptionKey>) -> TgsParams {
    let _ = kdc;
    TgsParams {
        sname: PrincipalName::new(name_type::SRV_HST, &["host", "srv.example.com"]),
        realm: REALM.into(),
        kdc_options: flag::FORWARDABLE | flag::CANONICALIZE,
        till: t("20260601220000Z"),
        nonce: 0x5eed_0001,
        etypes: vec![ETYPE_AES256_CTS_HMAC_SHA1_96, ETYPE_AES128_CTS_HMAC_SHA1_96],
        now: t(NOW),
        usec: 17,
        subkey,
    }
}

#[test]
fn kerberos_tgs_exchange_with_and_without_subkey() {
    for etype in ETYPES {
        let kdc = Kdc::new(etype);
        let tgt = run_as(&kdc, vec![etype]);
        for with_subkey in [false, true] {
            let subkey = with_subkey.then(|| key_of(etype, 120));
            let mut p = tgs_params(&kdc, subkey.clone());
            p.etypes = vec![etype];
            let req = build_tgs_req(&tgt, &p, &conf_for(etype, 8)).unwrap();
            let rep = kdc.answer_tgs(&req, with_subkey);
            let got = process_tgs_rep(&rep, &tgt, subkey.as_ref(), p.nonce).unwrap();
            let Reply::Granted(g) = got else {
                panic!("error")
            };
            assert_eq!(g.session_key, kdc.service_session, "etype {etype}");
            assert_eq!(g.sname, p.sname);
            assert_eq!(g.crealm, REALM);

            // Wrong nonce, wrong key choice, and tampering all fail.
            assert_eq!(
                process_tgs_rep(&rep, &tgt, subkey.as_ref(), p.nonce ^ 1),
                Err(Error::Invalid("nonce"))
            );
            if with_subkey {
                assert!(process_tgs_rep(&rep, &tgt, None, p.nonce).is_err());
            } else {
                assert!(process_tgs_rep(&rep, &tgt, Some(&key_of(etype, 121)), p.nonce).is_err());
            }
            let mut bad = rep.clone();
            let n = bad.len();
            bad[n - 1] ^= 0x40;
            assert!(process_tgs_rep(&bad, &tgt, subkey.as_ref(), p.nonce).is_err());
        }
    }
}

#[test]
fn kerberos_tgs_req_rejects_bad_inputs_and_as_rep_is_not_a_tgs_rep() {
    let kdc = Kdc::new(ETYPE_AES256_CTS_HMAC_SHA1_96);
    let tgt = run_as(&kdc, vec![18]);
    let p = tgs_params(&kdc, None);
    assert!(
        build_tgs_req(&tgt, &p, &[0; 8]).is_err(),
        "confounder length"
    );
    let mut bad = p.clone();
    bad.usec = 1_000_000;
    assert!(build_tgs_req(&tgt, &bad, &conf_for(18, 1)).is_err());
    bad = p.clone();
    bad.etypes = vec![];
    assert!(build_tgs_req(&tgt, &bad, &conf_for(18, 1)).is_err());
    let req = build_tgs_req(&tgt, &p, &conf_for(18, 1)).unwrap();
    let as_rep = {
        let params = AsParams::for_tgt("alice", REALM, t(NOW), 9);
        let _ = params;
        kdc.answer_as(&req_as(&kdc))
    };
    assert_eq!(
        process_tgs_rep(&as_rep, &tgt, None, p.nonce),
        Err(Error::Invalid("not a TGS-REP"))
    );
    // The request carries the TGT and a PA-TGS-REQ (type 1); no cname in the body.
    let decoded = KdcReq::decode(&req).unwrap();
    assert_eq!(decoded.padata.len(), 1);
    assert_eq!(decoded.req_body.realm, REALM);
    assert_eq!(
        ApReq::decode(&decoded.padata[0].padata_value)
            .unwrap()
            .ticket,
        tgt.ticket
    );
}

fn req_as(kdc: &Kdc) -> Vec<u8> {
    let mut c = AsClient::new(
        AsParams::for_tgt("alice", REALM, t(NOW), 9),
        ClientSecret::password(PASSWORD),
    )
    .unwrap();
    c.process_error(&kdc.preauth_required()).unwrap();
    c.build_as_req_preauth(t(NOW), 1, &conf_for(18, 4)).unwrap()
}

fn service_ticket(kdc: &Kdc, etype: i32) -> TicketGrant {
    let tgt = run_as(kdc, vec![etype]);
    let mut p = tgs_params(kdc, None);
    p.etypes = vec![etype];
    let req = build_tgs_req(&tgt, &p, &conf_for(etype, 8)).unwrap();
    let rep = kdc.answer_tgs(&req, false);
    match process_tgs_rep(&rep, &tgt, None, p.nonce).unwrap() {
        Reply::Granted(g) => g,
        Reply::Error(_) => panic!("error"),
    }
}

/// The acceptor: opens the ticket, checks the authenticator and the GSS checksum, answers.
struct Acceptor {
    subkey: Option<EncryptionKey>,
    seq: u32,
}

impl Acceptor {
    fn accept(
        &self,
        kdc: &Kdc,
        token: &[u8],
        expect_flags: u32,
        expect_mutual: bool,
    ) -> (Option<Vec<u8>>, EncryptionKey, Option<EncryptionKey>, u32) {
        let tok = gss_unframe(token).unwrap();
        assert_eq!(tok.mech, OID_KERBEROS_V5);
        assert_eq!(tok.tok_id, TOK_AP_REQ);
        let ap = ApReq::decode(&tok.message).unwrap();
        assert_eq!(ap.ap_options & flag::MUTUAL_REQUIRED != 0, expect_mutual);
        let session = EncryptionKey::new(
            ap.ticket.enc_part.etype,
            kdc.service_key
                .decrypt(2, &ap.ticket.enc_part.cipher)
                .unwrap()
                .into_vec(),
        );
        let auth = Authenticator::decode(
            &session
                .decrypt(usage::AP_REQ_AUTH, &ap.authenticator.cipher)
                .unwrap(),
        )
        .unwrap();
        let ck = auth.cksum.unwrap();
        assert_eq!(ck.cksumtype, 0x8003);
        assert_eq!(&ck.checksum[..4], &[0x10, 0, 0, 0]);
        assert_eq!(&ck.checksum[4..20], &[0u8; 16]);
        assert_eq!(
            u32::from_le_bytes(ck.checksum[20..24].try_into().unwrap()),
            expect_flags
        );
        assert_eq!(ck.checksum.len(), 24);
        let seq = auth
            .seq_number
            .expect("RFC 4121 4.1.1: sequence number present");
        let reply = expect_mutual.then(|| {
            let part = EncApRepPart {
                ctime: auth.ctime,
                cusec: auth.cusec,
                subkey: self.subkey.clone(),
                seq_number: Some(self.seq),
            };
            let rep = ApRep {
                enc_part: EncryptedData {
                    etype: session.keytype,
                    kvno: None,
                    cipher: session
                        .encrypt(
                            usage::AP_REP_ENC_PART,
                            &conf_for(session.keytype, 10),
                            &part.encode().unwrap(),
                        )
                        .unwrap(),
                },
            };
            gss_frame(OID_KERBEROS_V5, TOK_AP_REP, &rep.encode().unwrap()).unwrap()
        });
        (reply, session, auth.subkey, seq)
    }
}

use rdpkit::spnego::OID_KERBEROS_V5;

#[test]
fn kerberos_ap_exchange_and_gss_contexts() {
    for etype in [ETYPE_AES256_CTS_HMAC_SHA1_96, ETYPE_AES128_CTS_HMAC_SHA1_96] {
        for (init_subkey, acc_subkey) in
            [(false, false), (true, false), (true, true), (false, true)]
        {
            let kdc = Kdc::new(etype);
            let svc = service_ticket(&kdc, etype);
            let flags = gss_flag::MUTUAL
                | gss_flag::REPLAY
                | gss_flag::SEQUENCE
                | gss_flag::CONF
                | gss_flag::INTEG;
            let isub = init_subkey.then(|| key_of(etype, 130));
            let asub = acc_subkey.then(|| key_of(etype, 140));
            let params = ApReqParams {
                ticket: &svc.ticket,
                session_key: &svc.session_key,
                crealm: &svc.crealm,
                cname: &svc.cname,
                ctime: t(NOW),
                cusec: 424_242,
                subkey: isub.as_ref(),
                seq_number: 0x0102_0304,
                gss_flags: flags,
                channel_bindings: [0; 16],
                mutual_required: true,
            };
            let ap = build_ap_req(&params, &conf_for(etype, 11)).unwrap();
            let token = gss_frame(OID_KERBEROS_V5, TOK_AP_REQ, &ap).unwrap();

            let acceptor = Acceptor {
                subkey: asub.clone(),
                seq: 0x0a0b_0c0d,
            };
            let (reply, session, got_isub, iseq) = acceptor.accept(&kdc, &token, flags, true);
            assert_eq!(session, kdc.service_session);
            assert_eq!(got_isub, isub);
            assert_eq!(iseq, 0x0102_0304);

            // Initiator processes the AP-REP.
            let reply = reply.unwrap();
            let un = gss_unframe(&reply).unwrap();
            assert_eq!(un.tok_id, TOK_AP_REP);
            let Reply::Granted(info) =
                process_ap_rep(&un.message, &svc.session_key, t(NOW), 424_242).unwrap()
            else {
                panic!("error")
            };
            assert_eq!(info.subkey, asub);
            assert_eq!(info.seq_number, Some(0x0a0b_0c0d));
            // A reply for another time is a failed mutual authentication; so is a wrong key.
            assert_eq!(
                process_ap_rep(&un.message, &svc.session_key, t(NOW), 424_243),
                Err(Error::Invalid("mutual authentication"))
            );
            assert!(process_ap_rep(&un.message, &key_of(etype, 1), t(NOW), 424_242).is_err());

            // Per-message tokens: base key is the acceptor subkey, else the initiator subkey,
            // else the session key (RFC 4121 2).
            let base = asub
                .clone()
                .or(isub.clone())
                .unwrap_or(svc.session_key.clone());
            let mut ini = GssContext::new(
                base.clone(),
                true,
                acc_subkey,
                u64::from(0x0102_0304u32),
                u64::from(0x0a0b_0c0du32),
            )
            .unwrap();
            let mut acc = GssContext::new(
                base,
                false,
                acc_subkey,
                u64::from(0x0a0b_0c0du32),
                u64::from(0x0102_0304u32),
            )
            .unwrap();
            for round in 0..3u8 {
                let msg = vec![round; 5 + usize::from(round) * 20];
                let mic = ini.get_mic(&msg).unwrap();
                acc.verify_mic(&mic, &msg).unwrap();
                let mic = acc.get_mic(&msg).unwrap();
                ini.verify_mic(&mic, &msg).unwrap();
                for seal in [true, false] {
                    let w = ini.wrap(&msg, seal, &conf_for(etype, 12)).unwrap();
                    assert_eq!(acc.unwrap(&w).unwrap(), msg);
                    let w = acc.wrap(&msg, seal, &conf_for(etype, 13)).unwrap();
                    assert_eq!(ini.unwrap(&w).unwrap(), msg);
                }
            }
        }
    }
}

#[test]
fn kerberos_ap_exchange_without_mutual_and_with_channel_bindings() {
    let kdc = Kdc::new(ETYPE_AES128_CTS_HMAC_SHA1_96);
    let svc = service_ticket(&kdc, 17);
    let bnd = [0xabu8; 16];
    let params = ApReqParams {
        ticket: &svc.ticket,
        session_key: &svc.session_key,
        crealm: &svc.crealm,
        cname: &svc.cname,
        ctime: t(NOW),
        cusec: 1,
        subkey: None,
        seq_number: 9,
        gss_flags: gss_flag::INTEG | gss_flag::CONF,
        channel_bindings: bnd,
        mutual_required: false,
    };
    let ap = build_ap_req(&params, &conf_for(17, 1)).unwrap();
    let decoded = ApReq::decode(&ap).unwrap();
    assert_eq!(decoded.ap_options, 0);
    let session = &svc.session_key;
    let auth = Authenticator::decode(&session.decrypt(11, &decoded.authenticator.cipher).unwrap())
        .unwrap();
    let ck = auth.cksum.unwrap();
    assert_eq!(&ck.checksum[4..20], &bnd);
    assert_eq!(rdpkit::kerberos::gss_checksum_body(&bnd, 48), ck.checksum);
    // Delegation is refused (not built), as are a bad confounder and bad microseconds.
    let mut d = params.clone();
    d.gss_flags |= gss_flag::DELEG;
    assert_eq!(
        build_ap_req(&d, &conf_for(17, 1)),
        Err(Error::Unsupported("delegation"))
    );
    assert!(build_ap_req(&params, &[0; 4]).is_err());
    let mut u = params;
    u.cusec = 1_000_000;
    assert!(build_ap_req(&u, &conf_for(17, 1)).is_err());
}

#[test]
fn kerberos_gss_framing() {
    // Derived: 60 LL 06 09 <OID> <TOK_ID> <message>.
    let f = gss_frame(OID_KERBEROS_V5, TOK_AP_REQ, b"abc").unwrap();
    assert_eq!(
        f,
        hex("60 10 06 09 2a 86 48 86 f7 12 01 02 02 01 00 61 62 63")
    );
    let u = gss_unframe(&f).unwrap();
    assert_eq!(u.mech, OID_KERBEROS_V5);
    assert_eq!(u.tok_id, TOK_AP_REQ);
    assert_eq!(u.message, b"abc");
    // The Microsoft OID (1.2.840.48018.1.2.2) differs in the fourth arc only.
    assert_eq!(OID_MS_KERBEROS_V5, hex("2a 86 48 82 f7 12 01 02 02"));
    assert_eq!(
        gss_unframe(&gss_frame(OID_MS_KERBEROS_V5, TOK_AP_REP, b"").unwrap())
            .unwrap()
            .message,
        b""
    );
    for bad in [
        &hex("61 10 06 09 2a 86 48 86 f7 12 01 02 02 01 00 61 62 63")[..],
        &hex("60 10 04 09 2a 86 48 86 f7 12 01 02 02 01 00 61 62 63"),
        &hex("60 0d 06 09 2a 86 48 86 f7 12 01 02 02 01"),
        &hex("60 02 06 00"),
        &hex("60 00"),
    ] {
        assert!(gss_unframe(bad).is_err(), "{bad:02x?}");
    }
}

/// Contexts whose sender rotates as MS-KILE 3.4.5.4.1 reads (`EC` 16, rotation `RRC + EC`): the
/// tests below that derive that reading from the specification pin it explicitly, because it is
/// no longer the default (a Windows acceptor rejected it).
fn contexts_literal(etype: i32) -> (GssContext, GssContext) {
    let (i, a) = contexts(etype);
    (
        i.with_wrap_style(WrapStyle::MsKileLiteral),
        a.with_wrap_style(WrapStyle::MsKileLiteral),
    )
}

fn contexts(etype: i32) -> (GssContext, GssContext) {
    let key = key_of(etype, 150);
    (
        GssContext::new(key.clone(), true, false, 100, 200).unwrap(),
        GssContext::new(key, false, false, 200, 100).unwrap(),
    )
}

#[test]
fn kerberos_gss_token_layouts_derived() {
    // RFC 4121 4.2.6.1 and 4.2.6.2 layouts, checked field by field.
    let (mut ini, mut acc) = contexts_literal(18);
    let mic = ini.get_mic(b"payload").unwrap();
    assert_eq!(mic.len(), 16 + 12);
    assert_eq!(&mic[..8], &hex("04 04 00 ff ff ff ff ff"));
    assert_eq!(&mic[8..16], &100u64.to_be_bytes());
    let mic2 = acc.get_mic(b"payload").unwrap();
    assert_eq!(&mic2[..3], &hex("04 04 01"), "SentByAcceptor");
    assert_eq!(&mic2[8..16], &200u64.to_be_bytes());

    let sealed = ini.wrap(b"payload", true, &conf_for(18, 1)).unwrap();
    // MS-KILE 3.4.5.4.1: sealed EC is 16 (not zero), RRC is 28.
    assert_eq!(
        &sealed[..8],
        &hex("05 04 02 ff 00 10 00 1c"),
        "Sealed, EC 16, RRC 28"
    );
    assert_eq!(&sealed[8..16], &101u64.to_be_bytes());
    // 16 (confounder) + 7 + 16 (filler) + 16 (header copy) + 12 (HMAC) after the header.
    assert_eq!(sealed.len(), 16 + 16 + 7 + 16 + 16 + 12);
    let clear = ini.wrap(b"payload", false, &[]).unwrap();
    // Not sealed: EC is the checksum length (RFC 4121 4.2.3), RRC is 12 (MS-KILE 3.4.5.4.1).
    assert_eq!(
        &clear[..8],
        &hex("05 04 00 ff 00 0c 00 0c"),
        "EC is the checksum length, RRC 12"
    );
    // Rotated right by RRC + EC = 24 over a body of 19 (MS-KILE 3.4.5.4.1): 24 mod 19 = 5.
    assert_eq!(&clear[16 + 5..16 + 12], b"payload");
    assert_eq!(clear.len(), 16 + 7 + 12);
}

#[test]
fn kerberos_gss_unwrap_sealed_refuses_an_unsealed_token_without_consuming_it() {
    let (mut ini, mut acc) = contexts(18);
    let clear = ini.wrap(b"x", false, &[]).unwrap();
    assert_eq!(
        acc.unwrap_sealed(&clear),
        Err(Error::Invalid("Wrap token is not sealed"))
    );
    // The sequence number was not consumed: the plain unwrap still takes it.
    assert_eq!(acc.unwrap(&clear).unwrap(), b"x");
    let sealed = ini.wrap(b"y", true, &conf_for(18, 1)).unwrap();
    assert_eq!(acc.unwrap_sealed(&sealed).unwrap(), b"y");
}

#[test]
fn kerberos_gss_wrap_sender_rotation_matches_ms_kile() {
    // MS-KILE 3.4.5.4.1: sealed EC 16 and RRC 28; unsealed RRC 12. RFC 4121 4.2.5: the body after
    // the header is rotated right by RRC; MS-KILE says RRC+EC, the crate's default (44 sealed).
    // Undo it by hand and open the pieces with the key.
    let key = key_of(18, 150);
    let (mut ini, _) = contexts_literal(18);
    let w = ini.wrap(b"rotated", true, &conf_for(18, 1)).unwrap();
    assert_eq!(u16::from_be_bytes([w[4], w[5]]), 16, "EC");
    assert_eq!(u16::from_be_bytes([w[6], w[7]]), 28, "RRC");
    let body = &w[16..];
    let mut unrotated = body[44..].to_vec();
    unrotated.extend_from_slice(&body[..44]);
    let plain = key.decrypt(24, &unrotated).unwrap();
    assert_eq!(&plain[..7], b"rotated");
    assert_eq!(&plain[7..23], &[0u8; 16], "filler");
    assert_eq!(&plain[23..27], &w[..4]);
    assert_eq!(&plain[27..29], &[0, 16], "encrypted copy keeps EC");
    assert_eq!(&plain[29..31], &[0, 0], "encrypted copy has RRC zero");
    assert_eq!(plain.len(), 7 + 16 + 16);
    let c = ini.wrap(b"rotated", false, &[]).unwrap();
    assert_eq!(u16::from_be_bytes([c[6], c[7]]), 12);
    // Body is 7 + 12 = 19 octets, rotated by 12 + 12 = 24, which is 5 modulo 19.
    assert_eq!(&c[16 + 5..16 + 12], b"rotated");
    // An all-zero-length message still rotates cleanly.
    let (mut i2, mut a2) = contexts(18);
    for seal in [true, false] {
        let e = i2.wrap(b"", seal, &conf_for(18, 4)).unwrap();
        assert_eq!(a2.unwrap(&e).unwrap(), b"");
    }
}

#[test]
fn kerberos_gss_accepts_rotated_tokens() {
    // RRC (RFC 4121 4.2.5): rotate the part after the header right by `rrc`; the receiver must
    // undo it for any count, including one longer than the token.
    for seal in [true, false] {
        for rrc in [0usize, 1, 12, 28, 40, 1000, 65535] {
            let (mut ini, mut acc) = contexts(17);
            let w = ini
                .wrap(b"rotate me please", seal, &conf_for(17, 3))
                .unwrap();
            // The sender already rotated by its own RRC (28 sealed, 12 not); undo that to get
            // the canonical body, then rotate by the count under test.
            let sent = usize::from(u16::from_be_bytes([w[6], w[7]]));
            let sent_body = &w[16..];
            let sr = sent % sent_body.len();
            let mut canon = sent_body[sr..].to_vec();
            canon.extend_from_slice(&sent_body[..sr]);
            let body = &canon[..];
            let r = rrc % body.len();
            let mut rotated = w[..16].to_vec();
            rotated[6..8].copy_from_slice(&u16::try_from(rrc).unwrap().to_be_bytes());
            rotated.extend_from_slice(&body[body.len() - r..]);
            rotated.extend_from_slice(&body[..body.len() - r]);
            assert_eq!(
                acc.unwrap(&rotated).unwrap(),
                b"rotate me please",
                "seal {seal} rrc {rrc}"
            );
        }
    }
}

#[test]
fn kerberos_gss_rejects_tampering_replay_reflection() {
    let (mut ini, mut acc) = contexts(18);
    let msg = b"integrity matters".to_vec();
    let mic = ini.get_mic(&msg).unwrap();
    // Every flipped octet of a MIC token, and altered data, fail; the failure leaves the receiver
    // able to accept the genuine token afterwards (the sequence number did not move).
    for i in 0..mic.len() {
        let mut bad = mic.clone();
        bad[i] ^= 1;
        assert!(acc.verify_mic(&bad, &msg).is_err(), "mic octet {i}");
    }
    assert!(acc.verify_mic(&mic, b"integrity matterz").is_err());
    assert!(acc.verify_mic(&mic[..mic.len() - 1], &msg).is_err());
    acc.verify_mic(&mic, &msg).unwrap();
    // Replay: the same token again carries an old sequence number.
    assert_eq!(
        acc.verify_mic(&mic, &msg),
        Err(Error::Invalid("sequence number"))
    );
    // Reflection: a token the initiator sent is not valid when sent back to it.
    let again = ini.get_mic(&msg).unwrap();
    assert_eq!(
        ini.verify_mic(&again, &msg),
        Err(Error::Invalid("token direction"))
    );
    // A skipped token: strict sequence.
    let _lost = ini.get_mic(&msg).unwrap();
    let next = ini.get_mic(&msg).unwrap();
    assert_eq!(
        acc.verify_mic(&next, &msg),
        Err(Error::Invalid("sequence number"))
    );

    // Wrap, sealed and not: every flipped octet fails.
    for seal in [true, false] {
        let (mut ini, mut acc) = contexts(18);
        let w = ini.wrap(&msg, seal, &conf_for(18, 2)).unwrap();
        for i in 0..w.len() {
            let mut bad = w.clone();
            bad[i] ^= 1;
            // RRC (6, 7) and EC (4, 5) changes can leave a token that still verifies only if the
            // result is the original; none does here.
            assert!(acc.unwrap(&bad).is_err(), "seal {seal} octet {i}");
        }
        assert!(acc.unwrap(&w[..w.len() - 1]).is_err());
        assert!(acc.unwrap(&w[..15]).is_err());
        assert_eq!(acc.unwrap(&w).unwrap(), msg);
        assert_eq!(acc.unwrap(&w), Err(Error::Invalid("sequence number")));
    }
    // A MIC token is not a Wrap token and vice versa; a Sealed flag in a MIC is refused.
    let (mut ini, mut acc) = contexts(18);
    let mic = ini.get_mic(b"x").unwrap();
    assert!(acc.unwrap(&mic).is_err());
    let w = ini.wrap(b"x", false, &[]).unwrap();
    assert!(acc.verify_mic(&w, b"x").is_err());
    // A token that claims the AcceptorSubkey flag when the context has none.
    let mut flagged = ini.get_mic(b"x").unwrap();
    flagged[2] |= 0x04;
    assert_eq!(
        acc.verify_mic(&flagged, b"x"),
        Err(Error::Invalid("AcceptorSubkey flag"))
    );
}

#[test]
fn kerberos_gss_context_limits() {
    assert!(GssContext::new(key_of(ETYPE_RC4_HMAC, 1), true, false, 0, 0).is_ok());
    assert!(
        GssContext::new(
            EncryptionKey::new(ETYPE_RC4_HMAC, vec![0; 3]),
            true,
            false,
            0,
            0
        )
        .is_err()
    );
    assert!(GssContext::new(EncryptionKey::new(18, vec![0; 3]), true, false, 0, 0).is_err());
    let (mut ini, _) = contexts(18);
    assert!(ini.wrap(b"x", true, &[0; 5]).is_err(), "confounder length");
    // The sequence counter cannot wrap silently (the last number, u64::MAX, is never sent).
    let mut end = GssContext::new(key_of(18, 1), true, false, u64::MAX - 1, 0).unwrap();
    assert!(end.get_mic(b"x").is_ok());
    assert_eq!(end.get_mic(b"x"), Err(Error::Invalid("sequence number")));
}

#[test]
fn kerberos_secrets_never_appear_in_debug_or_errors() {
    use std::fmt::Write;
    let kdc = Kdc::new(ETYPE_AES256_CTS_HMAC_SHA1_96);
    let mut client = AsClient::new(
        AsParams::for_tgt("alice", REALM, t(NOW), 77),
        ClientSecret::password(PASSWORD),
    )
    .unwrap();
    client.process_error(&kdc.preauth_required()).unwrap();
    let req = client
        .build_as_req_preauth(t(NOW), 1, &conf_for(18, 9))
        .unwrap();
    let grant = match client.process_as_rep(&kdc.answer_as(&req)).unwrap() {
        Reply::Granted(g) => g,
        Reply::Error(_) => panic!("error"),
    };
    let svc = service_ticket(&kdc, 18);
    let ap_key = key_of(18, 33);
    let mut out = String::new();
    write!(
        out,
        "{client:?} {:?} {:?}",
        ClientSecret::password(PASSWORD),
        grant
    )
    .unwrap();
    write!(out, " {:?} {:?}", grant.session_key, kdc.client_key).unwrap();
    write!(out, " {:?}", ClientSecret::key(kdc.client_key.clone())).unwrap();
    write!(
        out,
        " {:?}",
        Authenticator {
            crealm: "R".into(),
            cname: PrincipalName::new(1, &["u"]),
            cksum: None,
            cusec: 0,
            ctime: t(NOW),
            subkey: Some(ap_key.clone()),
            seq_number: None,
            authorization_data: None,
        }
    )
    .unwrap();
    write!(out, " {:?}", grant_fixture(18)).unwrap();
    let (ini, _) = contexts(18);
    write!(out, " {ini:?} {svc:?}").unwrap();
    // Errors from failing paths.
    let wrong = AsClient::new(
        AsParams::for_tgt("alice", REALM, t(NOW), 77),
        ClientSecret::password(PASSWORD),
    )
    .unwrap();
    let e1 = wrong.process_as_rep(&hex(ASREQ_HEX)).unwrap_err();
    let e2 = string_to_key(
        ETYPE_AES256_CTS_HMAC_SHA1_96,
        PASSWORD.as_bytes(),
        b"s",
        Some(&[0; 4]),
    )
    .unwrap_err();
    write!(out, " {e1} {e1:?} {e2} {e2:?}").unwrap();

    assert!(!out.contains(PASSWORD), "password leaked: {out}");
    assert!(!out.contains("DISTINCT"));
    for key in [
        &grant.session_key,
        &kdc.client_key,
        &ap_key,
        &svc.session_key,
    ] {
        let h = to_hex(key.expose_value());
        assert!(!out.contains(&h), "key hex leaked");
        let dec = format!("{:?}", key.expose_value());
        assert!(!out.contains(&dec), "key bytes leaked as a list");
    }
    assert!(out.contains("<redacted"));
    assert!(format!("{:?}", ClientSecret::password(PASSWORD)).contains("redacted"));
}

#[test]
fn kerberos_gss_key_usages_are_the_numbers_of_rfc4121_2() {
    // Derived from RFC 4121 2 and 4.2.4: open each token with the usage number written out, so a
    // swapped constant (consistent on both ends of this crate) is still caught.
    let key = key_of(18, 150);
    let (mut ini, mut acc) = contexts_literal(18);
    // Sealed: encrypt(plaintext | header-with-RRC-0), seal usages 24 (initiator) and 22 (acceptor).
    for (ctx, seal_usage, sign_usage) in [(&mut ini, 24u32, 25u32), (&mut acc, 22, 23)] {
        let w = ctx.wrap(b"pinned", true, &conf_for(18, 1)).unwrap();
        // Undo the sender's rotation by RRC + EC = 44 (MS-KILE 3.4.5.4.1) before decrypting.
        let mut body = w[16 + 44..].to_vec();
        body.extend_from_slice(&w[16..16 + 44]);
        let plain = key.decrypt(seal_usage, &body).unwrap();
        assert_eq!(&plain[..6], b"pinned");
        assert_eq!(&plain[6..22], &[0u8; 16], "EC filler");
        // The encrypted header copy has RRC zero; the clear one carries 28.
        let mut copy = w[..16].to_vec();
        copy[6..8].copy_from_slice(&[0, 0]);
        assert_eq!(&plain[22..], &copy[..]);
        // MIC: checksum usages 25 (initiator) and 23 (acceptor).
        let mic = ctx.get_mic(b"pinned").unwrap();
        let mut input = b"pinned".to_vec();
        input.extend_from_slice(&mic[..16]);
        key.verify_checksum(sign_usage, &input, &mic[16..]).unwrap();
        let clear = ctx.wrap(b"pinned", false, &[]).unwrap();
        let mut input = b"pinned".to_vec();
        input.extend_from_slice(&clear[..4]);
        input.extend_from_slice(&[0; 4]);
        input.extend_from_slice(&clear[8..16]);
        // RFC 4121 2: an unsealed Wrap token uses the Wrap (seal) usage, 24 or 22, not the MIC one.
        // Rotated right by RRC + EC = 24 over 6 + 12 = 18 octets, which is 6: undo it, then the
        // checksum is the last 12 octets.
        let rot = &clear[16..];
        let mut body = rot[6..].to_vec();
        body.extend_from_slice(&rot[..6]);
        assert_eq!(&body[..6], b"pinned");
        key.verify_checksum(seal_usage, &input, &body[6..]).unwrap();
        assert!(key.verify_checksum(sign_usage, &input, &body[6..]).is_err());
    }
}

#[test]
fn kerberos_gss_wrap_failure_does_not_consume_a_sequence_number() {
    let (mut ini, mut acc) = contexts(18);
    assert!(ini.wrap(b"x", true, &[0; 5]).is_err());
    // The peer still expects sequence 0.
    let w = ini.wrap(b"x", true, &conf_for(18, 2)).unwrap();
    assert_eq!(acc.unwrap(&w).unwrap(), b"x");
}

#[test]
fn kerberos_rc4_usage9_policy_text_versus_erratum_2562() {
    // RFC 4757 3 item 9 reads T=8; verified erratum 2562 says T=9. Default is the text.
    let conf = conf_for(ETYPE_RC4_HMAC, 1);
    let text = key_of(ETYPE_RC4_HMAC, 5);
    let errata = key_of(ETYPE_RC4_HMAC, 5).with_rc4_usage9(Rc4Usage9::Erratum2562);
    let c9 = text.encrypt(9, &conf, b"abc").unwrap();
    assert_eq!(c9, text.encrypt(8, &conf, b"abc").unwrap());
    // Under the erratum, usage 9 is its own message type and differs from 8 and 3.
    let e9 = errata.encrypt(9, &conf, b"abc").unwrap();
    assert_ne!(e9, c9);
    assert_eq!(errata.decrypt(9, &e9).unwrap(), b"abc");
    assert!(errata.decrypt(8, &e9).is_err());
    assert_eq!(
        errata.encrypt(8, &conf, b"abc").unwrap(),
        text.encrypt(8, &conf, b"abc").unwrap()
    );
    // AS-REP (3) still maps to 8 under both policies.
    assert_eq!(
        errata.encrypt(3, &conf, b"abc").unwrap(),
        text.encrypt(8, &conf, b"abc").unwrap()
    );
    // Checksums use the same message type.
    assert_ne!(
        text.checksum(9, b"d").unwrap(),
        errata.checksum(9, b"d").unwrap()
    );
    // AES is unaffected.
    let aes = key_of(ETYPE_AES128_CTS_HMAC_SHA1_96, 5).with_rc4_usage9(Rc4Usage9::Erratum2562);
    let c = aes.encrypt(9, &conf_for(17, 1), b"abc").unwrap();
    assert_eq!(key_of(17, 5).decrypt(9, &c).unwrap(), b"abc");
}

#[test]
fn kerberos_decoders_enforce_size_constraints_of_rfc4120() {
    // KerberosFlags is BIT STRING (SIZE (32..MAX)) (RFC 4120 5.2.8): AP-REQ ap-options with 32
    // bits decodes; 16 bits and 0 bits do not.
    let good = hex(APREQ_HEX);
    assert!(ApReq::decode(&good).is_ok());
    let field = hex("a2 07 03 05 00 20 00 00 00");
    let at = good.windows(field.len()).position(|w| w == field).unwrap();
    let with = |new: &[u8]| {
        let cut = field.len() - new.len();
        let mut m = good[..at].to_vec();
        m.extend_from_slice(new);
        m.extend_from_slice(&good[at + field.len()..]);
        m[2] -= u8::try_from(cut).unwrap();
        m[5] -= u8::try_from(cut).unwrap();
        m
    };
    assert!(ApReq::decode(&with(&field)).is_ok(), "harness: same field");
    assert!(ApReq::decode(&with(&hex("a2 05 03 03 00 20 00"))).is_err());
    assert!(ApReq::decode(&with(&hex("a2 03 03 01 00"))).is_err());
    // 33 bits (unused = 7, five octets) is allowed.
    let long = hex("a2 08 03 06 07 20 00 00 00 80");
    let mut m = with(&field);
    m.splice(at..at + field.len(), long.iter().copied());
    m[2] += 1;
    m[5] += 1;
    assert!(ApReq::decode(&m).is_ok());

    // ETYPE-INFO2 is SEQUENCE SIZE (1..MAX): empty is an error; ETYPE-INFO has no bound.
    let pa = |t: i32| {
        [PaData {
            padata_type: t,
            padata_value: hex("30 00"),
        }]
    };
    assert!(rdpkit::kerberos::etype_info_from(&pa(PA_ETYPE_INFO2)).is_err());
    assert_eq!(
        rdpkit::kerberos::etype_info_from(&pa(PA_ETYPE_INFO)).unwrap(),
        vec![]
    );

    // An empty optional additional-tickets is the same as an omitted one (RFC 4120 5.1.3).
    let mut req = hex(ASREQ_HEX);
    req.extend_from_slice(&hex("ab 02 30 00"));
    // Fix the enclosing lengths: [APPLICATION 10] (81 87), SEQUENCE (81 84), [4] (78), SEQUENCE (76).
    let bump = |m: &mut Vec<u8>, from: &[u8], to: &[u8]| {
        *m = patch(m, from, to);
    };
    bump(
        &mut req,
        &hex("6a 81 87 30 81 84"),
        &hex("6a 81 8b 30 81 88"),
    );
    bump(&mut req, &hex("a4 78 30 76"), &hex("a4 7c 30 7a"));
    // The new field sits after the last field of the body, so splice it inside the body.
    let n = req.len();
    let tail = req.split_off(n - 4);
    let at = req.len();
    req.splice(at..at, tail);
    let decoded = KdcReq::decode(&req).unwrap();
    assert_eq!(decoded.req_body.additional_tickets, None);
}

#[test]
fn kerberos_as_rep_names_must_match_the_request() {
    let kdc = Kdc::new(ETYPE_AES256_CTS_HMAC_SHA1_96);
    let mut params = AsParams::for_tgt("alice", REALM, t("20260601220000Z"), 0x0bad_cafe);
    params.kdc_options = flag::FORWARDABLE | flag::RENEWABLE_OK; // no canonicalize
    let start = |p: &AsParams| {
        let mut c = AsClient::new(p.clone(), ClientSecret::password(PASSWORD)).unwrap();
        c.process_error(&kdc.preauth_required()).unwrap();
        c
    };
    let c = start(&params);
    let req = c.build_as_req_preauth(t(NOW), 5, &conf_for(18, 3)).unwrap();
    let good = kdc.answer_as(&req);
    assert!(matches!(
        c.process_as_rep(&good).unwrap(),
        Reply::Granted(_)
    ));
    // The names of the reply are re-encoded unencrypted fields: damage each in turn.
    let rep = KdcRep::decode(&good).unwrap();
    let reencode = |f: &dyn Fn(&mut KdcRep)| {
        let mut r = rep.clone();
        f(&mut r);
        r.encode().unwrap()
    };
    let bad_cname = reencode(&|r| r.cname = PrincipalName::new(name_type::PRINCIPAL, &["mallory"]));
    assert!(c.process_as_rep(&bad_cname).is_err());
    let bad_crealm = reencode(&|r| r.crealm = "OTHER.EXAMPLE".into());
    assert!(c.process_as_rep(&bad_crealm).is_err());
    // The ticket's names must equal the authenticated ones in the encrypted part.
    let bad_ticket = reencode(&|r| r.ticket.sname = PrincipalName::krbtgt("OTHER.EXAMPLE"));
    assert_eq!(
        c.process_as_rep(&bad_ticket),
        Err(Error::Invalid(
            "ticket names differ from the encrypted part"
        ))
    );
    let bad_ticket_realm = reencode(&|r| r.ticket.realm = "OTHER.EXAMPLE".into());
    assert!(c.process_as_rep(&bad_ticket_realm).is_err());
    // A client that asked for another server does not accept this reply.
    let mut other = params.clone();
    other.sname = PrincipalName::new(name_type::SRV_INST, &["krbtgt", "OTHER.EXAMPLE"]);
    assert_eq!(
        start(&other).process_as_rep(&good),
        Err(Error::Invalid("reply server name differs from the request"))
    );
    // With canonicalize (RFC 6806 4) the KDC may change the client name.
    let mut canon = params.clone();
    canon.kdc_options |= flag::CANONICALIZE;
    assert!(matches!(
        start(&canon).process_as_rep(&bad_cname).unwrap(),
        Reply::Granted(_)
    ));
}

#[test]
fn kerberos_tgs_rep_names_are_checked() {
    let kdc = Kdc::new(ETYPE_AES256_CTS_HMAC_SHA1_96);
    let tgt = run_as(&kdc, vec![18]);
    let mut p = tgs_params(&kdc, None);
    p.etypes = vec![18];
    p.kdc_options = flag::FORWARDABLE; // no canonicalize
    let rep = kdc.answer_tgs(&build_tgs_req(&tgt, &p, &conf_for(18, 8)).unwrap(), false);
    assert!(process_tgs_rep(&rep, &tgt, None, p.nonce).is_ok());
    assert!(process_tgs_rep_for(&rep, &tgt, &p).is_ok());
    let parsed = KdcRep::decode(&rep).unwrap();
    let reencode = |f: &dyn Fn(&mut KdcRep)| {
        let mut r = parsed.clone();
        f(&mut r);
        r.encode().unwrap()
    };
    let bad_cname = reencode(&|r| r.cname = PrincipalName::new(name_type::PRINCIPAL, &["bob"]));
    assert!(process_tgs_rep(&bad_cname, &tgt, None, p.nonce).is_err());
    let bad_crealm = reencode(&|r| r.crealm = "OTHER.EXAMPLE".into());
    assert!(process_tgs_rep(&bad_crealm, &tgt, None, p.nonce).is_err());
    let bad_ticket = reencode(&|r| r.ticket.sname = PrincipalName::new(1, &["x"]));
    assert!(process_tgs_rep(&bad_ticket, &tgt, None, p.nonce).is_err());
    // The request-aware entry point also checks the server name; canonicalize lifts that.
    let mut asked_other = p.clone();
    asked_other.sname = PrincipalName::new(name_type::SRV_HST, &["host", "other.example.com"]);
    assert_eq!(
        process_tgs_rep_for(&rep, &tgt, &asked_other),
        Err(Error::Invalid("reply server name differs from the request"))
    );
    asked_other.kdc_options |= flag::CANONICALIZE;
    assert!(process_tgs_rep_for(&rep, &tgt, &asked_other).is_ok());
}

#[test]
fn kerberos_plaintext_wrapper_is_redacted_and_opens_with_into_vec() {
    let key = key_of(18, 3);
    let c = key.encrypt(7, &conf_for(18, 1), b"top secret").unwrap();
    let p = key.decrypt(7, &c).unwrap();
    assert_eq!(&p[..], b"top secret");
    assert_eq!(p, b"top secret");
    let shown = format!("{p:?}");
    assert!(
        !shown.contains("top") && shown.contains("redacted"),
        "{shown}"
    );
    assert_eq!(p.into_vec(), b"top secret");
    // RFC 4757 7.1 context flags.
    assert_eq!(gss_flag::IDENTIFY, 0x2000);
    assert_eq!(gss_flag::EXTENDED_ERROR, 0x4000);
}

// ---------------------------------------------------------------------------------------------
// Interoperability changes (docs/notes/kerberos-interop.md section 4)
// ---------------------------------------------------------------------------------------------

use rdpkit::kerberos::{
    ApOptionsAd, ApReqOptions, ErrorKind, KDC_ERR_PREAUTH_FAILED, KDC_ERR_WRONG_REALM,
    KERB_AP_ERR_TYPE_SKEW_RECOVERY, KERB_ERR_TYPE_EXTENDED, KRB_AP_ERR_SKEW, KerbErrorData,
    KerbExtError, PA_PAC_REQUEST, RetryGuard, Usage9Outcome, WrapStyle,
    ap_options_authorization_data, build_ap_req_with, names_eq, principals_eq,
    process_tgs_rep_probing_usage9,
};

#[test]
fn kerberos_string_to_key_ms_kile_4_4_aes128_with_1000_iterations() {
    // MS-KILE 4.4 (specification vector): a password of 120 U+FFFF (240 octets of ff read as
    // UTF-16LE, 360 octets as UTF-8), the salt DOMAIN.COMhostclient.domain.com, 1000 iterations.
    // The page prints the count as eight octets; RFC 3962 4 makes the parameter four, so the low
    // four octets are given.
    let password: String = "\u{ffff}".repeat(120);
    let salt = b"DOMAIN.COMhostclient.domain.com";
    assert_eq!(password.len(), 360);
    let tkey = crypto::pbkdf2_hmac_sha1(password.as_bytes(), salt, 1000, 16);
    assert_eq!(to_hex(&tkey), "c7730daa23521bc16ab83cbee3b37f41");
    let key = string_to_key(
        ETYPE_AES128_CTS_HMAC_SHA1_96,
        password.as_bytes(),
        salt,
        Some(&[0, 0, 0x03, 0xe8]),
    )
    .unwrap();
    assert_eq!(
        to_hex(key.expose_value()),
        "b82ee122531c2d94821ac755bccb5879"
    );
}

fn tlv_bytes(tag: u8, body: &[u8]) -> Vec<u8> {
    assert!(body.len() < 128);
    let mut v = vec![tag, u8::try_from(body.len()).unwrap()];
    v.extend_from_slice(body);
    v
}

/// A `Ticket` whose `kvno` field holds exactly `kvno_int` (a DER INTEGER body), built by hand.
fn ticket_with_kvno_body(kvno_int: &[u8]) -> Vec<u8> {
    let enc = tlv_bytes(
        0x30,
        &[
            tlv_bytes(0xa0, &tlv_bytes(2, &[0x12])),
            tlv_bytes(0xa1, &tlv_bytes(2, kvno_int)),
            tlv_bytes(0xa2, &tlv_bytes(4, &[1, 2, 3])),
        ]
        .concat(),
    );
    let sname = tlv_bytes(
        0x30,
        &[
            tlv_bytes(0xa0, &tlv_bytes(2, &[2])),
            tlv_bytes(0xa1, &tlv_bytes(0x30, &tlv_bytes(0x1b, b"krbtgt"))),
        ]
        .concat(),
    );
    let body = tlv_bytes(
        0x30,
        &[
            tlv_bytes(0xa0, &tlv_bytes(2, &[5])),
            tlv_bytes(0xa1, &tlv_bytes(0x1b, b"EXAMPLE.COM")),
            tlv_bytes(0xa2, &sname),
            tlv_bytes(0xa3, &enc),
        ]
        .concat(),
    );
    tlv_bytes(0x61, &body)
}

#[test]
fn kerberos_kvno_is_signed_32_bit_ms_kile_3_1_5_8() {
    // A negative key version number (an RODC id in the high 16 bits) decodes and round-trips.
    let der = ticket_with_kvno_body(&[0xfe, 0x00, 0x00, 0x05]);
    let t1 = Ticket::decode(&der).unwrap();
    assert_eq!(t1.enc_part.kvno, Some(i32::from_be_bytes([0xfe, 0, 0, 5])));
    assert_eq!(t1.encode().unwrap(), der);
    for (body, want) in [
        (vec![0x80, 0, 0, 0], i32::MIN),
        (vec![0x7f, 0xff, 0xff, 0xff], i32::MAX),
        (vec![0xfe], -2),
    ] {
        let tk = Ticket::decode(&ticket_with_kvno_body(&body)).unwrap();
        assert_eq!(tk.enc_part.kvno, Some(want));
    }
    // RFC 4120 UInt32 above 2^31 is read as the same 32 bits; beyond 32 bits is refused.
    let tk = Ticket::decode(&ticket_with_kvno_body(&[0, 0xff, 0xff, 0xff, 0xfe])).unwrap();
    assert_eq!(tk.enc_part.kvno, Some(-2));
    assert!(Ticket::decode(&ticket_with_kvno_body(&[1, 0, 0, 0, 0])).is_err());
    assert!(Ticket::decode(&ticket_with_kvno_body(&[0x80, 0, 0, 0, 0])).is_err());
}

#[test]
fn kerberos_ticket_der_is_kept_and_forwarded_verbatim() {
    // The UInt32 reading above re-encodes differently; the raw DER is what must go on the wire.
    let raw = ticket_with_kvno_body(&[0, 0xff, 0xff, 0xff, 0xfe]);
    let decoded = Ticket::decode(&raw).unwrap();
    assert_ne!(decoded.encode().unwrap(), raw, "re-encoding changes it");
    let kdc = Kdc::new(ETYPE_AES128_CTS_HMAC_SHA1_96);
    let svc = service_ticket(&kdc, 17);
    let params = ApReqParams {
        ticket: &decoded,
        session_key: &svc.session_key,
        crealm: &svc.crealm,
        cname: &svc.cname,
        ctime: t(NOW),
        cusec: 1,
        subkey: None,
        seq_number: 9,
        gss_flags: gss_flag::INTEG | gss_flag::CONF,
        channel_bindings: [0; 16],
        mutual_required: true,
    };
    let plain = build_ap_req(&params, &conf_for(17, 1)).unwrap();
    let verbatim = build_ap_req_with(
        &params,
        &conf_for(17, 1),
        &ApReqOptions {
            ticket_der: Some(&raw),
            ..ApReqOptions::default()
        },
    )
    .unwrap();
    let contains = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    assert!(contains(&verbatim, &raw));
    assert!(!contains(&plain, &raw));
    // A malformed ticket is refused.
    assert!(
        build_ap_req_with(
            &params,
            &conf_for(17, 1),
            &ApReqOptions {
                ticket_der: Some(&raw[..raw.len() - 1]),
                ..ApReqOptions::default()
            }
        )
        .is_err()
    );
    // A grant from a real AS exchange carries the ticket as sent.
    let tgt = run_as(&kdc, vec![ETYPE_AES128_CTS_HMAC_SHA1_96]);
    assert_eq!(tgt.ticket_der, tgt.ticket.encode().unwrap());
    assert_ne!(tgt.ticket_der.len(), 0);
}

#[test]
fn kerberos_names_compare_case_insensitively_ms_kile_3_1_5_7() {
    assert!(names_eq("EXAMPLE.COM", "example.com"));
    assert!(names_eq("Alice", "aLICE"));
    assert!(names_eq("\u{c9}COLE", "\u{e9}cole"));
    assert!(!names_eq("example.com", "example.org"));
    assert!(!names_eq("a", "ab"));
    // No normalization: precomposed and decomposed forms differ.
    assert!(!names_eq("\u{e9}", "e\u{301}"));
    // Outside the Basic Multilingual Plane nothing is folded.
    assert!(!names_eq("\u{10400}", "\u{10428}"));
    let a = PrincipalName::new(name_type::SRV_HST, &["TERMSRV", "Srv.Example.COM"]);
    let b = PrincipalName::new(name_type::SRV_HST, &["termsrv", "srv.example.com"]);
    assert!(principals_eq(&a, &b));
    assert!(!principals_eq(
        &a,
        &PrincipalName::new(name_type::PRINCIPAL, &["termsrv", "srv.example.com"])
    ));
    assert!(!principals_eq(
        &a,
        &PrincipalName::new(name_type::SRV_HST, &["termsrv"])
    ));
}

#[test]
fn kerberos_as_rep_accepts_a_reply_that_changes_only_the_case_of_names() {
    let kdc = Kdc::new(ETYPE_AES256_CTS_HMAC_SHA1_96);
    let mut params = AsParams::for_tgt("alice", REALM, t("20260601220000Z"), 0x0bad_cafe);
    params.kdc_options = flag::FORWARDABLE | flag::RENEWABLE_OK; // no canonicalize: names are compared
    let mut c = AsClient::new(params, ClientSecret::password(PASSWORD)).unwrap();
    c.process_error(&kdc.preauth_required()).unwrap();
    let req = c.build_as_req_preauth(t(NOW), 5, &conf_for(18, 3)).unwrap();
    let good = kdc.answer_as(&req);
    let mut rep = KdcRep::decode(&good).unwrap();
    rep.crealm = rep.crealm.to_lowercase();
    rep.cname = PrincipalName::new(name_type::PRINCIPAL, &["ALICE"]);
    let shouted = rep.encode().unwrap();
    assert!(matches!(
        c.process_as_rep(&shouted).unwrap(),
        Reply::Granted(_)
    ));
    // A different name is still refused.
    rep.cname = PrincipalName::new(name_type::PRINCIPAL, &["mallory"]);
    assert!(c.process_as_rep(&rep.encode().unwrap()).is_err());
}

#[test]
fn kerberos_krb_error_kerb_error_data_exact_bytes_derived() {
    // DERIVED (MS-KILE 2.2.2): data-type 2, no data-value.
    let skew = KerbErrorData {
        data_type: KERB_AP_ERR_TYPE_SKEW_RECOVERY,
        data_value: None,
    };
    assert_eq!(skew.encode().unwrap(), hex("30 05 a1 03 02 01 02"));
    assert_eq!(
        KerbErrorData::decode(&skew.encode().unwrap()).unwrap(),
        skew
    );
    let ext = KerbExtError {
        status: 0xc000_006d,
        reserved: 0,
        flags: 1,
    };
    let d = KerbErrorData {
        data_type: KERB_ERR_TYPE_EXTENDED,
        data_value: Some(ext.encode().to_vec()),
    };
    assert_eq!(KerbErrorData::decode(&d.encode().unwrap()).unwrap(), d);
    assert_eq!(KerbExtError::decode(&ext.encode()).unwrap(), ext);
    assert!(KerbExtError::decode(&[0; 11]).is_err());
    assert!(KerbErrorData::decode(&hex("30 05 a1 03 02 01")).is_err());
    assert!(KerbErrorData::decode(&[]).is_err());
}

#[test]
fn kerberos_krb_error_classification_never_acts() {
    let kdc = Kdc::new(ETYPE_AES256_CTS_HMAC_SHA1_96);
    let decode = |b: Vec<u8>| KrbError::decode(&b).unwrap();

    // KDC_ERR_PREAUTH_REQUIRED: the methods and the ETYPE-INFO2 hint.
    let e = decode(kdc.preauth_required());
    let ErrorKind::PreauthRequired {
        etype_info,
        methods,
    } = e.classify().unwrap()
    else {
        panic!("not PreauthRequired")
    };
    assert_eq!(etype_info.len(), 1);
    assert_eq!(etype_info[0].etype, ETYPE_AES256_CTS_HMAC_SHA1_96);
    assert!(methods.contains(&PA_ETYPE_INFO2));
    // Malformed METHOD-DATA is an error, not a panic.
    let bad = decode(kdc.error(KDC_ERR_PREAUTH_REQUIRED, Some(vec![1, 2, 3])));
    assert!(bad.classify().is_err());
    // No e-data at all: an empty hint list.
    let none = decode(kdc.error(KDC_ERR_PREAUTH_REQUIRED, None));
    assert_eq!(
        none.classify().unwrap(),
        ErrorKind::PreauthRequired {
            etype_info: vec![],
            methods: vec![]
        }
    );

    // KDC_ERR_PREAUTH_FAILED is reported as such (lockout hazard: the caller must not retry).
    assert_eq!(
        decode(kdc.error(KDC_ERR_PREAUTH_FAILED, None))
            .classify()
            .unwrap(),
        ErrorKind::PreauthFailed
    );

    // KRB_AP_ERR_SKEW with skew recovery: the server time for a caller-driven retry.
    let rec = KerbErrorData {
        data_type: KERB_AP_ERR_TYPE_SKEW_RECOVERY,
        data_value: None,
    }
    .encode()
    .unwrap();
    let e = decode(kdc.error(KRB_AP_ERR_SKEW, Some(rec)));
    assert_eq!(
        e.classify().unwrap(),
        ErrorKind::ClockSkew {
            server_time: t(NOW),
            server_usec: 0,
            recovery_offered: true
        }
    );
    assert_eq!(e.skew_retry_time(), Some((t(NOW), 0)));
    // Without the KERB-ERROR-DATA, MS-KILE 3.2.5.8 gives no retry.
    let e = decode(kdc.error(KRB_AP_ERR_SKEW, None));
    assert_eq!(e.skew_retry_time(), None);
    assert!(matches!(
        e.classify().unwrap(),
        ErrorKind::ClockSkew {
            recovery_offered: false,
            ..
        }
    ));
    // Garbage e-data on a skew error is not an error and not a recovery.
    let e = decode(kdc.error(KRB_AP_ERR_SKEW, Some(vec![9, 9])));
    assert_eq!(e.skew_retry_time(), None);

    // KDC_ERR_WRONG_REALM: crealm is the referral.
    let mut e = decode(kdc.error(KDC_ERR_WRONG_REALM, None));
    e.crealm = Some("CORP.EXAMPLE.COM".into());
    assert_eq!(
        KrbError::decode(&e.encode().unwrap())
            .unwrap()
            .classify()
            .unwrap(),
        ErrorKind::WrongRealm {
            crealm: Some("CORP.EXAMPLE.COM".into()),
            realm: REALM.into()
        }
    );
    assert_eq!(
        decode(kdc.error(99, None)).classify().unwrap(),
        ErrorKind::Other(99)
    );

    // Extended error.
    let ext = KerbExtError {
        status: 0xc000_0133,
        reserved: 0,
        flags: 1,
    };
    let d = KerbErrorData {
        data_type: KERB_ERR_TYPE_EXTENDED,
        data_value: Some(ext.encode().to_vec()),
    }
    .encode()
    .unwrap();
    let e = decode(kdc.error(KRB_AP_ERR_SKEW, Some(d)));
    assert_eq!(e.kerb_ext_error().unwrap(), Some(ext));
    assert_eq!(e.skew_retry_time(), None);
}

#[test]
fn kerberos_pa_pac_request_exact_bytes_derived() {
    // DERIVED (MS-KILE 2.2.3 and 3.1.5.1): KERB-PA-PAC-REQUEST, include-pac TRUE, as PA-DATA 128.
    let p = PaData::pac_request(true).unwrap();
    assert_eq!(p.padata_type, PA_PAC_REQUEST);
    assert_eq!(p.padata_value, hex("30 05 a0 03 01 01 ff"));
    assert_eq!(
        PaData::pac_request(false).unwrap().padata_value,
        hex("30 05 a0 03 01 01 00")
    );
    // Both AS-REQs carry it only when asked, the timestamp first.
    let kdc = Kdc::new(ETYPE_AES256_CTS_HMAC_SHA1_96);
    let params = AsParams::for_tgt("alice", REALM, t("20260601220000Z"), 1);
    let plain = AsClient::new(params.clone(), ClientSecret::password(PASSWORD)).unwrap();
    assert_eq!(
        KdcReq::decode(&plain.build_as_req().unwrap())
            .unwrap()
            .padata
            .len(),
        0
    );
    let mut c = AsClient::new(params, ClientSecret::password(PASSWORD))
        .unwrap()
        .with_pac_request(true);
    let first = KdcReq::decode(&c.build_as_req().unwrap()).unwrap();
    assert_eq!(first.padata, vec![p.clone()]);
    c.process_error(&kdc.preauth_required()).unwrap();
    let second =
        KdcReq::decode(&c.build_as_req_preauth(t(NOW), 5, &conf_for(18, 3)).unwrap()).unwrap();
    assert_eq!(second.padata.len(), 2);
    assert_eq!(second.padata[0].padata_type, PA_ENC_TIMESTAMP);
    assert_eq!(second.padata[1], p);
}

#[test]
fn kerberos_ap_options_authorization_data_exact_bytes_derived() {
    // DERIVED (MS-KILE 3.2.5.8): AD-IF-RELEVANT holding AD-AUTH-DATA-AP-OPTIONS (143) with
    // KERB_AP_OPTIONS_CBT (0x4000, four little-endian octets).
    let ad = ap_options_authorization_data(0x4000).unwrap();
    assert_eq!(ad.len(), 1);
    assert_eq!(ad[0].ad_type, 1);
    assert_eq!(
        ad[0].ad_data,
        hex("30 10 30 0e a0 04 02 02 00 8f a1 06 04 04 00 40 00 00")
    );
    let kdc = Kdc::new(ETYPE_AES128_CTS_HMAC_SHA1_96);
    let svc = service_ticket(&kdc, 17);
    let mut params = ApReqParams {
        ticket: &svc.ticket,
        session_key: &svc.session_key,
        crealm: &svc.crealm,
        cname: &svc.cname,
        ctime: t(NOW),
        cusec: 1,
        subkey: None,
        seq_number: 9,
        gss_flags: gss_flag::INTEG | gss_flag::CONF,
        channel_bindings: [0xab; 16],
        mutual_required: false,
    };
    let authz = |p: &ApReqParams<'_>, o: &ApReqOptions<'_>| {
        let ap = ApReq::decode(&build_ap_req_with(p, &conf_for(17, 1), o).unwrap()).unwrap();
        Authenticator::decode(
            &svc.session_key
                .decrypt(11, &ap.authenticator.cipher)
                .unwrap(),
        )
        .unwrap()
        .authorization_data
    };
    // Channel bindings supplied: the CBT element, and the whole field is the derived DER.
    let got = authz(&params, &ApReqOptions::default()).expect("CBT element");
    assert_eq!(got, ad);
    let ad_der = Authenticator {
        crealm: "R".into(),
        cname: PrincipalName::new(1, &["a"]),
        cksum: None,
        cusec: 0,
        ctime: t(NOW),
        subkey: None,
        seq_number: None,
        authorization_data: Some(got),
    }
    .encode()
    .unwrap();
    let want = hex(
        "a8 1f 30 1d 30 1b a0 03 02 01 01 a1 14 04 12 30 10 30 0e a0 04 02 02 00 8f a1 06 04 04 00 40 00 00",
    );
    assert!(ad_der.windows(want.len()).any(|w| w == want.as_slice()));
    // No channel bindings: none. Omit and explicit flags are honoured.
    params.channel_bindings = [0; 16];
    assert_eq!(authz(&params, &ApReqOptions::default()), None);
    params.channel_bindings = [0xab; 16];
    let omit = ApReqOptions {
        ap_options_ad: ApOptionsAd::Omit,
        ..ApReqOptions::default()
    };
    assert_eq!(authz(&params, &omit), None);
    let both = ApReqOptions {
        ap_options_ad: ApOptionsAd::Flags(0xc000),
        ..ApReqOptions::default()
    };
    assert_eq!(
        authz(&params, &both).unwrap(),
        ap_options_authorization_data(0xc000).unwrap()
    );
}

#[test]
fn kerberos_gss_wrap_styles_are_all_accepted_by_the_receiver() {
    // The sender style is a switch; the receiver tries RRC and RRC + EC and lets the integrity
    // check decide, so every style opens.
    for etype in [18, 17] {
        for style in [
            WrapStyle::MsKile,
            WrapStyle::Rfc4121Plain,
            WrapStyle::MsKileLiteral,
            WrapStyle::WindowsSspi,
        ] {
            for seal in [true, false] {
                let key = key_of(etype, 150);
                let mut ini = GssContext::new(key.clone(), true, false, 100, 200)
                    .unwrap()
                    .with_wrap_style(style);
                let mut acc = GssContext::new(key, false, false, 200, 100).unwrap();
                for len in [0usize, 1, 15, 16, 17, 100] {
                    let msg: Vec<u8> = (0..len).map(|i| u8::try_from(i).unwrap() ^ 0x5c).collect();
                    let w = ini.wrap(&msg, seal, &conf_for(etype, 12)).unwrap();
                    assert_eq!(
                        acc.unwrap(&w).unwrap(),
                        msg,
                        "{etype} {style:?} {seal} {len}"
                    );
                    // A flipped bit is refused under either reading and consumes nothing.
                    let mut bad = ini.wrap(&msg, seal, &conf_for(etype, 12)).unwrap();
                    let good = bad.clone();
                    let n = bad.len();
                    bad[n - 1] ^= 1;
                    assert!(acc.unwrap(&bad).is_err());
                    assert_eq!(acc.unwrap(&good).unwrap(), msg);
                }
            }
        }
    }
}

#[test]
fn kerberos_gss_wrap_default_is_what_a_windows_initiator_sends() {
    // Observed live (Windows Server 2025, `NegotiateStream` with `EncryptAndSign`, AES-256): a
    // sealed token carries `EC` 0 and `RRC` 28 (header `05 04 06 ff 00 00 00 1c`) and a body that
    // is RFC 4121 4.2.5 rotation by 28: the encrypted header copy and the checksum (28 octets)
    // first, then the confounder and the data. A GssContext that was never told a style must send
    // exactly that; the earlier default (`EC` 16, rotated by 44) was rejected by a Windows acceptor
    // (`docs/notes/kerberos-live.md`).
    let key = key_of(18, 150);
    let mut def = GssContext::new(key.clone(), true, false, 1, 1).unwrap();
    let mut plain = GssContext::new(key, true, false, 1, 1)
        .unwrap()
        .with_wrap_style(WrapStyle::Rfc4121Plain);
    let msg = [0x5au8; 32];
    let d = def.wrap(&msg, true, &conf_for(18, 1)).unwrap();
    let p = plain.wrap(&msg, true, &conf_for(18, 1)).unwrap();
    assert_eq!(d[..8], hex("05 04 02 ff 00 00 00 1c")[..]);
    // The size a Windows token had for 32 octets of data: 16 + (16 + 32 + 0 + 16) + 12.
    assert_eq!(d.len(), 92);
    // The unrotated body, rotated right by 28, is the Windows layout.
    let body = &p[16..];
    let mut expect = body[body.len() - 28..].to_vec();
    expect.extend_from_slice(&body[..body.len() - 28]);
    assert_eq!(&d[16..], expect.as_slice());
    assert_eq!(d[8..16], p[8..16]);
}

#[test]
fn kerberos_gss_wrap_style_headers_and_rotation() {
    let key = key_of(18, 150);
    let tok = |style: WrapStyle, seal: bool| {
        let mut c = GssContext::new(key.clone(), true, false, 1, 1)
            .unwrap()
            .with_wrap_style(style);
        c.wrap(b"0123456789", seal, &conf_for(18, 1)).unwrap()
    };
    assert_eq!(tok(WrapStyle::MsKile, true)[4..8], hex("00 10 00 1c"));
    assert_eq!(tok(WrapStyle::Rfc4121Plain, true)[4..8], hex("00 00 00 00"));
    assert_eq!(
        tok(WrapStyle::MsKileLiteral, true)[4..8],
        hex("00 10 00 1c")
    );
    assert_eq!(tok(WrapStyle::WindowsSspi, true)[4..8], hex("00 00 00 1c"));
    assert_eq!(tok(WrapStyle::WindowsSspi, false)[4..8], hex("00 0c 00 0c"));
    assert_eq!(tok(WrapStyle::MsKile, false)[4..8], hex("00 0c 00 0c"));
    assert_eq!(
        tok(WrapStyle::Rfc4121Plain, false)[4..8],
        hex("00 0c 00 00")
    );
    // Same key, sequence number and confounder: the literal style's body is MsKile's body
    // unrotated and rotated again by RRC + EC = 44.
    let a = tok(WrapStyle::MsKile, true);
    let b = tok(WrapStyle::MsKileLiteral, true);
    assert_eq!(a.len(), b.len());
    assert_ne!(a[16..], b[16..]);
    let body_a = &a[16..];
    let n = body_a.len();
    let mut plain = body_a[28..].to_vec();
    plain.extend_from_slice(&body_a[..28]);
    let mut expect = plain[n - 44..].to_vec();
    expect.extend_from_slice(&plain[..n - 44]);
    assert_eq!(&b[16..], expect.as_slice());
}

#[test]
fn kerberos_tgs_rep_usage9_trial_reports_which_reading_opened_it() {
    let kdc = Kdc::new(ETYPE_RC4_HMAC);
    let tgt = run_as(&kdc, vec![ETYPE_RC4_HMAC]);
    // The test KDC encrypts under the reading of its own key: the RFC text (T=8).
    let kdc_reading = Rc4Usage9::Rfc4757Text;
    for client_prefers in [Rc4Usage9::Rfc4757Text, Rc4Usage9::Erratum2562] {
        let subkey = key_of(ETYPE_RC4_HMAC, 120).with_rc4_usage9(client_prefers);
        let mut p = tgs_params(&kdc, Some(subkey));
        p.etypes = vec![ETYPE_RC4_HMAC];
        let req = build_tgs_req(&tgt, &p, &conf_for(ETYPE_RC4_HMAC, 8)).unwrap();
        let rep = kdc.answer_tgs(&req, true);
        let (r, which) = process_tgs_rep_probing_usage9(&rep, &tgt, &p).unwrap();
        assert!(matches!(r, Reply::Granted(_)));
        assert_eq!(
            which,
            Usage9Outcome::Opened(kdc_reading),
            "{client_prefers:?}"
        );
        // The plain helper with the wrong preference refuses: the default is unchanged.
        assert_eq!(
            process_tgs_rep_for(&rep, &tgt, &p).is_ok(),
            client_prefers == kdc_reading
        );
    }
    // No subkey, or an AES key: no trial.
    let kdc = Kdc::new(ETYPE_AES256_CTS_HMAC_SHA1_96);
    let tgt = run_as(&kdc, vec![ETYPE_AES256_CTS_HMAC_SHA1_96]);
    let mut p = tgs_params(&kdc, None);
    p.etypes = vec![ETYPE_AES256_CTS_HMAC_SHA1_96];
    let req = build_tgs_req(&tgt, &p, &conf_for(18, 8)).unwrap();
    let rep = kdc.answer_tgs(&req, false);
    let (_, which) = process_tgs_rep_probing_usage9(&rep, &tgt, &p).unwrap();
    assert_eq!(which, Usage9Outcome::NotApplicable);
    // A tampered reply opens under neither reading and is refused.
    let kdc = Kdc::new(ETYPE_RC4_HMAC);
    let tgt = run_as(&kdc, vec![ETYPE_RC4_HMAC]);
    let mut p = tgs_params(&kdc, Some(key_of(ETYPE_RC4_HMAC, 120)));
    p.etypes = vec![ETYPE_RC4_HMAC];
    let req = build_tgs_req(&tgt, &p, &conf_for(ETYPE_RC4_HMAC, 8)).unwrap();
    let mut rep = kdc.answer_tgs(&req, true);
    let n = rep.len();
    rep[n - 1] ^= 0x40;
    assert!(process_tgs_rep_probing_usage9(&rep, &tgt, &p).is_err());
}

// --- RC4-HMAC GSS tokens (RFC 4757 7 with the verified errata; MS-KILE 4.5) ---------------------

const KILE45_KEY: &str = "81 a2 cb 90 af 7f c2 d1 95 54 a1 50 d8 18 53 59";
const KILE45_PLAIN: &str = "11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff";
const KILE45_CONF: &str = "52 56 f3 fb 63 0c f1 2a";
const KILE45_DATA: &str = "8e d6 3f 0a c8 38 15 33 5b 72 e2 93 ba e1 f6 60";
const KILE45_SIG: &str = "60 3b 06 09 2a 86 48 86 f7 12 01 02 02 02 01 11 00 10 00 ff ff \
    e2 9e 8b bc 63 48 e7 40 eb aa 61 92 44 a1 56 a1 3b 5c f6 5e 3c 21 b9 aa";

fn rc4_pair(seed: u8, ini_seq: u64, acc_seq: u64) -> (GssContext, GssContext) {
    let key = key_of(ETYPE_RC4_HMAC, seed);
    (
        GssContext::new(key.clone(), true, false, ini_seq, acc_seq).unwrap(),
        GssContext::new(key, false, false, acc_seq, ini_seq).unwrap(),
    )
}

/// MS-KILE 4.5: the initiator seals 15 octets with sequence number 0x60cbacd3. The signature
/// (45 octets) followed by the data (16 octets) is exactly what the page prints.
#[test]
fn kerberos_rc4_gss_wrap_matches_ms_kile_4_5() {
    let key = EncryptionKey::new(ETYPE_RC4_HMAC, hex(KILE45_KEY));
    let seq = 0x60cb_acd3;
    let mut ini = GssContext::new(key.clone(), true, false, seq, 1).unwrap();
    let token = ini
        .wrap(&hex(KILE45_PLAIN), true, &hex(KILE45_CONF))
        .unwrap();
    let mut want = hex(KILE45_SIG);
    want.extend(hex(KILE45_DATA));
    assert_eq!(to_hex(&token), to_hex(&want));
    // The acceptor recovers the plaintext.
    let mut acc = GssContext::new(key, false, false, 1, seq).unwrap();
    assert_eq!(acc.unwrap_sealed(&token).unwrap(), hex(KILE45_PLAIN));
}

#[test]
fn kerberos_rc4_gss_round_trips_with_the_padding_boundary() {
    for len in 0..=64usize {
        let msg: Vec<u8> = (0..len)
            .map(|i| u8::try_from((i * 5 + 1) % 251).unwrap())
            .collect();
        for seal in [true, false] {
            let (mut ini, mut acc) = rc4_pair(31, 7, 9);
            let conf = conf_for(ETYPE_RC4_HMAC, 3);
            let t = ini.wrap(&msg, seal, &conf).unwrap();
            // Framing (tag and one length octet), OID 11, header 32, data, one pad octet.
            assert_eq!(t.len(), 2 + 11 + 32 + len + 1, "len {len}");
            assert_eq!(acc.unwrap(&t).unwrap(), msg, "len {len} seal {seal}");
            // Back the other way, and a MIC after it.
            let r = acc.wrap(&msg, seal, &conf).unwrap();
            assert_eq!(ini.unwrap(&r).unwrap(), msg);
            let m = ini.get_mic(&msg).unwrap();
            acc.verify_mic(&m, &msg).unwrap();
            if len >= 8 {
                let visible = t.windows(len).any(|w| w == msg.as_slice());
                assert_eq!(visible, !seal, "len {len}");
            }
        }
    }
}

#[test]
fn kerberos_rc4_gss_mic_layout_and_direction() {
    let (mut ini, mut acc) = rc4_pair(40, 0, 0);
    let m = ini.get_mic(b"hello").unwrap();
    // 60 23 | 06 09 oid | 01 01 11 00 ff ff ff ff | SND_SEQ | SGN_CKSUM
    assert_eq!(m.len(), 37);
    assert_eq!(&m[..2], &[0x60, 0x23]);
    assert_eq!(&m[2..13], &hex("06 09 2a 86 48 86 f7 12 01 02 02")[..]);
    assert_eq!(&m[13..21], &hex("01 01 11 00 ff ff ff ff")[..]);
    acc.verify_mic(&m, b"hello").unwrap();
    // The two directions produce different tokens for the same sequence number.
    let r = acc.get_mic(b"hello").unwrap();
    assert_ne!(m[21..], r[21..]);
    ini.verify_mic(&r, b"hello").unwrap();
}

#[test]
fn kerberos_rc4_gss_rejects_tampering_replay_reflection() {
    let msg = b"integrity matters".to_vec();
    let (mut ini, mut acc) = rc4_pair(50, 100, 200);
    let mic = ini.get_mic(&msg).unwrap();
    for i in 0..mic.len() {
        let mut bad = mic.clone();
        bad[i] ^= 1;
        assert!(acc.verify_mic(&bad, &msg).is_err(), "mic octet {i}");
    }
    assert!(acc.verify_mic(&mic, b"integrity matterz").is_err());
    assert!(acc.verify_mic(&mic[..mic.len() - 1], &msg).is_err());
    acc.verify_mic(&mic, &msg).unwrap();
    assert_eq!(
        acc.verify_mic(&mic, &msg),
        Err(Error::Invalid("sequence number"))
    );
    // Reflection: the initiator's own token is refused by the initiator.
    let again = ini.get_mic(&msg).unwrap();
    assert_eq!(
        ini.verify_mic(&again, &msg),
        Err(Error::Invalid("token direction"))
    );
    // A lost token: strict sequence.
    let _lost = ini.get_mic(&msg).unwrap();
    let next = ini.get_mic(&msg).unwrap();
    assert_eq!(
        acc.verify_mic(&next, &msg),
        Err(Error::Invalid("sequence number"))
    );

    for seal in [true, false] {
        let (mut ini, mut acc) = rc4_pair(51, 100, 200);
        let conf = conf_for(ETYPE_RC4_HMAC, 2);
        let w = ini.wrap(&msg, seal, &conf).unwrap();
        for i in 0..w.len() {
            let mut bad = w.clone();
            bad[i] ^= 1;
            assert!(acc.unwrap(&bad).is_err(), "seal {seal} octet {i}");
        }
        assert!(acc.unwrap(&w[..w.len() - 1]).is_err());
        assert!(acc.unwrap(&w[..20]).is_err());
        // Failures consumed nothing.
        assert_eq!(acc.unwrap(&w).unwrap(), msg);
        assert_eq!(acc.unwrap(&w), Err(Error::Invalid("sequence number")));
        // Reflection of a Wrap token.
        let w2 = ini.wrap(&msg, seal, &conf).unwrap();
        assert_eq!(ini.unwrap(&w2), Err(Error::Invalid("token direction")));
    }

    // Wrong key, MIC versus Wrap confusion, and sealing demanded of an unsealed token.
    let (mut ini, mut acc) = rc4_pair(52, 0, 0);
    let mut other = GssContext::new(key_of(ETYPE_RC4_HMAC, 53), false, false, 0, 0).unwrap();
    let w = ini.wrap(b"x", false, &conf_for(ETYPE_RC4_HMAC, 1)).unwrap();
    assert!(other.unwrap(&w).is_err());
    assert_eq!(
        acc.unwrap_sealed(&w),
        Err(Error::Invalid("Wrap token is not sealed"))
    );
    let mic = ini.get_mic(b"x").unwrap();
    assert!(acc.unwrap(&mic).is_err());
    assert!(acc.verify_mic(&w, b"x").is_err());
    assert_eq!(acc.unwrap(&w).unwrap(), b"x");
}

#[test]
fn kerberos_rc4_gss_limits_and_oids() {
    let (mut ini, mut acc) = rc4_pair(60, 0, 0);
    assert!(ini.wrap(b"x", true, &[0; 7]).is_err(), "confounder length");
    assert!(ini.wrap(b"x", false, &[]).is_err(), "confounder length");
    // The 32-bit sequence counter is not exceeded.
    let mut end = GssContext::new(
        key_of(ETYPE_RC4_HMAC, 1),
        true,
        false,
        u64::from(u32::MAX),
        0,
    )
    .unwrap();
    end.get_mic(b"x").unwrap();
    assert!(end.get_mic(b"x").is_err());
    // The Microsoft form of the OID (fourth arc 82 f7 instead of 86 f7) is accepted on receipt.
    let w = ini
        .wrap(b"abc", true, &conf_for(ETYPE_RC4_HMAC, 4))
        .unwrap();
    let mut ms = w.clone();
    assert_eq!(ms[7], 0x86);
    ms[7] = 0x82;
    assert_eq!(acc.unwrap(&ms).unwrap(), b"abc");
    // Not a GSS token at all.
    assert!(acc.unwrap(&[0x05; 60]).is_err());
    assert!(acc.unwrap(&[]).is_err());
}

#[test]
fn kerberos_rc4_gss_debug_does_not_leak_the_key() {
    let key = EncryptionKey::new(ETYPE_RC4_HMAC, hex(KILE45_KEY));
    let ctx = GssContext::new(key, true, false, 1, 1).unwrap();
    let dbg = format!("{ctx:?}");
    assert!(dbg.contains("redacted"));
    for needle in ["81a2cb90", "81, 162", "a2cb90af", "129, 162"] {
        assert!(!dbg.to_lowercase().contains(needle), "{dbg}");
    }
}

// ---------------------------------------------------------------------------------------------
// Review findings H5 to H8, H11 (docs/notes/review-2026-12-02.md)
// ---------------------------------------------------------------------------------------------

/// H5. A KRB-ERROR answer to a TGS-REQ with an RC4 subkey is not "opened by a reading of usage 9".
#[test]
fn kerberos_usage9_probe_does_not_report_opened_for_a_krb_error() {
    let kdc = Kdc::new(ETYPE_RC4_HMAC);
    let tgt = run_as(&kdc, vec![ETYPE_RC4_HMAC]);
    let mut p = tgs_params(&kdc, Some(key_of(ETYPE_RC4_HMAC, 120)));
    p.etypes = vec![ETYPE_RC4_HMAC];
    let err = kdc.error(KRB_AP_ERR_SKEW, None);
    let (reply, outcome) = process_tgs_rep_probing_usage9(&err, &tgt, &p).unwrap();
    match reply {
        Reply::Error(e) => assert_eq!(e.error_code, KRB_AP_ERR_SKEW),
        Reply::Granted(_) => panic!("granted"),
    }
    assert_eq!(outcome, Usage9Outcome::NotApplicable);
}

/// A PREAUTH_REQUIRED error with one `PA-ETYPE-INFO2` entry of the given type and `s2kparams`.
fn preauth_required_with(kdc: &Kdc, etype: i32, s2k: Option<Vec<u8>>) -> Vec<u8> {
    let info = EtypeInfoEntry::encode_list(
        &[EtypeInfoEntry {
            etype,
            salt: Some(b"EXAMPLE.COMalice".to_vec()),
            s2kparams: s2k,
        }],
        true,
    )
    .unwrap();
    let mut pa = hex("a1 03 02 01 13 a2");
    pa.push(u8::try_from(info.len() + 2).unwrap());
    pa.push(0x04);
    pa.push(u8::try_from(info.len()).unwrap());
    pa.extend_from_slice(&info);
    let mut md = vec![0x30, u8::try_from(pa.len() + 2).unwrap(), 0x30];
    md.push(u8::try_from(pa.len()).unwrap());
    md.extend_from_slice(&pa);
    kdc.error(KDC_ERR_PREAUTH_REQUIRED, Some(md))
}

/// The encryption type of the `PA-ENC-TIMESTAMP` of an AS-REQ.
fn preauth_etype(req: &[u8]) -> i32 {
    let r = KdcReq::decode(req).unwrap();
    let v = &r
        .padata
        .iter()
        .find(|p| p.padata_type == PA_ENC_TIMESTAMP)
        .unwrap()
        .padata_value;
    // EncryptedData: SEQUENCE { [0] INTEGER etype ... }
    for etype in [17u8, 18, 23] {
        if v.windows(5).any(|w| w == [0xa0, 3, 2, 1, etype]) {
            return i32::from(etype);
        }
    }
    panic!("no etype in {v:02x?}");
}

/// H6. An unauthenticated KRB-ERROR hint naming RC4-HMAC does not downgrade the timestamp by
/// default; with `allow_rc4` it does (the old behaviour).
#[test]
fn kerberos_as_hint_policy_does_not_downgrade_to_rc4_by_default() {
    let kdc = Kdc::new(ETYPE_RC4_HMAC);
    let params = AsParams::for_tgt("alice", REALM, t("20260601220000Z"), 0x0bad_cafe);
    let hint = preauth_required_with(&kdc, ETYPE_RC4_HMAC, None);
    for (allow_rc4, want) in [(false, 18), (true, 23)] {
        let mut c = AsClient::new(params.clone(), ClientSecret::password(PASSWORD))
            .unwrap()
            .with_policy(AsPolicy {
                allow_rc4,
                ..AsPolicy::default()
            });
        c.process_error(&hint).unwrap();
        let req = c
            .build_as_req_preauth(t(NOW), 5, &conf_for(want, 3))
            .unwrap();
        assert_eq!(preauth_etype(&req), want, "allow_rc4 {allow_rc4}");
    }
    // An AES hint is taken by default, even when it is not the caller's first type.
    let mut c = AsClient::new(params, ClientSecret::password(PASSWORD)).unwrap();
    c.process_error(&preauth_required_with(
        &kdc,
        ETYPE_AES128_CTS_HMAC_SHA1_96,
        None,
    ))
    .unwrap();
    let req = c.build_as_req_preauth(t(NOW), 5, &conf_for(17, 3)).unwrap();
    assert_eq!(preauth_etype(&req), 17);
}

/// H6. The iteration count of a hint is capped before any hashing; the cap is configurable.
#[test]
fn kerberos_as_hint_policy_caps_the_pbkdf2_iteration_count() {
    let kdc = Kdc::new(ETYPE_AES256_CTS_HMAC_SHA1_96);
    let params = AsParams::for_tgt("alice", REALM, t("20260601220000Z"), 1);
    let start = |iters: u32, policy: AsPolicy| {
        let mut c = AsClient::new(params.clone(), ClientSecret::password(PASSWORD))
            .unwrap()
            .with_policy(policy);
        c.process_error(&preauth_required_with(
            &kdc,
            ETYPE_AES256_CTS_HMAC_SHA1_96,
            Some(iters.to_be_bytes().to_vec()),
        ))
        .unwrap();
        c.build_as_req_preauth(t(NOW), 5, &conf_for(18, 3))
    };
    // The default cap is MAX_S2K_ITERATIONS: a forged 0xFFFFFFFF is refused at once.
    assert_eq!(
        start(u32::MAX, AsPolicy::default()),
        Err(Error::TooLong("string-to-key iteration count"))
    );
    assert_eq!(
        AsPolicy::default().max_s2k_iterations,
        rdpkit::kerberos::MAX_S2K_ITERATIONS
    );
    // A lower configured cap refuses a count the default allows; at the cap it works.
    let low = AsPolicy {
        max_s2k_iterations: 5000,
        ..AsPolicy::default()
    };
    assert_eq!(
        start(5001, low.clone()),
        Err(Error::TooLong("string-to-key iteration count"))
    );
    assert!(start(5000, low).is_ok());
}

/// A reply of the test KDC with the cleartext `crealm` or `cname` replaced (they are not part of
/// the encrypted part, so the key still opens it).
fn as_rep_with(kdc: &Kdc, c: &AsClient, f: &dyn Fn(&mut KdcRep)) -> Vec<u8> {
    let req = c.build_as_req_preauth(t(NOW), 5, &conf_for(18, 3)).unwrap();
    let mut r = KdcRep::decode(&kdc.answer_as(&req)).unwrap();
    f(&mut r);
    r.encode().unwrap()
}

/// H6. With `canonicalize` (the default of `for_tgt`) a reply in another realm is refused unless
/// the policy allows a canonical change; the realm compare is case-insensitive; a change of the
/// client name inside the realm is still accepted (RFC 6806 4), and the caller's hook can pin it.
#[test]
fn kerberos_as_rep_canonical_realm_policy_and_hook() {
    let kdc = Kdc::new(ETYPE_AES256_CTS_HMAC_SHA1_96);
    let params = AsParams::for_tgt("alice", REALM, t("20260601220000Z"), 0x0bad_cafe);
    assert!(params.kdc_options & flag::CANONICALIZE != 0);
    let start = |policy: AsPolicy| {
        let mut c = AsClient::new(params.clone(), ClientSecret::password(PASSWORD))
            .unwrap()
            .with_policy(policy);
        c.process_error(&kdc.preauth_required()).unwrap();
        c
    };
    let strict = start(AsPolicy::default());
    let other_realm = as_rep_with(&kdc, &strict, &|r| r.crealm = "OTHER.EXAMPLE".into());
    assert_eq!(
        strict.process_as_rep(&other_realm),
        Err(Error::Invalid(
            "reply client realm differs from the request"
        ))
    );
    let lax = start(AsPolicy {
        allow_canonical_change: true,
        ..AsPolicy::default()
    });
    assert!(matches!(
        lax.process_as_rep(&other_realm).unwrap(),
        Reply::Granted(_)
    ));
    // Same realm in another case is the same realm.
    let lower = as_rep_with(&kdc, &strict, &|r| r.crealm = "example.com".into());
    assert!(matches!(
        strict.process_as_rep(&lower).unwrap(),
        Reply::Granted(_)
    ));
    // The caller's check sees the opened grant and can refuse a changed client name.
    let renamed = as_rep_with(&kdc, &strict, &|r| {
        r.cname = PrincipalName::new(name_type::PRINCIPAL, &["mallory"]);
    });
    assert!(matches!(
        strict.process_as_rep(&renamed).unwrap(),
        Reply::Granted(_)
    ));
    let wanted = PrincipalName::new(name_type::PRINCIPAL, &["alice"]);
    let pin = |g: &TicketGrant| principals_eq(&g.cname, &wanted);
    assert_eq!(
        strict.process_as_rep_with(&renamed, pin),
        Err(Error::Invalid("reply refused by the caller's policy"))
    );
    let good = as_rep_with(&kdc, &strict, &|_| {});
    assert!(matches!(
        strict.process_as_rep_with(&good, pin).unwrap(),
        Reply::Granted(_)
    ));
}

/// H7. The skew retry time can be bounded against the caller's clock; one retry per attempt.
#[test]
fn kerberos_skew_retry_time_is_bounded_and_guarded() {
    let skew = |server: KerberosTime, recovery: bool| KrbError {
        ctime: None,
        cusec: None,
        stime: server,
        susec: 42,
        error_code: KRB_AP_ERR_SKEW,
        crealm: None,
        cname: None,
        realm: REALM.into(),
        sname: PrincipalName::krbtgt(REALM),
        e_text: None,
        e_data: recovery.then(|| {
            KerbErrorData {
                data_type: KERB_AP_ERR_TYPE_SKEW_RECOVERY,
                data_value: None,
            }
            .encode()
            .unwrap()
        }),
    };
    let local = t(NOW);
    let near = t("20260601120500Z"); // 5 minutes ahead
    let far = t("20300601120000Z"); // years ahead
    // Unbounded form: whatever the peer says.
    assert_eq!(skew(far, true).skew_retry_time(), Some((far, 42)));
    // Bounded form: a day either way.
    assert_eq!(
        skew(near, true).skew_retry_time_within(local, 86_400),
        Some((near, 42))
    );
    assert_eq!(skew(far, true).skew_retry_time_within(local, 86_400), None);
    let behind = t("20200601120000Z");
    assert_eq!(
        skew(behind, true).skew_retry_time_within(local, 86_400),
        None
    );
    // The edge: exactly the window is inside, one second more is out.
    let edge = t("20260602120000Z");
    assert!(
        skew(edge, true)
            .skew_retry_time_within(local, 86_400)
            .is_some()
    );
    assert!(
        skew(edge, true)
            .skew_retry_time_within(local, 86_399)
            .is_none()
    );
    // No recovery data: none, bounded or not.
    assert_eq!(
        skew(near, false).skew_retry_time_within(local, u32::MAX),
        None
    );
    // One retry.
    let mut g = RetryGuard::new();
    assert!(g.try_acquire());
    assert!(!g.try_acquire());
    assert!(!g.try_acquire());
}

/// H8. MS-KILE 2.2.2 says the skew-recovery data-value is NULL; the ASN.1 is `[2] OCTET STRING
/// OPTIONAL`. A literal ASN.1 NULL in `[2]` is read as present and empty; nothing else is.
#[test]
fn kerberos_error_data_accepts_a_literal_null_data_value() {
    let d = KerbErrorData::decode(&hex("30 09 a1 03 02 01 02 a2 02 05 00")).unwrap();
    assert_eq!(d.data_type, KERB_AP_ERR_TYPE_SKEW_RECOVERY);
    assert_eq!(d.data_value, Some(vec![]));
    // It still counts as skew recovery on a KRB-ERROR.
    let kdc = Kdc::new(ETYPE_AES256_CTS_HMAC_SHA1_96);
    let e = KrbError::decode(&kdc.error(
        KRB_AP_ERR_SKEW,
        Some(hex("30 09 a1 03 02 01 02 a2 02 05 00")),
    ))
    .unwrap();
    assert!(e.skew_retry_time().is_some());
    // An empty OCTET STRING is the same thing, and is what the encoder writes for it.
    let e2 = KerbErrorData::decode(&hex("30 09 a1 03 02 01 02 a2 02 04 00")).unwrap();
    assert_eq!(e2, d);
    assert_eq!(d.encode().unwrap(), hex("30 09 a1 03 02 01 02 a2 02 04 00"));
    // Absent still decodes as None.
    let none = KerbErrorData::decode(&hex("30 05 a1 03 02 01 02")).unwrap();
    assert_eq!(none.data_value, None);
    // Only the exact NULL: other tags, or a NULL with content, are refused.
    assert!(KerbErrorData::decode(&hex("30 0a a1 03 02 01 02 a2 03 05 01 00")).is_err());
    assert!(KerbErrorData::decode(&hex("30 09 a1 03 02 01 02 a2 02 02 00")).is_err());
    assert!(KerbErrorData::decode(&hex("30 07 a1 03 02 01 02 a2 00")).is_err());
}

/// H11. The fold is a case fold of the BMP by single-character lower-case mapping and nothing
/// else: no normalization, exact comparison above the BMP (MS-KILE 3.1.5.7 as read here).
#[test]
fn kerberos_name_fold_is_the_documented_policy_point() {
    assert!(names_eq("EXAMPLE.COM", "example.com"));
    assert!(!names_eq("EXAMPLE.COM", "example.org"));
    // No normalization: a precomposed e-acute is not its decomposed form.
    assert!(!names_eq("\u{e9}", "e\u{301}"));
    // Above the BMP: exact, no folding (U+10400 DESERET CAPITAL LONG I and U+10428 its small form).
    assert!(!names_eq("\u{10400}", "\u{10428}"));
    assert!(names_eq("\u{10400}", "\u{10400}"));
}

/// PBKDF2 refuses what it cannot bound: a huge output length no longer overflows
/// `len + 20`, a zero or absurd iteration count is refused at this level, and the RFC 3962
/// ceiling stays reachable through the `limited` form.
#[test]
fn pbkdf2_bounds_length_and_iterations() {
    use crypto::{MAX_PBKDF2_ITERATIONS, MAX_PBKDF2_LEN, pbkdf2_hmac_sha1_limited};
    // usize::MAX would overflow len + 20; it must be a refusal, not a panic or an allocation.
    assert_eq!(
        pbkdf2_hmac_sha1_limited(b"p", b"s", 1, usize::MAX, MAX_PBKDF2_ITERATIONS),
        Err(Error::TooLong("PBKDF2 output"))
    );
    assert_eq!(
        pbkdf2_hmac_sha1_limited(b"p", b"s", 1, usize::MAX - 19, MAX_PBKDF2_ITERATIONS),
        Err(Error::TooLong("PBKDF2 output"))
    );
    assert_eq!(
        pbkdf2_hmac_sha1_limited(b"p", b"s", 1, MAX_PBKDF2_LEN + 1, 1),
        Err(Error::TooLong("PBKDF2 output"))
    );
    assert_eq!(
        pbkdf2_hmac_sha1_limited(b"p", b"s", 1, MAX_PBKDF2_LEN, 1)
            .unwrap()
            .len(),
        MAX_PBKDF2_LEN
    );
    assert!(matches!(
        pbkdf2_hmac_sha1_limited(b"p", b"s", 0, 16, 1),
        Err(Error::Invalid(_))
    ));
    // Iterations above the ceiling are refused before any hashing (u32::MAX would run for hours).
    assert_eq!(
        pbkdf2_hmac_sha1_limited(b"p", b"s", u32::MAX, 16, MAX_PBKDF2_ITERATIONS),
        Err(Error::TooLong("PBKDF2 iteration count"))
    );
    assert_eq!(
        pbkdf2_hmac_sha1_limited(
            b"p",
            b"s",
            MAX_PBKDF2_ITERATIONS + 1,
            16,
            MAX_PBKDF2_ITERATIONS
        ),
        Err(Error::TooLong("PBKDF2 iteration count"))
    );
    // The plain function maps every refusal to an empty vector.
    assert_eq!(crypto::pbkdf2_hmac_sha1(b"p", b"s", u32::MAX, 16).len(), 0);
    assert_eq!(crypto::pbkdf2_hmac_sha1(b"p", b"s", 1, usize::MAX).len(), 0);
    assert_eq!(crypto::pbkdf2_hmac_sha1(b"p", b"s", 0, 16).len(), 0);
    // A custom ceiling is honoured: 2 iterations pass a ceiling of 2 and the result matches the
    // plain function.
    assert_eq!(
        pbkdf2_hmac_sha1_limited(b"password", b"salt", 2, 20, 2).unwrap(),
        crypto::pbkdf2_hmac_sha1(b"password", b"salt", 2, 20)
    );
}

// ---------------------------------------------------------------------------------------------
// EncTicketPart (RFC 4120 5.3)
// ---------------------------------------------------------------------------------------------

/// `EncTicketPart` assembled by hand from the ASN.1 of RFC 4120 5.3 (not by this crate's encoder):
/// flags forwardable, renewable, initial; an RC4 session key `10 11 .. 1f`; EXAMPLE.COM; alice;
/// an empty `DOMAIN-X500-COMPRESS` transited field; 2026-06-01 12:00:00Z to 22:00:00Z. The layout
/// is from the RFC, the bytes are derived, no specification dump exists for this message.
const ENC_TICKET_PART_HAND_DER: &str = "63 7e 30 7c a0 07 03 05 00 40 c0 00 00 a1 1b 30 19 a0 03 \
    02 01 17 a1 12 04 10 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f a2 0d 1b 0b 45 58 41 \
    4d 50 4c 45 2e 43 4f 4d a3 12 30 10 a0 03 02 01 01 a1 09 30 07 1b 05 61 6c 69 63 65 a4 0b \
    30 09 a0 03 02 01 01 a1 02 04 00 a5 11 18 0f 32 30 32 36 30 36 30 31 31 32 30 30 30 30 5a \
    a7 11 18 0f 32 30 32 36 30 36 30 31 32 32 30 30 30 30 5a";

fn full_part() -> rdpkit::kerberos::EncTicketPart {
    use rdpkit::kerberos::{EncTicketPart, TransitedEncoding};
    EncTicketPart {
        flags: flag::FORWARDABLE | flag::RENEWABLE | flag::INITIAL,
        key: EncryptionKey::new(ETYPE_AES256_CTS_HMAC_SHA1_96, (0..32).collect()),
        crealm: "EXAMPLE.COM".into(),
        cname: PrincipalName::new(name_type::PRINCIPAL, &["alice"]),
        transited: TransitedEncoding {
            tr_type: 1,
            contents: b"EDU,MIT.".to_vec(),
        },
        authtime: KerberosTime::from_unix(1_780_315_200).unwrap(),
        starttime: Some(KerberosTime::from_unix(1_780_315_260).unwrap()),
        endtime: KerberosTime::from_unix(1_780_351_200).unwrap(),
        renew_till: Some(KerberosTime::from_unix(1_780_920_000).unwrap()),
        caddr: Some(vec![HostAddress {
            addr_type: 2,
            address: vec![192, 0, 2, 7],
        }]),
        authorization_data: Some(vec![AuthorizationDatum {
            ad_type: 1,
            ad_data: vec![0x30, 0x00],
        }]),
    }
}

#[test]
fn enc_ticket_part_decodes_a_hand_assembled_der_and_encodes_it_back() {
    use rdpkit::kerberos::EncTicketPart;
    let der = hex(ENC_TICKET_PART_HAND_DER);
    let part = EncTicketPart::decode(&der).unwrap();
    assert_eq!(
        part.flags,
        flag::FORWARDABLE | flag::RENEWABLE | flag::INITIAL
    );
    assert_eq!(part.key.keytype, ETYPE_RC4_HMAC);
    assert_eq!(part.key.expose_value(), (0x10..0x20).collect::<Vec<u8>>());
    assert_eq!(part.crealm, "EXAMPLE.COM");
    assert_eq!(part.cname.name_string, ["alice"]);
    assert_eq!(part.cname.name_type, name_type::PRINCIPAL);
    assert_eq!(
        (part.transited.tr_type, part.transited.contents.len()),
        (1, 0)
    );
    assert_eq!(part.authtime.unix(), 1_780_315_200);
    assert_eq!(part.starttime, None);
    assert_eq!(part.endtime.unix(), 1_780_351_200);
    assert_eq!(
        (part.renew_till, &part.caddr, &part.authorization_data),
        (None, &None, &None)
    );
    // The encoder is the inverse, byte for byte.
    assert_eq!(part.encode().unwrap(), der);
}

#[test]
fn enc_ticket_part_round_trips_every_field_and_never_prints_the_key() {
    use rdpkit::kerberos::EncTicketPart;
    let part = full_part();
    let der = part.encode().unwrap();
    assert_eq!(EncTicketPart::decode(&der).unwrap(), part);
    let shown = format!("{part:?}{part:#?}");
    let key_hex = to_hex(part.key.expose_value());
    assert!(
        !shown.contains(&key_hex) && !shown.contains("0, 1, 2, 3"),
        "{shown}"
    );
}

#[test]
fn enc_ticket_part_decoder_is_strict_and_skips_later_extensions() {
    use rdpkit::kerberos::EncTicketPart;
    let der = hex(ENC_TICKET_PART_HAND_DER);
    // Wrong application tag (EncTGSRepPart is 26, a Ticket is 1).
    let mut bad = der.clone();
    bad[0] = 0x7a;
    assert!(EncTicketPart::decode(&bad).is_err());
    // Trailing octet after the application element.
    let mut bad = der.clone();
    bad.push(0);
    assert!(EncTicketPart::decode(&bad).is_err());
    // Truncated at every length.
    for n in 0..der.len() {
        assert!(EncTicketPart::decode(&der[..n]).is_err(), "prefix {n}");
    }
    // A required field removed: make [0] flags look like [1] (field order is ascending).
    let mut bad = der.clone();
    bad[4] = 0xa9;
    assert!(EncTicketPart::decode(&bad).is_err());
    // KerberosFlags shorter than 32 bits are refused, as everywhere in this module.
    let short = hex(
        "63 7c 30 7a a0 05 03 03 00 40 c0 a1 1b 30 19 a0 03 02 01 17 a1 12 04 10 10 11 12 13 14 \
         15 16 17 18 19 1a 1b 1c 1d 1e 1f a2 0d 1b 0b 45 58 41 4d 50 4c 45 2e 43 4f 4d a3 12 30 \
         10 a0 03 02 01 01 a1 09 30 07 1b 05 61 6c 69 63 65 a4 0b 30 09 a0 03 02 01 01 a1 02 04 \
         00 a5 11 18 0f 32 30 32 36 30 36 30 31 31 32 30 30 30 30 5a a7 11 18 0f 32 30 32 36 30 \
         36 30 31 32 32 30 30 30 30 5a",
    );
    assert!(EncTicketPart::decode(&short).is_err());
    // A field above 10 (a later extension) is skipped; one out of order is not.
    let tlv = |tag: u8, body: &[u8]| {
        let mut v = vec![tag, 0x81, u8::try_from(body.len()).unwrap()];
        v.extend_from_slice(body);
        v
    };
    let mut inner = der[4..].to_vec();
    inner.extend_from_slice(&[0xab, 0x03, 0x02, 0x01, 0x07]);
    assert!(EncTicketPart::decode(&tlv(0x63, &tlv(0x30, &inner))).is_ok());
    let mut inner = der[4..].to_vec();
    inner.extend_from_slice(&[0xa8, 0x03, 0x02, 0x01, 0x07]);
    assert!(EncTicketPart::decode(&tlv(0x63, &tlv(0x30, &inner))).is_err());
    // Non-minimal long-form lengths are refused: the same body with 0x81 where a short form fits.
    let tiny = hex("63 81 02 30 00");
    assert!(EncTicketPart::decode(&tiny).is_err());
}

#[test]
fn enc_ticket_part_open_needs_the_service_key_and_its_etype() {
    use rdpkit::kerberos::EncTicketPart;
    let part = full_part();
    let key = EncryptionKey::new(
        ETYPE_AES256_CTS_HMAC_SHA1_96,
        (0..32).map(|i| 0x80 + i).collect(),
    );
    let ticket = Ticket {
        realm: "EXAMPLE.COM".into(),
        sname: PrincipalName::new(name_type::SRV_HST, &["TERMSRV", "srv.example.com"]),
        enc_part: EncryptedData {
            etype: key.keytype,
            kvno: Some(2),
            cipher: key
                .encrypt(usage::TICKET, &[0x5a; 16], &part.encode().unwrap())
                .unwrap(),
        },
    };
    assert_eq!(usage::TICKET, 2);
    assert_eq!(EncTicketPart::open(&ticket, &key).unwrap(), part);
    // Another key: the integrity check fails.
    let other = EncryptionKey::new(key.keytype, vec![9; 32]);
    assert!(EncTicketPart::open(&ticket, &other).is_err());
    // Another etype: refused before decryption.
    let rc4 = EncryptionKey::new(ETYPE_RC4_HMAC, vec![9; 16]);
    assert_eq!(
        EncTicketPart::open(&ticket, &rc4),
        Err(Error::Invalid("ticket encryption type"))
    );
    // Another key usage (the AS-REP one): no.
    let mut wrong_usage = ticket.clone();
    wrong_usage.enc_part.cipher = key
        .encrypt(usage::AS_REP_ENC_PART, &[0x5a; 16], &part.encode().unwrap())
        .unwrap();
    assert!(EncTicketPart::open(&wrong_usage, &key).is_err());
    // Plaintext that is not an EncTicketPart.
    let mut junk = ticket;
    junk.enc_part.cipher = key.encrypt(usage::TICKET, &[0x5a; 16], b"not der").unwrap();
    assert!(EncTicketPart::open(&junk, &key).is_err());
    // RC4-HMAC tickets open too (8-octet confounder).
    let rc4_ticket = Ticket {
        realm: "EXAMPLE.COM".into(),
        sname: PrincipalName::new(name_type::SRV_HST, &["TERMSRV", "srv.example.com"]),
        enc_part: EncryptedData {
            etype: ETYPE_RC4_HMAC,
            kvno: None,
            cipher: rc4
                .encrypt(
                    usage::TICKET,
                    &[1, 2, 3, 4, 5, 6, 7, 8],
                    &part.encode().unwrap(),
                )
                .unwrap(),
        },
    };
    assert_eq!(EncTicketPart::open(&rc4_ticket, &rc4).unwrap(), part);
}

#[test]
fn enc_ticket_part_validity_follows_rfc4120_3_2_3() {
    use rdpkit::kerberos::TicketTime;
    let mut part = full_part();
    let t = |s: i64| KerberosTime::from_unix(s).unwrap();
    let (start, end) = (part.starttime.unwrap().unix(), part.endtime.unix());
    let skew = 300u64;
    // In life.
    assert_eq!(
        part.check_validity(t(start + 1000), skew),
        TicketTime::Valid
    );
    // Start later than now by exactly the skew is still valid; one second more is not yet valid.
    assert_eq!(part.check_validity(t(start - 300), skew), TicketTime::Valid);
    assert_eq!(
        part.check_validity(t(start - 301), skew),
        TicketTime::NotYetValid
    );
    // The end: now later than endtime by more than the skew is expired.
    assert_eq!(part.check_validity(t(end + 300), skew), TicketTime::Valid);
    assert_eq!(part.check_validity(t(end + 301), skew), TicketTime::Expired);
    // Without a starttime `authtime` stands in (RFC 4120 5.3).
    part.starttime = None;
    let auth = part.authtime.unix();
    assert_eq!(
        part.check_validity(t(auth - 301), skew),
        TicketTime::NotYetValid
    );
    assert_eq!(part.check_validity(t(auth - 300), skew), TicketTime::Valid);
    // The INVALID flag is "not yet valid" whatever the clock says (RFC 4120 3.2.3).
    part.flags |= flag::INVALID;
    assert_eq!(
        part.check_validity(t(auth + 10), skew),
        TicketTime::NotYetValid
    );
    // The largest skew does not overflow.
    part.flags &= !flag::INVALID;
    assert_eq!(
        part.check_validity(t(auth + 10), u64::MAX),
        TicketTime::Valid
    );
    // The flag masks are bits 7 and 12 of RFC 4120 5.3 counted from the most significant bit.
    assert_eq!(flag::INVALID, 0x0100_0000);
    assert_eq!(flag::TRANSITED_POLICY_CHECKED, 0x0008_0000);
}

#[test]
fn pbkdf2_default_function_never_allocates_for_a_refused_request() {
    // The plain function maps a refusal to an empty vector for every extreme argument.
    for (iterations, len) in [
        (0, 16),
        (1, usize::MAX),
        (1, usize::MAX - 20),
        (u32::MAX, 32),
    ] {
        assert_eq!(
            crypto::pbkdf2_hmac_sha1(b"p", b"s", iterations, len),
            Vec::<u8>::new()
        );
    }
    assert_eq!(
        crypto::pbkdf2_hmac_sha1(b"p", b"s", 1, crypto::MAX_PBKDF2_LEN).len(),
        crypto::MAX_PBKDF2_LEN
    );
}
