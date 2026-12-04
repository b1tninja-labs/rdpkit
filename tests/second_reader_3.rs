//! Second independent reading, part 3 (see `docs/notes/second-reader.md`): the RFC 4121 per-message
//! token flag octet and the key usage `GssContext` picks for each token.
//!
//! Written from RFC 4121 2 (the four usage numbers and which token and sender each is for), 4.2.2
//! (the flag bits), 4.2.3 and 4.2.4 (the Wrap layouts), 4.2.6.1 and 4.2.6.2 (the MIC and Wrap
//! headers), read in the same session through `rfc_grep`. Nothing is taken from `src/kerberos.rs`
//! or from the first reading. The key usage is checked through public behaviour only: a token the
//! context builds must open under the usage this file names from the RFC (and under no other), and
//! a token this file builds by hand from the RFC must be accepted by the context.
//!
//! The AES key derivation and the CTS cipher are the crate's own (`EncryptionKey::encrypt`,
//! `decrypt`, `checksum`); they are covered by `tests/kerberos.rs` against RFC 3962 vectors. What
//! this file pins is which usage number goes with which (sender, token) pair, and the flag octet.

use rdpkit::kerberos::{
    ETYPE_AES128_CTS_HMAC_SHA1_96, ETYPE_AES256_CTS_HMAC_SHA1_96, EncryptionKey, GssContext,
    WrapStyle,
};

// RFC 4121 2, the table of the four usage numbers.
const KG_USAGE_ACCEPTOR_SEAL: u32 = 22;
const KG_USAGE_ACCEPTOR_SIGN: u32 = 23;
const KG_USAGE_INITIATOR_SEAL: u32 = 24;
const KG_USAGE_INITIATOR_SIGN: u32 = 25;

// RFC 4121 4.2.2: bit 0 SentByAcceptor, bit 1 Sealed, bit 2 AcceptorSubkey; "the least significant
// bit is bit 0".
const SENT_BY_ACCEPTOR: u8 = 0x01;
const SEALED: u8 = 0x02;
const ACCEPTOR_SUBKEY: u8 = 0x04;

/// RFC 4121 2: sign usages go with MIC tokens, seal usages with Wrap tokens, "even if the Wrap token
/// does not provide for confidentiality"; the acceptor's numbers when the sender is the acceptor.
fn usage_for(sender_is_acceptor: bool, wrap: bool) -> u32 {
    match (sender_is_acceptor, wrap) {
        (true, true) => KG_USAGE_ACCEPTOR_SEAL,
        (true, false) => KG_USAGE_ACCEPTOR_SIGN,
        (false, true) => KG_USAGE_INITIATOR_SEAL,
        (false, false) => KG_USAGE_INITIATOR_SIGN,
    }
}

const ALL_USAGES: [u32; 4] = [
    KG_USAGE_ACCEPTOR_SEAL,
    KG_USAGE_ACCEPTOR_SIGN,
    KG_USAGE_INITIATOR_SEAL,
    KG_USAGE_INITIATOR_SIGN,
];

fn key(etype: i32) -> EncryptionKey {
    let len: u8 = if etype == ETYPE_AES128_CTS_HMAC_SHA1_96 {
        16
    } else {
        32
    };
    let value: Vec<u8> = (0..len)
        .map(|i| i.wrapping_mul(13).wrapping_add(0x5a))
        .collect();
    EncryptionKey::new(etype, value)
}

const ETYPES: [i32; 2] = [ETYPE_AES128_CTS_HMAC_SHA1_96, ETYPE_AES256_CTS_HMAC_SHA1_96];
const SEQ: u64 = 0x0102_0304_0506_0708;
const DATA: &[u8] = b"second reader payload, 37 octets long";
const CONFOUNDER: [u8; 16] = [
    0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18, 0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e, 0x8f, 0x90,
];

/// The flag octet RFC 4121 4.2.2 gives for a token: `SentByAcceptor` when the acceptor sent it,
/// Sealed only on a Wrap token with confidentiality, `AcceptorSubkey` when the acceptor's subkey is
/// the base key (2: then every per-message token is so flagged, from either side).
fn flags(sender_is_acceptor: bool, sealed: bool, subkey: bool) -> u8 {
    let mut f = 0;
    if sender_is_acceptor {
        f |= SENT_BY_ACCEPTOR;
    }
    if sealed {
        f |= SEALED;
    }
    if subkey {
        f |= ACCEPTOR_SUBKEY;
    }
    f
}

/// Every (etype, sender is acceptor, acceptor subkey) combination.
fn configs() -> Vec<(i32, bool, bool)> {
    let mut v = Vec::new();
    for etype in ETYPES {
        for acceptor in [false, true] {
            for subkey in [false, true] {
                v.push((etype, acceptor, subkey));
            }
        }
    }
    v
}

/// A context for `acceptor` (the role of this side) that sends from `SEQ` and expects `SEQ` back.
fn context(etype: i32, acceptor: bool, subkey: bool) -> GssContext {
    GssContext::new(key(etype), !acceptor, subkey, SEQ, SEQ)
        .unwrap()
        .with_wrap_style(WrapStyle::Rfc4121Plain)
}

#[test]
fn per_message_token_flag_octets_follow_rfc_4121_4_2_2() {
    assert_eq!(
        (SENT_BY_ACCEPTOR, SEALED, ACCEPTOR_SUBKEY),
        (1 << 0, 1 << 1, 1 << 2)
    );
    for (etype, acceptor, subkey) in configs() {
        let mut c = context(etype, acceptor, subkey);
        let what = format!("etype {etype} acceptor {acceptor} subkey {subkey}");

        // 4.2.6.1: TOK_ID 04 04, Flags, five octets FF, SND_SEQ big-endian.
        let mic = c.get_mic(DATA).unwrap();
        assert_eq!(&mic[..2], &[0x04, 0x04], "{what}");
        assert_eq!(mic[2], flags(acceptor, false, subkey), "MIC flags, {what}");
        assert_eq!(&mic[3..8], &[0xff; 5], "{what}");
        assert_eq!(&mic[8..16], &SEQ.to_be_bytes(), "{what}");
        assert_eq!(mic.len(), 16 + 12, "{what}");

        // 4.2.6.2: TOK_ID 05 04, Flags, Filler FF, EC, RRC, SND_SEQ.
        let sealed = c.wrap(DATA, true, &CONFOUNDER).unwrap();
        assert_eq!(&sealed[..2], &[0x05, 0x04], "{what}");
        assert_eq!(
            sealed[2],
            flags(acceptor, true, subkey),
            "sealed flags, {what}"
        );
        assert_eq!(sealed[3], 0xff, "{what}");
        assert_eq!(&sealed[8..16], &(SEQ + 1).to_be_bytes(), "{what}");

        let clear = c.wrap(DATA, false, &[]).unwrap();
        assert_eq!(&clear[..2], &[0x05, 0x04], "{what}");
        assert_eq!(
            clear[2],
            flags(acceptor, false, subkey),
            "unsealed flags, {what}"
        );
        assert_eq!(&clear[8..16], &(SEQ + 2).to_be_bytes(), "{what}");
    }
}

#[test]
fn tokens_built_by_the_context_open_under_the_rfc_4121_2_usage_and_no_other() {
    for (etype, acceptor, subkey) in configs() {
        let k = key(etype);
        let mut c = context(etype, acceptor, subkey);
        let what = format!("etype {etype} acceptor {acceptor} subkey {subkey}");

        // MIC: the sign usage, over the data and the 16 octet header.
        let mic = c.get_mic(DATA).unwrap();
        let (hdr, mac) = mic.split_at(16);
        let mut input = DATA.to_vec();
        input.extend_from_slice(hdr);
        for u in ALL_USAGES {
            let ok = k.verify_checksum(u, &input, mac).is_ok();
            assert_eq!(ok, u == usage_for(acceptor, false), "MIC usage {u}, {what}");
        }

        // Wrap with confidentiality: {header | encrypt(data | filler | header)} under the seal
        // usage; the encrypted copy of the header has RRC zero (4.2.4).
        let sealed = c.wrap(DATA, true, &CONFOUNDER).unwrap();
        let (hdr, body) = sealed.split_at(16);
        assert_eq!(&hdr[6..8], &[0, 0], "Rfc4121Plain does not rotate, {what}");
        let ec = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
        for u in ALL_USAGES {
            let opened = k.decrypt(u, body);
            if u == usage_for(acceptor, true) {
                let plain = opened
                    .unwrap_or_else(|e| panic!("usage {u}: {e:?}, {what}"))
                    .into_vec();
                assert_eq!(plain.len(), DATA.len() + ec + 16, "{what}");
                assert_eq!(&plain[..DATA.len()], DATA, "{what}");
                assert_eq!(&plain[plain.len() - 16..], hdr, "header copy, {what}");
            } else {
                assert!(
                    opened.is_err(),
                    "sealed Wrap opened under usage {u}, {what}"
                );
            }
        }

        // Wrap without confidentiality: {header | data | get_mic(data | header)} with EC and RRC
        // zero in the header for the checksum, and the seal usage "even if the Wrap token does not
        // provide for confidentiality" (2).
        let clear = c.wrap(DATA, false, &[]).unwrap();
        let (hdr, body) = clear.split_at(16);
        let ec = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
        assert_eq!(ec, 12, "EC is the checksum length, {what}");
        assert_eq!(&hdr[6..8], &[0, 0], "{what}");
        let (data, mac) = body.split_at(body.len() - ec);
        assert_eq!(data, DATA, "{what}");
        let mut input = data.to_vec();
        let mut zeroed = hdr.to_vec();
        zeroed[4..8].fill(0);
        input.extend_from_slice(&zeroed);
        for u in ALL_USAGES {
            let ok = k.verify_checksum(u, &input, mac).is_ok();
            assert_eq!(
                ok,
                u == usage_for(acceptor, true),
                "unsealed Wrap usage {u}, {what}"
            );
        }
    }
}

/// The token the peer would send, built from the RFC alone under `usage` with `flag_octet`.
fn peer_token(etype: i32, kind: Kind, usage: u32, flag_octet: u8) -> Vec<u8> {
    let k = key(etype);
    let seq = SEQ.to_be_bytes();
    match kind {
        Kind::Mic => {
            let mut tok = vec![0x04, 0x04, flag_octet, 0xff, 0xff, 0xff, 0xff, 0xff];
            tok.extend_from_slice(&seq);
            let mut input = DATA.to_vec();
            input.extend_from_slice(&tok);
            tok.extend_from_slice(&k.checksum(usage, &input).unwrap());
            tok
        }
        Kind::WrapSealed => {
            let mut hdr = vec![0x05, 0x04, flag_octet, 0xff, 0, 0, 0, 0];
            hdr.extend_from_slice(&seq);
            let mut plain = DATA.to_vec();
            plain.extend_from_slice(&hdr);
            let mut tok = hdr;
            tok.extend_from_slice(&k.encrypt(usage, &CONFOUNDER, &plain).unwrap());
            tok
        }
        Kind::WrapClear => {
            let mut hdr = vec![0x05, 0x04, flag_octet, 0xff, 0, 12, 0, 0];
            hdr.extend_from_slice(&seq);
            let mut input = DATA.to_vec();
            let mut zeroed = hdr.clone();
            zeroed[4..8].fill(0);
            input.extend_from_slice(&zeroed);
            let mut tok = hdr;
            tok.extend_from_slice(DATA);
            tok.extend_from_slice(&k.checksum(usage, &input).unwrap());
            tok
        }
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Mic,
    WrapSealed,
    WrapClear,
}

#[test]
fn context_accepts_tokens_built_by_hand_under_the_rfc_4121_2_usage_only() {
    for (etype, receiver_is_acceptor, subkey) in configs() {
        let sender_is_acceptor = !receiver_is_acceptor;
        let what =
            format!("etype {etype} receiver_is_acceptor {receiver_is_acceptor} subkey {subkey}");
        for kind in [Kind::Mic, Kind::WrapSealed, Kind::WrapClear] {
            let wrap = !matches!(kind, Kind::Mic);
            let sealed = matches!(kind, Kind::WrapSealed);
            let good = usage_for(sender_is_acceptor, wrap);
            let f = flags(sender_is_acceptor, sealed, subkey);
            let feed = |c: &mut GssContext, tok: &[u8]| -> bool {
                match kind {
                    Kind::Mic => c.verify_mic(tok, DATA).is_ok(),
                    _ => c.unwrap(tok).is_ok_and(|d| d == DATA),
                }
            };
            for u in ALL_USAGES {
                let tok = peer_token(etype, kind, u, f);
                let mut c = context(etype, receiver_is_acceptor, subkey);
                assert_eq!(feed(&mut c, &tok), u == good, "usage {u}, {what}");
            }
            // The flags must be the peer's: the wrong direction or a wrong subkey flag is refused
            // even under the right usage.
            let tok = peer_token(etype, kind, good, f);
            let mut c = context(etype, receiver_is_acceptor, subkey);
            assert!(feed(&mut c, &tok), "{what}");
            let wrong_dir = peer_token(etype, kind, good, f ^ SENT_BY_ACCEPTOR);
            assert!(
                !feed(
                    &mut context(etype, receiver_is_acceptor, subkey),
                    &wrong_dir
                ),
                "{what}"
            );
            let wrong_key = peer_token(etype, kind, good, f ^ ACCEPTOR_SUBKEY);
            assert!(
                !feed(
                    &mut context(etype, receiver_is_acceptor, subkey),
                    &wrong_key
                ),
                "{what}"
            );
        }
    }
}
