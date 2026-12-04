//! Rows `rdpsnd.*`. The PDU tests use the octets of the MS-RDPEA 4.1.1 to 4.4.3 dumps (the parts
//! the specification prints; elided data is filled in and said so); the client tests drive a
//! constructed server.

#![allow(
    clippy::assert_is_empty,
    clippy::many_single_char_names,
    clippy::too_many_lines
)]

use rdpkit::Error;
use rdpkit::rdpsnd::{
    AudioFormat, CryptKey, Event, Formats, Output, Policy, QualityMode, SndClient, SndError,
    SndPdu, TSSNDCAPS_ALIVE, TSSNDCAPS_PITCH, TSSNDCAPS_VOLUME, Training, Transport, UdpWave,
    UdpWaveAssembler, UdpWaveLast, Wave, WaveConfirm, decode_pcm, encode_wave_pair, format_tag,
};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

/// The formats of the 4.1.1 and 4.1.2 dumps, as one string of octets.
const FORMATS_TAIL: &str = "01 00 02 00 22 56 00 00 88 58 01 00 04 00 10 00 00 00 \
    06 00 02 00 22 56 00 00 44 ac 00 00 02 00 08 00 00 00 \
    07 00 02 00 22 56 00 00 44 ac 00 00 02 00 08 00 00 00 \
    02 00 02 00 22 56 00 00 27 57 00 00 00 04 04 00 20 00 \
    f4 03 07 00 00 01 00 00 00 02 00 ff 00 00 00 00 c0 00 40 00 f0 00 00 00 cc 01 30 ff 88 01 18 ff \
    11 00 02 00 22 56 00 00 b9 56 00 00 00 04 04 00 02 00 f9 03";

fn server_dump() -> Vec<u8> {
    // 4.1.1. The header's bPad (0x2b) and the unused fields hold arbitrary values.
    hex(&format!(
        "07 2b 90 00 08 fb 8b 00 e0 f1 09 00 70 27 1f 77 00 00 05 00 ff 05 00 00 {FORMATS_TAIL}"
    ))
}

fn client_dump() -> Vec<u8> {
    // 4.1.2
    hex(&format!(
        "07 00 90 00 03 00 00 00 ff ff ff ff 00 f7 f9 00 00 00 05 00 28 05 00 7c {FORMATS_TAIL}"
    ))
}

#[test]
fn server_formats_dump_4_1_1_decodes_and_reencodes() {
    let dump = server_dump();
    let SndPdu::Formats(f) = SndPdu::decode(&dump).unwrap() else {
        panic!("not formats");
    };
    assert_eq!(f.version, 5);
    assert_eq!(f.last_block_confirmed, 255);
    assert_eq!(f.dgram_port, 0);
    assert_eq!(f.formats.len(), 5);
    assert_eq!(f.formats[0], AudioFormat::pcm(2, 22050, 16).unwrap());
    assert_eq!(f.formats[1].format_tag, format_tag::ALAW);
    assert_eq!(f.formats[2].format_tag, format_tag::MULAW);
    assert_eq!(f.formats[3].format_tag, format_tag::ADPCM);
    assert_eq!(f.formats[3].extra.len(), 32);
    assert_eq!(f.formats[3].block_align, 1024);
    assert_eq!(f.formats[4].format_tag, format_tag::DVI_ADPCM);
    assert_eq!(f.formats[4].extra, [0xf9, 0x03]);
    // The unused fields are kept; only the header's bPad (0x2b) is not, and it is written as 0.
    assert_eq!(
        (f.flags, f.volume, f.pitch),
        (0x008b_fb08, 0x0009_f1e0, 0x771f_2770)
    );
    let mut expect = dump.clone();
    expect[1] = 0;
    assert_eq!(SndPdu::Formats(f).encode().unwrap(), expect);
}

#[test]
fn client_formats_dump_4_1_2_decodes_and_reencodes() {
    let dump = client_dump();
    let SndPdu::Formats(f) = SndPdu::decode(&dump).unwrap() else {
        panic!("not formats");
    };
    assert_eq!(f.flags, TSSNDCAPS_ALIVE | TSSNDCAPS_VOLUME);
    assert_eq!(f.volume, 0xffff_ffff);
    assert_eq!(f.pitch, 0x00f9_f700);
    assert_eq!(f.last_block_confirmed, 0x28);
    assert_eq!(f.formats.len(), 5);
    // bPad inside the body (0x7c) is not kept; compare after masking it.
    let mut expect = dump.clone();
    expect[23] = 0;
    assert_eq!(SndPdu::Formats(f).encode().unwrap(), expect);
}

#[test]
fn dgram_port_is_big_endian() {
    let f = Formats {
        flags: TSSNDCAPS_ALIVE,
        volume: 0,
        pitch: 0,
        dgram_port: 0x1234,
        last_block_confirmed: 0,
        version: 8,
        formats: vec![],
    };
    let b = SndPdu::Formats(f.clone()).encode().unwrap();
    assert_eq!(&b[16..18], [0x12, 0x34]);
    assert_eq!(SndPdu::decode(&b).unwrap(), SndPdu::Formats(f));
}

#[test]
fn training_and_confirm_dumps_4_1_3_and_4_1_4() {
    // 4.1.3: BodySize 0x3fc, wPackSize 0x400; the data is not printed in full, so zeros fill it.
    let mut dump = hex("06 23 fc 03 da 89 00 04");
    dump.extend(core::iter::repeat_n(0x5a, 0x3f8));
    let SndPdu::Training(t) = SndPdu::decode(&dump).unwrap() else {
        panic!("not training");
    };
    assert_eq!(
        (t.timestamp, t.pack_size, t.data.len()),
        (0x89da, 0x400, 0x3f8)
    );
    // Built from the data, wPackSize comes out as the dump's.
    assert_eq!(
        Training::new(0x89da, t.data.clone()).unwrap().pack_size,
        0x400
    );
    // 4.1.4: the confirm, with its header bPad 0x55.
    let confirm = hex("06 55 04 00 da 89 00 04");
    let SndPdu::Training(c) = SndPdu::decode(&confirm).unwrap() else {
        panic!("not training");
    };
    assert_eq!(c, t.confirm());
    let mut expect = confirm.clone();
    expect[1] = 0;
    assert_eq!(SndPdu::Training(c).encode().unwrap(), expect);
}

#[test]
fn wave_info_wave_confirm_and_wave2_dumps() {
    // 4.2.1
    let info = hex("02 7e 51 02 d7 ad 0f 00 08 00 00 00 20 48 17 d6");
    let SndPdu::WaveInfo(w) = SndPdu::decode(&info).unwrap() else {
        panic!("not wave info");
    };
    assert_eq!((w.timestamp, w.format_no, w.block_no), (0xadd7, 15, 8));
    assert_eq!(w.head, [0x20, 0x48, 0x17, 0xd6]);
    assert_eq!(w.body_size, 0x251);
    assert_eq!(w.sample_len(), 0x251 - 8);
    assert_eq!(w.wave_len(), 0x251 - 12);
    let mut expect = info.clone();
    expect[1] = 0;
    assert_eq!(SndPdu::WaveInfo(w).encode().unwrap(), expect);
    // 4.2.3 and 4.4.3
    let c = SndPdu::decode(&hex("05 39 04 00 b7 5a 08 77")).unwrap();
    assert_eq!(
        c,
        SndPdu::WaveConfirm(WaveConfirm {
            timestamp: 0x5ab7,
            block_no: 8
        })
    );
    assert_eq!(c.encode().unwrap(), hex("05 00 04 00 b7 5a 08 00"));
    let c = SndPdu::decode(&hex("05 25 04 00 b7 2a 00 22")).unwrap();
    assert_eq!(
        c,
        SndPdu::WaveConfirm(WaveConfirm {
            timestamp: 0x2ab7,
            block_no: 0
        })
    );
    // 4.2.4: BodySize 0x104; the data after the first octets is filled in.
    let mut w2 = hex("0d 00 04 01 16 a1 03 00 02 00 00 00 c2 b8 ac 0d");
    w2.extend(core::iter::repeat_n(0x11, 0x104 - 12));
    let SndPdu::Wave2(w) = SndPdu::decode(&w2).unwrap() else {
        panic!("not wave2");
    };
    assert_eq!((w.timestamp, w.format_no, w.block_no), (0xa116, 3, 2));
    assert_eq!(w.audio_timestamp, 229_423_298);
    assert_eq!(w.data.len(), 0x104 - 12);
    assert_eq!(SndPdu::Wave2(w).encode().unwrap(), w2);
}

#[test]
fn wave_pdu_has_no_header_and_pair_helper_matches_the_sizes() {
    // 4.2.2: four zero octets, then data.
    let w = Wave::decode(&hex("00 00 00 00 84 02 80 24")).unwrap();
    assert_eq!(w.data, [0x84, 0x02, 0x80, 0x24]);
    assert_eq!(w.encode(), hex("00 00 00 00 84 02 80 24"));
    assert_eq!(Wave::decode(&[0, 0]), Err(Error::Truncated));
    // 3.3.5.2.1.1: BodySize is the sample length plus 8, and the sample is over 4 octets.
    let sample: Vec<u8> = (0..20).collect();
    let (info, wave) = encode_wave_pair(7, 1, 9, &sample).unwrap();
    assert_eq!(&info[2..4], 28u16.to_le_bytes());
    assert_eq!(wave.len(), 4 + 16);
    assert_eq!(
        encode_wave_pair(0, 0, 0, &[1, 2, 3, 4]),
        Err(Error::Invalid("sample length"))
    );
}

#[test]
fn wave_encrypt_dump_4_3_1_with_and_without_signature() {
    // 4.3.1 (no signature, as a version below 5 would send): BodySize 0x3b8, data filled in.
    let mut dump = hex("09 e0 b8 03 b4 d0 2d 00 24 00 00 00 fd 19 07 55");
    dump.extend(core::iter::repeat_n(0x42, 0x3b8 - 12));
    let SndPdu::WaveEncrypt(w) = SndPdu::decode_with(&dump, false).unwrap() else {
        panic!("not wave encrypt");
    };
    assert_eq!((w.timestamp, w.format_no, w.block_no), (0xd0b4, 45, 0x24));
    assert_eq!(w.signature, None);
    assert_eq!(w.data.len(), 0x3b8 - 8);
    assert_eq!(&w.data[..4], [0xfd, 0x19, 0x07, 0x55]);
    // The same octets read as signed take the first 8 data octets as the signature.
    let SndPdu::WaveEncrypt(s) = SndPdu::decode(&dump).unwrap() else {
        panic!("not wave encrypt");
    };
    assert_eq!(s.signature.unwrap()[..4], [0xfd, 0x19, 0x07, 0x55]);
    assert_eq!(s.data.len(), 0x3b8 - 16);
    let mut expect = dump.clone();
    expect[1] = 0;
    assert_eq!(SndPdu::WaveEncrypt(s).encode().unwrap(), expect);
}

#[test]
fn udp_dumps_4_4_1_and_4_4_2_and_both_frag_no_forms() {
    // 4.4.1
    let mut dump = hex("0a 00 00 87 27 b8 77 78 21 b9 e8");
    dump.extend([0u8; 21]);
    let SndPdu::UdpWave(w) = SndPdu::decode(&dump).unwrap() else {
        panic!("not udp wave");
    };
    assert_eq!((w.block_no, w.frag_no, w.data.len()), (0, 0, 29));
    assert_eq!(SndPdu::UdpWave(w).encode().unwrap(), dump);
    // 4.4.2
    let mut dump = hex("0b 08 20 b9 1a 04 00 00 00 00 00");
    dump.extend([0u8; 21]);
    let SndPdu::UdpWaveLast(l) = SndPdu::decode(&dump).unwrap() else {
        panic!("not udp wave last");
    };
    assert_eq!(
        (l.total_size, l.timestamp, l.format_no, l.block_no),
        (0x2008, 0x1ab9, 4, 0)
    );
    assert_eq!(l.data.len(), 21);
    assert_eq!(SndPdu::UdpWaveLast(l).encode().unwrap(), dump);
    // cFragNo: below 0x80 one octet; from 0x80 two, 7 high-order bits first.
    for (n, enc) in [
        (0x7fu16, vec![0x7f]),
        (0x80, vec![0x80, 0x80]),
        (0x1234, vec![0x92, 0x34]),
        (0x7234, vec![0xf2, 0x34]),
    ] {
        let pdu = SndPdu::UdpWave(UdpWave {
            block_no: 3,
            frag_no: n,
            data: vec![9],
        });
        let mut expect = vec![0x0a, 3];
        expect.extend(enc);
        expect.push(9);
        assert_eq!(pdu.encode().unwrap(), expect);
        assert_eq!(SndPdu::decode(&expect).unwrap(), pdu);
    }
    let too_big = SndPdu::UdpWave(UdpWave {
        block_no: 0,
        frag_no: 0x8000,
        data: vec![],
    });
    assert_eq!(too_big.encode(), Err(Error::TooLong("cFragNo")));
    assert_eq!(SndPdu::decode(&[0x0a, 0, 0x80]), Err(Error::Truncated));
}

#[test]
fn small_pdus_and_malformed_input() {
    assert_eq!(SndPdu::Close.encode().unwrap(), hex("01 00 00 00"));
    assert_eq!(SndPdu::decode(&hex("01 99 00 00")).unwrap(), SndPdu::Close);
    assert_eq!(
        SndPdu::Volume(0x1234_5678).encode().unwrap(),
        hex("03 00 04 00 78 56 34 12")
    );
    assert_eq!(
        SndPdu::decode(&hex("04 00 04 00 01 00 00 00")).unwrap(),
        SndPdu::Pitch(1)
    );
    for (q, code) in [
        (QualityMode::Dynamic, 0u8),
        (QualityMode::Medium, 1),
        (QualityMode::High, 2),
    ] {
        let b = SndPdu::QualityMode(q).encode().unwrap();
        assert_eq!(b, vec![0x0c, 0, 4, 0, code, 0, 0, 0]);
        assert_eq!(SndPdu::decode(&b).unwrap(), SndPdu::QualityMode(q));
    }
    assert_eq!(
        SndPdu::decode(&hex("0c 00 04 00 03 00 00 00")),
        Err(Error::Invalid("wQualityMode"))
    );
    let key = SndPdu::CryptKey(CryptKey { seed: [7; 32] });
    let b = key.encode().unwrap();
    assert_eq!(b.len(), 40);
    assert_eq!(SndPdu::decode(&b).unwrap(), key);
    // Truncation, a BodySize that disagrees, an unknown type, WaveInfo with a short BodySize.
    assert_eq!(SndPdu::decode(&[]), Err(Error::Truncated));
    assert_eq!(
        SndPdu::decode(&hex("03 00 04 00 01")),
        Err(Error::Truncated)
    );
    assert_eq!(
        SndPdu::decode(&hex("03 00 04 00 01 00 00 00 00")),
        Err(Error::Invalid("BodySize"))
    );
    assert_eq!(
        SndPdu::decode(&hex("03 00 08 00 01 00 00 00")),
        Err(Error::Truncated)
    );
    assert_eq!(
        SndPdu::decode(&hex("63 00 00 00")),
        Err(Error::Unsupported("RDPSND msgType"))
    );
    assert_eq!(
        SndPdu::decode(&hex("02 00 04 00 00 00 00 00 00 00 00 00 00 00 00 00")),
        Err(Error::Invalid("WaveInfo BodySize"))
    );
    // A format list that claims more formats than it holds, and a cbSize past the end.
    let mut f = server_dump();
    f[18] = 9;
    assert_eq!(SndPdu::decode(&f), Err(Error::Truncated));
    let n = f.len();
    let mut g = server_dump();
    g[n - 4] = 0xff;
    assert_eq!(SndPdu::decode(&g), Err(Error::Truncated));
    // Every prefix of every dump decodes to an error or a PDU, never a panic.
    for d in [server_dump(), client_dump()] {
        for i in 0..d.len() {
            let _ = SndPdu::decode(&d[..i]);
        }
    }
}

#[test]
fn debug_never_shows_audio_or_the_crypt_key() {
    let w2 = SndPdu::Wave2(rdpkit::rdpsnd::Wave2 {
        timestamp: 0,
        format_no: 0,
        block_no: 0,
        audio_timestamp: 0,
        data: vec![0xAB; 6],
    });
    assert!(!format!("{w2:?}").to_lowercase().contains("ab, ab"));
    assert!(!format!("{w2:?}").contains("171"));
    let key = SndPdu::CryptKey(CryptKey { seed: [0xCD; 32] });
    assert!(!format!("{key:?}").contains("205"));
    assert!(format!("{key:?}").contains("redacted"));
    let wave = Wave {
        data: vec![0xEF; 5],
    };
    assert!(!format!("{wave:?}").contains("239"));
    let err = SndError::NotAvailable("wFormatNo");
    assert_eq!(err.to_string(), "audio item not available: wFormatNo");
}

#[test]
fn udp_assembler_orders_fragments_and_checks_the_total() {
    let sig = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let data: Vec<u8> = (0..40).collect();
    let mut all = sig.to_vec();
    all.extend_from_slice(&data); // 48 octets of FragData
    let frag = |no: u16, s: &[u8]| UdpWave {
        block_no: 5,
        frag_no: no,
        data: s.to_vec(),
    };
    let last = |s: &[u8], total: u16| UdpWaveLast {
        total_size: total,
        timestamp: 9,
        format_no: 2,
        block_no: 5,
        data: s.to_vec(),
    };
    let mut a = UdpWaveAssembler::new(8, 1000);
    // Out of order arrival.
    a.push_fragment(&frag(1, &all[16..32])).unwrap();
    a.push_fragment(&frag(0, &all[..16])).unwrap();
    let s = a.push_last(&last(&all[32..], 48)).unwrap();
    assert_eq!((s.block_no, s.timestamp, s.format_no), (5, 9, 2));
    assert_eq!(s.signature, sig);
    assert_eq!(s.data, data);
    // A wrong total, a missing fragment, a different block discarding the held one.
    a.push_fragment(&frag(0, &all[..16])).unwrap();
    assert_eq!(
        a.push_last(&last(&all[16..], 40)),
        Err(SndError::Invalid("wTotalSize"))
    );
    a.push_fragment(&frag(1, &all[16..32])).unwrap();
    assert_eq!(
        a.push_last(&last(&all[32..], 48)),
        Err(SndError::NotAvailable("missing UDP fragment"))
    );
    a.push_fragment(&frag(0, &all[..16])).unwrap();
    a.push_fragment(&UdpWave {
        block_no: 6,
        frag_no: 0,
        data: vec![0; 4],
    })
    .unwrap();
    let only = UdpWaveLast {
        block_no: 6,
        ..last(&all[..8], 13)
    };
    assert_eq!(a.push_last(&only), Err(SndError::Invalid("wTotalSize")));
    // Caps.
    let mut small = UdpWaveAssembler::new(2, 20);
    small.push_fragment(&frag(0, &[0; 10])).unwrap();
    small.push_fragment(&frag(1, &[0; 10])).unwrap();
    assert!(matches!(
        small.push_fragment(&frag(2, &[0])),
        Err(SndError::LimitExceeded(_))
    ));
    let mut tiny = UdpWaveAssembler::new(8, 12);
    assert!(matches!(
        tiny.push_fragment(&frag(0, &[0; 13])),
        Err(SndError::LimitExceeded(_))
    ));
}

#[test]
fn pcm_helper_and_decode() {
    let f = AudioFormat::pcm(2, 22050, 16).unwrap();
    assert_eq!((f.block_align, f.avg_bytes_per_sec), (4, 88200));
    assert_eq!(
        decode_pcm(&f, &[0x01, 0x00, 0xff, 0xff, 0x00, 0x80, 0xff, 0x7f]).unwrap(),
        [1, -1, i16::MIN, i16::MAX]
    );
    let m8 = AudioFormat::pcm(1, 8000, 8).unwrap();
    assert_eq!(
        decode_pcm(&m8, &[128, 0, 255]).unwrap(),
        [0, -32768, 127 << 8]
    );
    assert_eq!(
        decode_pcm(&f, &[0; 3]),
        Err(Error::Invalid("PCM data length"))
    );
    let mut alaw = f.clone();
    alaw.format_tag = format_tag::ALAW;
    assert_eq!(
        decode_pcm(&alaw, &[0; 4]),
        Err(Error::Invalid("PCM format"))
    );
    let mut b24 = f;
    b24.bits_per_sample = 24;
    assert_eq!(
        decode_pcm(&b24, &[0; 6]),
        Err(Error::Unsupported("PCM bit depth"))
    );
    assert_eq!(
        AudioFormat::pcm(0, 8000, 8),
        Err(Error::Invalid("PCM format"))
    );
    assert_eq!(
        AudioFormat::pcm(1, 8000, 12),
        Err(Error::Invalid("PCM format"))
    );
    assert_eq!(
        AudioFormat::pcm(u16::MAX, 8000, 16),
        Err(Error::TooLong("nBlockAlign"))
    );
}

// ---- the client -------------------------------------------------------------------------

fn server_formats() -> Vec<AudioFormat> {
    let SndPdu::Formats(f) = SndPdu::decode(&server_dump()).unwrap() else {
        unreachable!()
    };
    f.formats
}

fn server_pdu(version: u16, formats: Vec<AudioFormat>) -> Vec<u8> {
    SndPdu::Formats(Formats {
        flags: 0,
        volume: 0,
        pitch: 0,
        dgram_port: 0,
        last_block_confirmed: 255,
        version,
        formats,
    })
    .encode()
    .unwrap()
}

fn policy() -> Policy {
    let f = server_formats();
    Policy {
        // Our preference order differs from the server's: ADPCM first, then PCM; A-law is ours too.
        formats: vec![f[3].clone(), f[0].clone(), f[1].clone()],
        ..Policy::default()
    }
}

fn started(p: Policy, server_version: u16) -> SndClient {
    let mut c = SndClient::new(p).unwrap();
    c.receive(&server_pdu(server_version, server_formats()), 0)
        .unwrap();
    c
}

fn samples(o: &Output) -> Vec<&rdpkit::rdpsnd::Sample> {
    o.events
        .iter()
        .filter_map(|e| {
            if let Event::Sample(s) = e {
                Some(s)
            } else {
                None
            }
        })
        .collect()
}

#[test]
fn negotiation_replies_with_the_common_formats_and_quality_mode() {
    let mut c = SndClient::new(policy()).unwrap();
    // Nothing but formats or training is legal first.
    assert!(matches!(
        c.receive(&SndPdu::Close.encode().unwrap(), 0),
        Err(SndError::Unexpected(_))
    ));
    let o = c.receive(&server_pdu(8, server_formats()), 0).unwrap();
    let f = server_formats();
    assert_eq!(
        c.negotiated_formats(),
        [f[3].clone(), f[0].clone(), f[1].clone()]
    );
    let SndPdu::Formats(reply) = &o.send[0] else {
        panic!("no formats reply");
    };
    assert_eq!(reply.version, 8);
    assert_eq!(reply.dgram_port, 0);
    assert_eq!(reply.flags, TSSNDCAPS_ALIVE | TSSNDCAPS_VOLUME);
    assert_eq!(reply.volume, 0xffff_ffff);
    assert_eq!(reply.pitch, 0, "pitch not advertised, so not sent");
    assert_eq!(reply.formats, c.negotiated_formats());
    assert_eq!(o.send[1], SndPdu::QualityMode(QualityMode::Dynamic));
    assert!(matches!(
        &o.events[0],
        Event::Negotiated {
            server_version: 8,
            ..
        }
    ));
    // The reply is a subset of the server's list (2.2.2.2).
    assert!(reply.formats.iter().all(|x| f.contains(x)));
    // The reply encodes and decodes.
    let wire = o.send[0].encode().unwrap();
    assert_eq!(SndPdu::decode(&wire).unwrap(), o.send[0]);
}

#[test]
fn quality_mode_only_when_both_versions_are_at_least_6() {
    for (client, server, quality) in [
        (8u16, 5u16, false),
        (5, 8, false),
        (6, 6, true),
        (8, 8, true),
    ] {
        let mut c = SndClient::new(Policy {
            version: client,
            ..policy()
        })
        .unwrap();
        let o = c.receive(&server_pdu(server, server_formats()), 0).unwrap();
        assert_eq!(
            o.send.len(),
            if quality { 2 } else { 1 },
            "{client}/{server}"
        );
    }
}

#[test]
fn no_common_format_and_oversize_lists_are_refused() {
    let mut c = SndClient::new(policy()).unwrap();
    let only_mulaw = vec![server_formats()[2].clone()];
    assert_eq!(
        c.receive(&server_pdu(8, only_mulaw), 0),
        Err(SndError::NotAvailable("no common audio format"))
    );
    let mut c = SndClient::new(Policy {
        max_formats: 3,
        ..policy()
    })
    .unwrap();
    assert_eq!(
        c.receive(&server_pdu(8, server_formats()), 0),
        Err(SndError::LimitExceeded("server format list"))
    );
    assert!(
        SndClient::new(Policy {
            max_formats: 1,
            ..policy()
        })
        .is_err()
    );
}

#[test]
fn training_is_confirmed_with_the_same_stamp_and_size() {
    let mut c = SndClient::new(policy()).unwrap();
    let t = Training::new(0x89da, vec![1; 0x3f8]).unwrap();
    // Not before the version exchange.
    assert!(
        c.receive(&SndPdu::Training(t.clone()).encode().unwrap(), 0)
            .is_err()
    );
    c.receive(&server_pdu(8, server_formats()), 0).unwrap();
    let o = c
        .receive(&SndPdu::Training(t).encode().unwrap(), 5)
        .unwrap();
    assert_eq!(o.send.len(), 1);
    assert_eq!(o.send[0].encode().unwrap(), hex("06 00 04 00 da 89 00 04"));
    assert_eq!(o.events, [Event::Trained]);
}

#[test]
fn wave_info_and_wave_become_a_sample_and_are_confirmed_with_elapsed_time() {
    let mut c = started(policy(), 8);
    let sample: Vec<u8> = (0..100).collect();
    let (info, wave) = encode_wave_pair(0xfff0, 1, 0, &sample).unwrap();
    assert_eq!(c.receive(&info, 1000).unwrap(), Output::default());
    let o = c.receive(&wave, 1000).unwrap();
    let s = samples(&o);
    assert_eq!(s.len(), 1);
    assert_eq!(
        (s[0].block_no, s[0].format_no, s[0].audio_timestamp),
        (0, 1, None)
    );
    assert_eq!(s[0].data, sample);
    assert_eq!(c.unconfirmed(), 1);
    // Played 30 ms after receipt: the timestamp is the sample's plus 30, modulo 2^16.
    let confirm = c.confirm(0, 1030).unwrap();
    assert_eq!(
        confirm,
        SndPdu::WaveConfirm(WaveConfirm {
            timestamp: 0xfff0u16.wrapping_add(30),
            block_no: 0
        })
    );
    assert_eq!(c.unconfirmed(), 0);
    assert_eq!(
        c.confirm(0, 1031),
        Err(SndError::NotAvailable("block awaiting confirm"))
    );
    // The clock wraps.
    let (info, wave) = encode_wave_pair(1, 0, 1, &sample).unwrap();
    c.receive(&info, u32::MAX - 4).unwrap();
    c.receive(&wave, u32::MAX - 4).unwrap();
    let SndPdu::WaveConfirm(w) = c.confirm(1, 5).unwrap() else {
        panic!()
    };
    assert_eq!(w.timestamp, 1 + 10);
}

#[test]
fn wave2_is_one_message_with_an_audio_timestamp() {
    let mut c = started(policy(), 8);
    let w2 = SndPdu::Wave2(rdpkit::rdpsnd::Wave2 {
        timestamp: 7,
        format_no: 2,
        block_no: 4,
        audio_timestamp: 99,
        data: vec![1, 2, 3],
    });
    let o = c.receive(&w2.encode().unwrap(), 10).unwrap();
    let s = samples(&o);
    assert_eq!(s[0].audio_timestamp, Some(99));
    assert_eq!(s[0].data, [1, 2, 3]);
    assert_eq!(
        c.confirm(4, 12).unwrap().encode().unwrap(),
        hex("05 00 04 00 09 00 04 00")
    );
}

#[test]
fn bad_format_numbers_lengths_and_duplicates_are_errors() {
    let mut c = started(policy(), 8);
    let sample = vec![0u8; 40];
    // wFormatNo past the negotiated list (3 formats).
    let (info, _) = encode_wave_pair(0, 3, 0, &sample).unwrap();
    assert_eq!(
        c.receive(&info, 0),
        Err(SndError::NotAvailable("wFormatNo"))
    );
    // A Wave whose length disagrees with the WaveInfo's BodySize.
    let (info, _) = encode_wave_pair(0, 0, 0, &sample).unwrap();
    c.receive(&info, 0).unwrap();
    let short = Wave { data: vec![0; 3] }.encode();
    assert_eq!(
        c.receive(&short, 0),
        Err(SndError::Invalid("Wave length against BodySize"))
    );
    // The failed pair is consumed; a good one works and a repeated block is refused.
    let (info, wave) = encode_wave_pair(0, 0, 1, &sample).unwrap();
    c.receive(&info, 0).unwrap();
    c.receive(&wave, 0).unwrap();
    c.receive(&info, 0).unwrap();
    assert_eq!(
        c.receive(&wave, 0),
        Err(SndError::Duplicate("cBlockNo awaiting its confirm"))
    );
    assert_eq!(c.unconfirmed(), 1);
}

#[test]
fn a_new_wave_info_abandons_the_half_sample() {
    let mut c = started(policy(), 8);
    let sample = vec![5u8; 40];
    let (info0, _) = encode_wave_pair(0, 0, 0, &sample).unwrap();
    let (info1, wave1) = encode_wave_pair(0, 0, 1, &sample).unwrap();
    c.receive(&info0, 0).unwrap();
    let o = c.receive(&info1, 0).unwrap();
    assert_eq!(o.events, [Event::Abandoned { block_no: 0 }]);
    let o = c.receive(&wave1, 0).unwrap();
    assert_eq!(samples(&o)[0].block_no, 1);
    // A new Formats PDU does the same, and restarts the negotiation.
    c.receive(&info0, 0).unwrap();
    let o = c.receive(&server_pdu(8, server_formats()), 0).unwrap();
    assert_eq!(o.events[0], Event::Abandoned { block_no: 0 });
    assert!(matches!(o.events[1], Event::Negotiated { .. }));
}

#[test]
fn close_stops_rendering_but_not_confirming_and_formats_restart() {
    let mut c = started(policy(), 8);
    let w2 = |block| {
        SndPdu::Wave2(rdpkit::rdpsnd::Wave2 {
            timestamp: 0,
            format_no: 0,
            block_no: block,
            audio_timestamp: 0,
            data: vec![0; 8],
        })
        .encode()
        .unwrap()
    };
    c.receive(&w2(0), 0).unwrap();
    let o = c.receive(&SndPdu::Close.encode().unwrap(), 1).unwrap();
    assert_eq!(o.events, [Event::Closed]);
    assert!(c.is_closed());
    // Audio after Close is refused; the sample before it can still be confirmed.
    assert!(matches!(c.receive(&w2(1), 2), Err(SndError::Unexpected(_))));
    assert!(c.confirm(0, 3).is_ok());
    // Training is still answered (3.2.5.2.1.7), and a Formats PDU restarts everything.
    let t = SndPdu::Training(Training::new(1, vec![]).unwrap())
        .encode()
        .unwrap();
    assert_eq!(c.receive(&t, 4).unwrap().send.len(), 1);
    c.receive(&server_pdu(8, server_formats()), 5).unwrap();
    assert!(!c.is_closed());
    assert_eq!(c.unconfirmed(), 0);
    assert!(c.receive(&w2(0), 6).is_ok());
}

#[test]
fn volume_pitch_and_udp_pdus() {
    let mut c = started(policy(), 8);
    let o = c
        .receive(&SndPdu::Volume(0x8000_4000).encode().unwrap(), 0)
        .unwrap();
    assert_eq!(
        o.events,
        [Event::Volume {
            left: 0x4000,
            right: 0x8000
        }]
    );
    // Pitch is ignored (3.2.5.3.1.2), the crypt key is accepted and unused.
    assert_eq!(
        c.receive(&SndPdu::Pitch(5).encode().unwrap(), 0).unwrap(),
        Output::default()
    );
    let key = SndPdu::CryptKey(CryptKey { seed: [1; 32] })
        .encode()
        .unwrap();
    assert_eq!(c.receive(&key, 0).unwrap(), Output::default());
    // The client advertised no UDP port, so a UDP PDU on the channel is refused.
    let udp = SndPdu::UdpWave(UdpWave {
        block_no: 0,
        frag_no: 0,
        data: vec![1],
    });
    assert!(matches!(
        c.receive(&udp.encode().unwrap(), 0),
        Err(SndError::Unexpected(_))
    ));
    // Without TSSNDCAPS_VOLUME a Volume PDU is refused.
    let mut c = started(
        Policy {
            flags: TSSNDCAPS_ALIVE | TSSNDCAPS_PITCH,
            ..policy()
        },
        8,
    );
    assert!(matches!(
        c.receive(&SndPdu::Volume(1).encode().unwrap(), 0),
        Err(SndError::NotAllowed(_))
    ));
    // PDUs that only a client sends are errors here.
    let wc = SndPdu::WaveConfirm(WaveConfirm {
        timestamp: 0,
        block_no: 0,
    })
    .encode()
    .unwrap();
    assert!(matches!(c.receive(&wc, 0), Err(SndError::Unexpected(_))));
}

#[test]
fn a_lossy_transport_owes_no_confirm() {
    let mut c = started(
        Policy {
            transport: Transport::DynamicLossy,
            ..policy()
        },
        8,
    );
    let w2 = SndPdu::Wave2(rdpkit::rdpsnd::Wave2 {
        timestamp: 0,
        format_no: 0,
        block_no: 0,
        audio_timestamp: 0,
        data: vec![0; 8],
    })
    .encode()
    .unwrap();
    // The same block number twice is fine here: nothing is held.
    c.receive(&w2, 0).unwrap();
    c.receive(&w2, 0).unwrap();
    assert_eq!(c.unconfirmed(), 0);
    assert!(c.confirm(0, 1).is_err());
    assert_eq!(rdpkit::rdpsnd::DVC_LOSSY_NAME, "AUDIO_PLAYBACK_LOSSY_DVC");
}

#[test]
fn caps_are_enforced() {
    let mut c = started(
        Policy {
            max_unconfirmed: 2,
            max_sample: 16,
            ..policy()
        },
        8,
    );
    let w2 = |block: u8, len: usize| {
        SndPdu::Wave2(rdpkit::rdpsnd::Wave2 {
            timestamp: 0,
            format_no: 0,
            block_no: block,
            audio_timestamp: 0,
            data: vec![0; len],
        })
        .encode()
        .unwrap()
    };
    assert_eq!(
        c.receive(&w2(0, 17), 0),
        Err(SndError::LimitExceeded("sample size"))
    );
    c.receive(&w2(0, 16), 0).unwrap();
    c.receive(&w2(1, 16), 0).unwrap();
    assert_eq!(
        c.receive(&w2(2, 16), 0),
        Err(SndError::LimitExceeded("unconfirmed samples"))
    );
    c.confirm(0, 0).unwrap();
    c.receive(&w2(2, 16), 0).unwrap();
    // A WaveInfo that announces an oversize sample is refused before the Wave arrives.
    let (info, _) = encode_wave_pair(0, 0, 9, &[0; 17]).unwrap();
    assert_eq!(
        c.receive(&info, 0),
        Err(SndError::LimitExceeded("sample size"))
    );
}

#[test]
fn malformed_input_never_panics() {
    let mut c = started(policy(), 8);
    let (info, wave) = encode_wave_pair(0, 0, 0, &[0; 30]).unwrap();
    let msgs = [
        server_dump(),
        client_dump(),
        info,
        wave,
        SndPdu::Close.encode().unwrap(),
        vec![0, 0, 0, 0],
        vec![0xff; 40],
    ];
    for m in &msgs {
        for i in 0..m.len() {
            let _ = c.receive(&m[..i], 0);
            let _ = c.confirm(0, 0);
        }
        let _ = c.receive(m, 0);
    }
}

#[test]
#[ignore = "not implemented: the Wave Encrypt decryption and the signature check, because the text of 3.3.5.2.1.3 keys the cipher with a hash of the very data it encrypts"]
fn udp_wave_encrypt_decryption_and_signature() {}

// ---- the client on the dvc_manager channels ----

mod over_dvc {
    use super::*;
    use rdpkit::dvc::{CapsRequest, DvcPdu, Sender};
    use rdpkit::dvc_manager::{CREATE_STATUS_FAILED, DvcLimits, DvcManager};
    use rdpkit::rdpsnd::{DVC_LOSSY_NAME, DVC_NAME, SndDvc};

    pub fn open(m: &mut DvcManager, id: u32, name: &str) -> i32 {
        let rsp = m
            .handle(
                &DvcPdu::CreateRequest {
                    channel_id: id,
                    priority: 0,
                    name: name.as_bytes().to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        match DvcPdu::decode(&rsp[0], Sender::Client).unwrap() {
            DvcPdu::CreateResponse { status, .. } => status,
            other => panic!("{other:?}"),
        }
    }

    /// The SND messages a DVC reply carries.
    fn decode_snd(out: &[Vec<u8>]) -> Vec<SndPdu> {
        out.iter()
            .filter_map(|p| match DvcPdu::decode(p, Sender::Client).unwrap() {
                DvcPdu::Data { data, .. } => Some(SndPdu::decode(&data).unwrap()),
                _ => None,
            })
            .collect()
    }

    pub fn data(m: &mut DvcManager, id: u32, msg: &[u8]) -> Vec<Vec<u8>> {
        m.handle(
            &DvcPdu::Data {
                channel_id: id,
                data: msg.to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap()
    }

    pub fn rig() -> (DvcManager, SndDvc) {
        let snd = SndDvc::new(policy()).unwrap();
        let mut m = DvcManager::new(DvcLimits::default());
        snd.register(&mut m).unwrap();
        m.handle(&DvcPdu::CapsRequest(CapsRequest::V1).encode().unwrap())
            .unwrap();
        (m, snd)
    }

    #[test]
    pub fn client_over_dvc_manager() {
        let (mut m, snd) = rig();
        assert_eq!(open(&mut m, 3, DVC_NAME), 0);
        assert_eq!(snd.channel_id(), Some(3));
        assert_eq!(snd.transport(), Some(Transport::DynamicReliable));

        // The server's formats are answered on the channel: formats, then quality mode (both 8).
        let out = data(&mut m, 3, &server_pdu(8, server_formats()));
        let pdus = decode_snd(&out);
        assert_eq!(pdus.len(), 2);
        assert!(matches!(&pdus[0], SndPdu::Formats(f) if f.formats.len() == 3));
        assert!(matches!(&pdus[1], SndPdu::QualityMode(_)));
        let ev = snd_events(&snd);
        assert!(matches!(ev.as_slice(), [Event::Negotiated { .. }]));

        // Training is answered with the same stamp.
        let t = SndPdu::Training(Training::new(0x1234, vec![]).unwrap())
            .encode()
            .unwrap();
        let pdus = decode_snd(&data(&mut m, 3, &t));
        assert_eq!(
            pdus,
            vec![SndPdu::Training(Training::new(0x1234, vec![]).unwrap())]
        );
        assert_eq!(snd_events(&snd), vec![Event::Trained]);

        // A sample arrives as WaveInfo and Wave messages; the clock is the caller's.
        let sample: Vec<u8> = (0..60).collect();
        let (info, wave) = encode_wave_pair(500, 1, 0, &sample).unwrap();
        snd.set_time_ms(1000);
        assert!(data(&mut m, 3, &info).is_empty());
        assert!(data(&mut m, 3, &wave).is_empty());
        let ev = snd_events(&snd);
        let [Event::Sample(s)] = ev.as_slice() else {
            panic!("{ev:?}")
        };
        assert_eq!((s.block_no, s.data.clone()), (0, sample));
        assert_eq!(snd.unconfirmed(), 1);

        // Played 25 ms later: the confirm goes out on the channel.
        snd.set_time_ms(1025);
        snd.confirm(0).unwrap();
        let queued = snd.take_outgoing();
        assert_eq!(queued.len(), 1);
        m.queue_message(snd.channel_id().unwrap(), &queued[0])
            .unwrap();
        let sent = m.next_outbound().unwrap();
        let pdus = decode_snd(&[sent.pdu]);
        assert_eq!(
            pdus,
            vec![SndPdu::WaveConfirm(WaveConfirm {
                timestamp: 525,
                block_no: 0
            })]
        );
        assert_eq!(snd.unconfirmed(), 0);
        assert!(snd.take_outgoing().is_empty());
    }

    #[test]
    pub fn lossy_channel_owes_no_confirm() {
        let (mut m, snd) = rig();
        assert_eq!(open(&mut m, 4, DVC_LOSSY_NAME), 0);
        assert_eq!(snd.transport(), Some(Transport::DynamicLossy));
        data(&mut m, 4, &server_pdu(8, server_formats()));
        let (info, wave) = encode_wave_pair(1, 0, 0, &[9; 40]).unwrap();
        data(&mut m, 4, &info);
        data(&mut m, 4, &wave);
        assert!(
            snd_events(&snd)
                .iter()
                .any(|e| matches!(e, Event::Sample(_)))
        );
        assert_eq!(snd.unconfirmed(), 0);
        assert_eq!(
            snd.confirm(0),
            Err(SndError::NotAvailable("block awaiting confirm"))
        );
        assert!(snd.take_outgoing().is_empty());
    }

    #[test]
    pub fn one_channel_at_a_time_and_garbage_is_ignored() {
        let (mut m, snd) = rig();
        assert_eq!(snd.confirm(0), Err(SndError::NotAvailable("open channel")));
        assert_eq!(open(&mut m, 3, DVC_NAME), 0);
        // The lossy twin is refused while the reliable channel is open.
        assert_eq!(open(&mut m, 4, DVC_LOSSY_NAME), CREATE_STATUS_FAILED);
        assert_eq!(snd.channel_id(), Some(3));

        // Malformed and out-of-sequence PDUs are ignored (3.1.5): nothing sent, counted.
        assert!(data(&mut m, 3, &[0xFF, 0, 0, 0]).is_empty());
        assert!(data(&mut m, 3, &[1]).is_empty());
        assert_eq!(snd.ignored(), 2);
        assert!(snd.last_error().is_some());
        // Nothing before the formats counts as a sample.
        let wave_before = SndPdu::Close.encode().unwrap();
        data(&mut m, 3, &wave_before);
        assert!(
            !snd_events(&snd)
                .iter()
                .any(|e| matches!(e, Event::Sample(_)))
        );

        // Closing frees the slot; the lossy channel can now open and starts afresh.
        m.close(3).unwrap();
        assert_eq!(snd.channel_id(), None);
        assert_eq!(open(&mut m, 4, DVC_LOSSY_NAME), 0);
        assert_eq!(snd.transport(), Some(Transport::DynamicLossy));
        assert_eq!(snd.unconfirmed(), 0);
        // A message for a channel that is not the open one is not delivered.
        let mut again = DvcManager::new(DvcLimits::default());
        assert!(snd.register(&mut again).is_ok());
        assert_eq!(
            snd.register(&mut again),
            Err(Error::Invalid("DVC listener name"))
        );
    }

    #[test]
    pub fn events_are_bounded_and_the_oldest_goes() {
        use rdpkit::rdpsnd::DvcLimits as SndLimits;
        let snd = SndDvc::with_limits(
            policy(),
            SndLimits {
                max_events: 2,
                max_outgoing: 1,
            },
        )
        .unwrap();
        let mut m = DvcManager::new(DvcLimits::default());
        snd.register(&mut m).unwrap();
        m.handle(&DvcPdu::CapsRequest(CapsRequest::V1).encode().unwrap())
            .unwrap();
        open(&mut m, 3, DVC_NAME);
        data(&mut m, 3, &server_pdu(8, server_formats())); // Negotiated
        for _ in 0..2 {
            let t = SndPdu::Training(Training::new(1, vec![]).unwrap())
                .encode()
                .unwrap();
            data(&mut m, 3, &t); // Trained
        }
        assert_eq!(snd.events_dropped(), 1);
        assert_eq!(snd_events(&snd), vec![Event::Trained, Event::Trained]);
        // At most one confirm is held.
        let (i1, w1) = encode_wave_pair(1, 0, 0, &[1; 8]).unwrap();
        let (i2, w2) = encode_wave_pair(1, 0, 1, &[1; 8]).unwrap();
        for p in [&i1, &w1, &i2, &w2] {
            data(&mut m, 3, p);
        }
        snd.confirm(0).unwrap();
        assert_eq!(
            snd.confirm(1),
            Err(SndError::LimitExceeded("outgoing messages"))
        );
    }
}

fn snd_events(s: &rdpkit::rdpsnd::SndDvc) -> Vec<Event> {
    s.take_events()
}

// ---- the server ----

mod server {
    use super::*;
    use rdpkit::rdpsnd::{
        SealedWave, ServerEvent, ServerOutput, ServerPolicy, ServerState, SndServer,
        UdpServerPolicy, WaveCipher, frag_signature,
    };

    fn offered() -> ServerPolicy {
        ServerPolicy {
            formats: server_formats(),
            last_block_confirmed: 255,
            ..ServerPolicy::default()
        }
    }

    fn client_reply(version: u16, formats: Vec<AudioFormat>) -> Vec<u8> {
        SndPdu::Formats(Formats {
            flags: TSSNDCAPS_ALIVE,
            volume: 0,
            pitch: 0,
            dgram_port: 0,
            last_block_confirmed: 0,
            version,
            formats,
        })
        .encode()
        .unwrap()
    }

    #[test]
    pub fn server_state_machine() {
        let f = server_formats();
        let mut s = SndServer::new(ServerPolicy {
            version: 8,
            ..offered()
        })
        .unwrap();
        assert_eq!(s.state(), ServerState::Idle);
        // Nothing but the formats may be sent first; nothing is taken before the start.
        assert!(s.receive(&client_reply(8, f.clone()), 0).is_err());
        assert_eq!(s.close(), Err(SndError::Unexpected("nothing to close")));

        // Arrow 1: the first message is the Server Audio Formats and Version PDU.
        let SndPdu::Formats(first) = s.start(0).unwrap() else {
            panic!()
        };
        assert_eq!(first.formats, f);
        assert_eq!((first.version, first.last_block_confirmed), (8, 255));
        assert_eq!(first.dgram_port, 0);
        assert_eq!(s.state(), ServerState::AwaitClientFormats);
        assert!(s.start(0).is_err());

        // Out of sequence (a confirm, a Training) is refused and changes nothing.
        let c = SndPdu::WaveConfirm(WaveConfirm {
            timestamp: 0,
            block_no: 0,
        })
        .encode()
        .unwrap();
        assert_eq!(
            s.receive(&c, 1),
            Err(SndError::Unexpected("PDU out of sequence"))
        );
        // A format the server did not offer, and an empty list, are refused.
        let mut odd = f[0].clone();
        odd.channels += 1;
        assert_eq!(
            s.receive(&client_reply(8, vec![odd]), 1),
            Err(SndError::Invalid("client format not offered"))
        );
        assert_eq!(
            s.receive(&client_reply(8, vec![]), 1),
            Err(SndError::NotAvailable("client formats"))
        );
        assert_eq!(s.state(), ServerState::AwaitClientFormats);

        // Arrows 2 and 5: both versions at least 6 wait for Quality Mode.
        let o = s
            .receive(&client_reply(8, vec![f[1].clone(), f[0].clone()]), 5)
            .unwrap();
        assert!(o.send.is_empty());
        assert!(matches!(
            o.events.as_slice(),
            [ServerEvent::ClientFormats { version: 8, formats, .. }] if formats.len() == 2
        ));
        assert_eq!(s.state(), ServerState::AwaitQuality);
        assert_eq!(s.client_formats(), &[f[1].clone(), f[0].clone()]);
        // Arrows 6 and 17: Quality Mode, then the Training PDU goes out.
        let q = SndPdu::QualityMode(QualityMode::High).encode().unwrap();
        let o = s.receive(&q, 6).unwrap();
        assert_eq!(o.events, vec![ServerEvent::Quality(QualityMode::High)]);
        let [SndPdu::Training(t)] = o.send.as_slice() else {
            panic!("{o:?}")
        };
        assert_eq!(s.state(), ServerState::AwaitTrainingConfirm);
        // No data before the confirm; a confirm that does not echo the stamp is refused.
        assert_eq!(
            s.send_sample(7, 0, &[1; 10]),
            Err(SndError::Unexpected("not ready to send data"))
        );
        let mut bad = t.confirm();
        bad.timestamp ^= 1;
        assert_eq!(
            s.receive(&SndPdu::Training(bad).encode().unwrap(), 7),
            Err(SndError::Invalid("training confirm"))
        );
        // Arrow 18.
        let o = s
            .receive(&SndPdu::Training(t.confirm()).encode().unwrap(), 8)
            .unwrap();
        assert_eq!(o.events, vec![ServerEvent::Trained]);
        assert_eq!(s.state(), ServerState::Ready);

        // Arrow 20: samples, block numbers from cLastBlockConfirmed + 1 (255 + 1 wraps to 0).
        assert_eq!(s.next_block_no(), 0);
        let (info, wave) = s.send_sample(9, 1, &[7; 12]).unwrap();
        let SndPdu::WaveInfo(w) = SndPdu::decode(&info).unwrap() else {
            panic!()
        };
        assert_eq!((w.block_no, w.format_no, w.body_size), (0, 1, 20));
        assert_eq!(Wave::decode(&wave).unwrap().data, vec![7; 8]);
        s.send_sample(9, 0, &[7; 12]).unwrap();
        assert_eq!(s.unconfirmed(), 2);
        assert_eq!(s.next_block_no(), 2);
        // A format number outside the client's list, and a sample of four octets, are refused and do
        // not use a block number.
        assert_eq!(
            s.send_sample(9, 2, &[7; 12]),
            Err(SndError::NotAvailable("client format number"))
        );
        assert!(s.send_sample(9, 0, &[7; 4]).is_err());
        assert_eq!(s.next_block_no(), 2);

        // Arrow 21: a confirm clears its block; one for no block sent is refused.
        let c0 = SndPdu::WaveConfirm(WaveConfirm {
            timestamp: 33,
            block_no: 0,
        })
        .encode()
        .unwrap();
        let o = s.receive(&c0, 20).unwrap();
        assert_eq!(
            o.events,
            vec![ServerEvent::Confirmed {
                block_no: 0,
                timestamp: 33
            }]
        );
        assert_eq!(s.unconfirmed(), 1);
        assert_eq!(
            s.receive(&c0, 21),
            Err(SndError::NotAvailable("sample awaiting confirm"))
        );

        // Close ends the protocol; nothing is taken or sent afterwards.
        assert_eq!(s.close().unwrap(), SndPdu::Close);
        assert_eq!(s.state(), ServerState::Terminated);
        assert_eq!(
            s.receive(&c0, 22),
            Err(SndError::Unexpected("protocol ended"))
        );
        assert!(s.send_sample(23, 0, &[7; 12]).is_err());
    }

    #[test]
    pub fn server_skips_quality_below_version_6_and_numbers_blocks_modulo_256() {
        let mut s = SndServer::new(ServerPolicy {
            version: 5,
            last_block_confirmed: 254,
            max_unconfirmed: 300,
            ..offered()
        })
        .unwrap();
        s.start(0).unwrap();
        let f = server_formats();
        // Version 5 on the server: arrow 4, the Training PDU follows the client's formats at once.
        let o = s.receive(&client_reply(8, f.clone()), 1).unwrap();
        assert!(matches!(o.send.as_slice(), [SndPdu::Training(_)]));
        assert_eq!(s.state(), ServerState::AwaitTrainingConfirm);
        let SndPdu::Training(t) = &o.send[0] else {
            panic!()
        };
        s.receive(&SndPdu::Training(t.confirm()).encode().unwrap(), 2)
            .unwrap();
        let mut seen = Vec::new();
        for _ in 0..3 {
            let (info, _) = s.send_sample(3, 0, &[1; 9]).unwrap();
            let SndPdu::WaveInfo(w) = SndPdu::decode(&info).unwrap() else {
                panic!()
            };
            seen.push(w.block_no);
        }
        assert_eq!(seen, vec![255, 0, 1]);
        // The same with the client at version 5 and the server at 8.
        let mut s = SndServer::new(offered()).unwrap();
        s.start(0).unwrap();
        let o = s.receive(&client_reply(5, f), 1).unwrap();
        assert!(matches!(o.send.as_slice(), [SndPdu::Training(_)]));
    }

    #[test]
    pub fn server_timers_follow_the_diagram() {
        let f = server_formats();
        let p = ServerPolicy {
            formats_timeout_ms: Some(100),
            quality_timeout_ms: Some(50),
            training_timeout_ms: Some(200),
            ..offered()
        };
        // Arrow 3: no client formats in time ends the protocol.
        let mut s = SndServer::new(p.clone()).unwrap();
        s.start(1000).unwrap();
        assert!(s.poll(1099).events.is_empty());
        assert_eq!(s.state(), ServerState::AwaitClientFormats);
        assert_eq!(
            s.poll(1100).events,
            vec![ServerEvent::Terminated("client formats")]
        );
        assert_eq!(s.state(), ServerState::Terminated);

        // Arrow 6: no Quality Mode in time goes on to the Training PDU.
        let mut s = SndServer::new(p.clone()).unwrap();
        s.start(0).unwrap();
        s.receive(&client_reply(8, f.clone()), 10).unwrap();
        assert!(s.poll(59).send.is_empty());
        let o = s.poll(60);
        assert!(matches!(o.send.as_slice(), [SndPdu::Training(_)]));
        assert_eq!(s.state(), ServerState::AwaitTrainingConfirm);

        // Arrow 19: no Training Confirm in time ends the protocol.
        assert!(s.poll(259).events.is_empty());
        assert_eq!(
            s.poll(260).events,
            vec![ServerEvent::Terminated("training confirm")]
        );
        assert_eq!(s.state(), ServerState::Terminated);

        // No timer, no timeout.
        let mut s = SndServer::new(offered()).unwrap();
        s.start(0).unwrap();
        assert!(s.poll(u32::MAX).events.is_empty());
    }

    #[test]
    pub fn server_and_client_agree_over_the_channel() {
        let mut srv = SndServer::new(offered()).unwrap();
        let mut cli = SndClient::new(policy()).unwrap();
        let first = srv.start(0).unwrap().encode().unwrap();
        let mut to_srv: Vec<Vec<u8>> = cli
            .receive(&first, 0)
            .unwrap()
            .send
            .iter()
            .map(|p| p.encode().unwrap())
            .collect();
        let mut to_cli = Vec::new();
        for m in to_srv.drain(..) {
            for p in srv.receive(&m, 1).unwrap().send {
                to_cli.push(p.encode().unwrap());
            }
        }
        let mut back = Vec::new();
        for m in to_cli {
            for p in cli.receive(&m, 2).unwrap().send {
                back.push(p.encode().unwrap());
            }
        }
        for m in back {
            srv.receive(&m, 3).unwrap();
        }
        assert_eq!(srv.state(), ServerState::Ready);
        // The server's index is the client's list: the client prefers ADPCM first, which the
        // server sees at index 0.
        assert_eq!(srv.client_formats(), cli.negotiated_formats());
        let (info, wave) = srv.send_sample(10, 0, &[5; 33]).unwrap();
        cli.receive(&info, 11).unwrap();
        let o = cli.receive(&wave, 11).unwrap();
        assert_eq!(samples(&o)[0].data, vec![5; 33]);
        let confirm = cli.confirm(0, 31).unwrap().encode().unwrap();
        let o = srv.receive(&confirm, 31).unwrap();
        assert_eq!(
            o.events,
            vec![ServerEvent::Confirmed {
                block_no: 0,
                timestamp: 30
            }]
        );
        assert_eq!(srv.unconfirmed(), 0);
    }

    const SEED: [u8; 32] = [0x5a; 32];

    fn udp_policy(version: u16, fragment_size: usize) -> ServerPolicy {
        let mut u = UdpServerPolicy::new(SEED);
        u.training_timeout_ms = Some(1000);
        u.training_retries = 1;
        u.fragment_size = fragment_size;
        ServerPolicy {
            version,
            udp: Some(u),
            ..offered()
        }
    }

    fn reply_with_port(version: u16, port: u16) -> Vec<u8> {
        SndPdu::Formats(Formats {
            flags: TSSNDCAPS_ALIVE,
            volume: 0,
            pitch: 0,
            dgram_port: port,
            last_block_confirmed: 0,
            version,
            formats: server_formats(),
        })
        .encode()
        .unwrap()
    }

    /// Up to the Training PDU: returns the server and the Training PDU it sent (over UDP or not).
    fn to_training(policy: ServerPolicy, version: u16, port: u16) -> (SndServer, ServerOutput) {
        let mut s = SndServer::new(policy).unwrap();
        s.start(0).unwrap();
        let mut o = s.receive(&reply_with_port(version, port), 1).unwrap();
        if s.state() == ServerState::AwaitQuality {
            let q = SndPdu::QualityMode(QualityMode::Dynamic).encode().unwrap();
            o = s.receive(&q, 2).unwrap();
        }
        (s, o)
    }

    fn ready_udp(version: u16) -> SndServer {
        let (mut s, o) = to_training(udp_policy(version, 10), version, 3389);
        let [SndPdu::Training(t)] = o.udp.as_slice() else {
            panic!("{o:?}")
        };
        s.receive_udp(&SndPdu::Training(t.confirm()).encode().unwrap(), 3)
            .unwrap();
        assert_eq!(s.state(), ServerState::ReadyUdp);
        s
    }

    #[test]
    pub fn server_over_udp() {
        // Arrow 7: a valid port and a policy that attempts UDP: the Training PDU goes to the
        // datagram port, nothing goes over the channel.
        let (mut s, o) = to_training(udp_policy(8, 10), 8, 3389);
        assert!(o.send.is_empty());
        let [SndPdu::Training(t)] = o.udp.as_slice() else {
            panic!("{o:?}")
        };
        assert_eq!(s.state(), ServerState::AwaitUdpTrainingConfirm);
        assert_eq!(s.client_udp_port(), 3389);
        // The confirm is taken from UDP only, and must echo the Training PDU; nothing flows yet.
        let confirm = SndPdu::Training(t.confirm()).encode().unwrap();
        assert_eq!(
            s.receive(&confirm, 3),
            Err(SndError::Unexpected("PDU out of sequence"))
        );
        assert_eq!(
            s.send_sample_udp(3, 0, &[1; 9]),
            Err(SndError::Unexpected("not ready to send data over UDP"))
        );
        let mut bad = t.confirm();
        bad.pack_size ^= 1;
        assert_eq!(
            s.receive_udp(&SndPdu::Training(bad).encode().unwrap(), 3),
            Err(SndError::Invalid("training confirm"))
        );
        assert_eq!(s.state(), ServerState::AwaitUdpTrainingConfirm);

        // Arrow 11 with a retry: after the timeout the same Training PDU goes again, then the
        // virtual channel takes over.
        assert!(s.poll(1001).udp.is_empty());
        let o = s.poll(1002);
        assert_eq!(o.udp, vec![SndPdu::Training(t.clone())]);
        assert!(o.events.is_empty());
        assert!(s.poll(2001).udp.is_empty());
        let o = s.poll(2002);
        assert_eq!(o.events, vec![ServerEvent::UdpFallback("training confirm")]);
        assert!(o.udp.is_empty());
        let [SndPdu::Training(_)] = o.send.as_slice() else {
            panic!("{o:?}")
        };
        assert_eq!(s.state(), ServerState::AwaitTrainingConfirm);
        // A confirm of the earlier attempt is a datagram out of sequence now.
        assert_eq!(
            s.receive_udp(&confirm, 2002),
            Err(SndError::Unexpected("datagram out of sequence"))
        );

        // Arrows 10 and 12: the confirm over UDP makes the Crypt Key PDU, over the channel.
        let (mut s, o) = to_training(udp_policy(8, 10), 8, 3389);
        let [SndPdu::Training(t)] = o.udp.as_slice() else {
            panic!()
        };
        let o = s
            .receive_udp(&SndPdu::Training(t.confirm()).encode().unwrap(), 5)
            .unwrap();
        assert_eq!(o.send, vec![SndPdu::CryptKey(CryptKey { seed: SEED })]);
        assert_eq!(o.events, vec![ServerEvent::UdpReady]);
        assert_eq!(s.state(), ServerState::ReadyUdp);
        // The channel path no longer carries data.
        assert_eq!(
            s.send_sample(6, 0, &[1; 9]),
            Err(SndError::Unexpected("not ready to send data"))
        );

        // Arrow 14: UDP Wave PDUs and a UDP Wave Last PDU, 10 octets at a time over a 33-octet
        // Audio FragData (8 of signature and 25 of audio), block numbers from 0 (255 + 1).
        let audio: Vec<u8> = (0..25).collect();
        let dgrams = s.send_sample_udp(0x1_0007, 1, &audio).unwrap();
        assert_eq!(dgrams.len(), 4);
        let mut asm = UdpWaveAssembler::new(16, 4096);
        let mut sample = None;
        for (i, d) in dgrams.iter().enumerate() {
            match SndPdu::decode(d).unwrap() {
                SndPdu::UdpWave(w) => {
                    assert_eq!((w.block_no, usize::from(w.frag_no)), (0, i));
                    assert_eq!(w.data.len(), 10);
                    asm.push_fragment(&w).unwrap();
                }
                SndPdu::UdpWaveLast(w) => {
                    assert_eq!(i, 3);
                    assert_eq!((w.total_size, w.timestamp, w.format_no), (33, 7, 1));
                    assert_eq!(w.data.len(), 3);
                    sample = Some(asm.push_last(&w).unwrap());
                }
                other => panic!("{other:?}"),
            }
        }
        let sample = sample.unwrap();
        assert_eq!(sample.data, audio);
        // The signature is the first 8 octets of SHA-1 over seed, block number, three zeros, audio.
        let mut m = SEED.to_vec();
        m.extend_from_slice(&[0, 0, 0, 0]);
        m.extend_from_slice(&audio);
        assert_eq!(sample.signature, rdpkit::security::sha1(&m)[..8]);
        assert_eq!(sample.signature, frag_signature(&SEED, 0, &audio));
        assert_eq!(s.unconfirmed(), 1);
        assert_eq!(s.next_block_no(), 1);
        // A sample that fits one fragment is a lone UDP Wave Last PDU.
        let one = s.send_sample_udp(8, 0, &[9; 2]).unwrap();
        assert_eq!(one.len(), 1);
        assert!(matches!(
            SndPdu::decode(&one[0]).unwrap(),
            SndPdu::UdpWaveLast(w) if w.block_no == 1 && w.total_size == 10 && w.data.len() == 10
        ));
        // Its signature is over the seed, its own block number (1) and its audio.
        let SndPdu::UdpWaveLast(l) = SndPdu::decode(&one[0]).unwrap() else {
            panic!()
        };
        let mut m = SEED.to_vec();
        m.extend_from_slice(&[1, 0, 0, 0, 9, 9]);
        assert_eq!(l.data[..8], rdpkit::security::sha1(&m)[..8]);
        assert_eq!(l.data[8..], [9, 9]);
        // Errors do not use a block number.
        assert_eq!(s.next_block_no(), 2);
        assert_eq!(
            s.send_sample_udp(8, 5, &[9; 2]),
            Err(SndError::NotAvailable("client format number"))
        );
        assert_eq!(
            s.send_sample_udp(8, 0, &[]),
            Err(SndError::Invalid("UDP sample or fragment size"))
        );
        assert_eq!(s.next_block_no(), 2);

        // Arrow 15: a Wave Confirm clears the block, from UDP or from the channel.
        let c = |b| {
            SndPdu::WaveConfirm(WaveConfirm {
                timestamp: 3,
                block_no: b,
            })
            .encode()
            .unwrap()
        };
        let o = s.receive_udp(&c(0), 9).unwrap();
        assert_eq!(
            o.events,
            vec![ServerEvent::Confirmed {
                block_no: 0,
                timestamp: 3
            }]
        );
        s.receive(&c(1), 9).unwrap();
        assert_eq!(s.unconfirmed(), 0);
        assert_eq!(
            s.receive_udp(&c(1), 9),
            Err(SndError::NotAvailable("sample awaiting confirm"))
        );
        // Arrow 16: a failure to send ends the protocol with a Close PDU.
        assert_eq!(s.close(), Ok(SndPdu::Close));
        assert_eq!(s.state(), ServerState::Terminated);
    }

    #[test]
    pub fn server_udp_is_attempted_only_for_a_valid_port_and_a_policy() {
        // Arrow 8: port 0 (version 2, so no Quality Mode either) is the channel.
        let (s, o) = to_training(udp_policy(2, 10), 2, 0);
        assert!(o.udp.is_empty());
        assert!(matches!(o.send.as_slice(), [SndPdu::Training(_)]));
        assert_eq!(s.state(), ServerState::AwaitTrainingConfirm);
        // Arrow 8: a port but a server that does not attempt UDP.
        let (s, o) = to_training(
            ServerPolicy {
                udp: None,
                ..udp_policy(2, 10)
            },
            2,
            3389,
        );
        assert!(o.udp.is_empty());
        assert!(matches!(o.send.as_slice(), [SndPdu::Training(_)]));
        assert_eq!(s.state(), ServerState::AwaitTrainingConfirm);
        // The Quality Mode PDU comes first for versions of 6 and up, then the UDP Training PDU.
        let mut s = SndServer::new(udp_policy(8, 10)).unwrap();
        s.start(0).unwrap();
        let o = s.receive(&reply_with_port(8, 3389), 1).unwrap();
        assert!(o.udp.is_empty() && o.send.is_empty());
        assert_eq!(s.state(), ServerState::AwaitQuality);
        // ... and the quality timer reaches the UDP Training PDU as well.
        let mut p = udp_policy(8, 10);
        p.quality_timeout_ms = Some(50);
        let mut s = SndServer::new(p).unwrap();
        s.start(0).unwrap();
        s.receive(&reply_with_port(8, 3389), 1).unwrap();
        let o = s.poll(51);
        assert!(matches!(o.udp.as_slice(), [SndPdu::Training(_)]));
        assert_eq!(s.state(), ServerState::AwaitUdpTrainingConfirm);
    }

    #[test]
    pub fn server_crypt_key_failure_falls_back_to_the_channel() {
        let mut s = ready_udp(8);
        // Arrow 13.
        let o = s.crypt_key_failed(10).unwrap();
        assert_eq!(o.events, vec![ServerEvent::UdpFallback("crypt key")]);
        assert!(matches!(o.send.as_slice(), [SndPdu::Training(_)]));
        assert_eq!(s.state(), ServerState::AwaitTrainingConfirm);
        // Not in flight any more, and not before the key either.
        assert!(s.crypt_key_failed(11).is_err());
        // After a sample was sent the key is long since delivered.
        let mut s = ready_udp(8);
        s.send_sample_udp(1, 0, &[1; 4]).unwrap();
        assert!(s.crypt_key_failed(11).is_err());
        assert_eq!(s.state(), ServerState::ReadyUdp);
    }

    #[test]
    pub fn server_udp_wave_needs_versions_of_five_and_bounds_fragments() {
        // Client version 2: no UDP Wave (3.3.5.2.1.4), and the Wave Encrypt PDU has no signature.
        let mut s = ready_udp(2);
        assert_eq!(
            s.send_sample_udp(1, 0, &[1; 20]),
            Err(SndError::NotAllowed(
                "UDP Wave needs versions of at least 5"
            ))
        );
        // One end below 5 is enough, whichever end it is.
        for (sv, cv) in [(8, 2), (2, 8)] {
            let (mut s, o) = to_training(udp_policy(sv, 10), cv, 3389);
            let [SndPdu::Training(t)] = o.udp.as_slice() else {
                panic!("{o:?}")
            };
            s.receive_udp(&SndPdu::Training(t.confirm()).encode().unwrap(), 3)
                .unwrap();
            assert_eq!(
                s.send_sample_udp(1, 0, &[1; 20]),
                Err(SndError::NotAllowed(
                    "UDP Wave needs versions of at least 5"
                ))
            );
        }
        // More than 0x8000 fragments, or a total over 16 bits, is refused.
        let mut p = udp_policy(8, 1);
        p.max_unconfirmed = 2;
        let (mut s, o) = to_training(p, 8, 3389);
        let [SndPdu::Training(t)] = o.udp.as_slice() else {
            panic!()
        };
        s.receive_udp(&SndPdu::Training(t.confirm()).encode().unwrap(), 3)
            .unwrap();
        assert_eq!(
            s.send_sample_udp(1, 0, &vec![0; 0x9000]),
            Err(SndError::LimitExceeded("UDP fragments"))
        );
        assert!(matches!(
            s.send_sample_udp(1, 0, &vec![0; 0x1_0000]),
            Err(SndError::Codec(_))
        ));
        assert_eq!(s.next_block_no(), 0);
        // max_unconfirmed bounds the samples in flight.
        s.send_sample_udp(1, 0, &[1; 4]).unwrap();
        s.send_sample_udp(1, 0, &[1; 4]).unwrap();
        assert_eq!(
            s.send_sample_udp(1, 0, &[1; 4]),
            Err(SndError::LimitExceeded("unconfirmed samples"))
        );
    }

    /// A stand-in cipher (not RC4): XOR with the block number, signature of the block number. It
    /// records what the server handed it.
    struct Xor {
        seen: Option<([u8; 32], u8)>,
        wrong_length: bool,
    }
    impl WaveCipher for Xor {
        fn seal(
            &mut self,
            seed: &[u8; 32],
            block_no: u8,
            audio: &[u8],
        ) -> Result<SealedWave, SndError> {
            self.seen = Some((*seed, block_no));
            let mut data: Vec<u8> = audio.iter().map(|b| b ^ block_no).collect();
            if self.wrong_length {
                data.pop();
            }
            Ok(SealedWave {
                data,
                signature: [block_no; 8],
            })
        }
    }

    #[test]
    pub fn server_wave_encrypt_goes_through_the_callers_cipher() {
        let mut s = ready_udp(8);
        let mut c = Xor {
            seen: None,
            wrong_length: false,
        };
        let d = s
            .send_sample_encrypted(0x42, 1, &[1, 2, 3, 4, 5], &mut c)
            .unwrap();
        assert_eq!(c.seen, Some((SEED, 0)));
        let SndPdu::WaveEncrypt(w) = SndPdu::decode(&d).unwrap() else {
            panic!()
        };
        assert_eq!((w.timestamp, w.format_no, w.block_no), (0x42, 1, 0));
        assert_eq!(w.signature, Some([0; 8]));
        assert_eq!(w.data, vec![1, 2, 3, 4, 5]);
        assert_eq!(s.unconfirmed(), 1);
        // The next block, and the data is the cipher's.
        let d = s
            .send_sample_encrypted(0x43, 0, &[1, 2, 3, 4, 5], &mut c)
            .unwrap();
        let SndPdu::WaveEncrypt(w) = SndPdu::decode(&d).unwrap() else {
            panic!()
        };
        assert_eq!((w.block_no, w.data), (1, vec![0, 3, 2, 5, 4]));
        // A cipher that changes the length is refused and no block number is used.
        c.wrong_length = true;
        assert_eq!(
            s.send_sample_encrypted(1, 0, &[1; 5], &mut c),
            Err(SndError::Invalid("encrypted data length"))
        );
        assert_eq!(s.next_block_no(), 2);
        // Before the key exchange there is nothing to encrypt with.
        let (mut early, _) = to_training(udp_policy(8, 10), 8, 3389);
        assert_eq!(
            early.send_sample_encrypted(1, 0, &[1; 5], &mut c),
            Err(SndError::Unexpected("not ready to send data over UDP"))
        );
        // Versions below 5: no signature on the wire.
        let mut s = ready_udp(2);
        c.wrong_length = false;
        let d = s.send_sample_encrypted(1, 0, &[7; 5], &mut c).unwrap();
        let SndPdu::WaveEncrypt(w) = SndPdu::decode_with(&d, false).unwrap() else {
            panic!()
        };
        assert_eq!(w.signature, None);
        assert_eq!(w.data.len(), 5);
    }
}
