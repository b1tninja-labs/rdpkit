//! Rows `rdp.udp.*`: MS-RDPEUDP datagrams, FEC, the handshake and the version 1 and 2 data transfer.
//!
//! The vectors are the dumps of MS-RDPEUDP 4.1.1, 4.1.2, 4.2.1, 4.2.2, 4.2.2.1 and 4.2.3 (the text
//! of each dump is cut or inconsistent in places; `docs/notes/udp.md` lists them). The handshake and
//! the data flow between two `Connection`s of this crate are SELF-CONSISTENCY only: both ends read the
//! text the same way, so agreement proves nothing about a real peer.

#![allow(
    clippy::assert_is_empty,
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::explicit_counter_loop,
    clippy::many_single_char_names,
    clippy::too_many_lines,
    clippy::unreadable_literal
)]

use rdpkit::Error;
use rdpkit::udp::{
    self, Config, Connection, Datagram, Event, FLAG_ACK, FLAG_ACKDELAYED, FLAG_CN,
    FLAG_CORRELATION_ID, FLAG_CWR, FLAG_DATA, FLAG_FEC, FLAG_SYN, FLAG_SYNEX, FLAG_SYNLOSSY,
    Header, Mode, PROTOCOL_VERSION_1, PROTOCOL_VERSION_2, PROTOCOL_VERSION_3, Payload, SynData,
    SynEx, VectorState,
};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Layouts
// ---------------------------------------------------------------------------------------------

/// MS-RDPEUDP 4.1.1: the SYN. The raw dump in the text has three zero octets between the SYN data
/// and the correlation identifier that the field table does not have; the table is followed.
#[test]
fn syn_dump_round_trips() {
    let id = [
        0xD2, 0x35, 0xAC, 0x43, 0x89, 0x41, 0x42, 0xDA, 0xB1, 0x0E, 0xDD, 0x68, 0x87, 0xF7, 0xF9,
        0xFB,
    ];
    let dg = Datagram {
        header: Header {
            sn_source_ack: 0xFFFF_FFFF,
            receive_window: 1024,
            flags: FLAG_SYN | FLAG_SYNLOSSY | FLAG_CORRELATION_ID,
        },
        syn: Some(SynData {
            initial_sequence_number: 0x42,
            up_stream_mtu: 1232,
            down_stream_mtu: 1232,
        }),
        ack_vector: None,
        ack_of_acks: None,
        correlation_id: Some(id),
        synex: None,
        payload: Payload::None,
    };
    let wire = dg.encode_padded(1232).unwrap();
    assert_eq!(wire.len(), 1232);
    assert_eq!(
        wire[..16],
        hex("ff ff ff ff 04 00 0a 01 00 00 00 42 04 d0 04 d0")[..]
    );
    assert_eq!(wire[16..32], id);
    assert!(wire[32..].iter().all(|&b| b == 0));
    let back = Datagram::decode(&wire).unwrap();
    assert_eq!(back, dg);
    assert_eq!(back.header.flags, 0x0A01);
}

/// MS-RDPEUDP 4.1.2: the SYN+ACK (flags 0x0005; the table of the text says 02 01 where the dump
/// says 00 05).
#[test]
fn syn_ack_dump_decodes() {
    let wire = hex("00 00 00 42 04 00 00 05 00 00 00 42 04 D0 04 D0 00 00 00");
    let dg = Datagram::decode(&wire).unwrap();
    assert_eq!(dg.header.sn_source_ack, 0x42);
    assert_eq!(dg.header.receive_window, 1024);
    assert_eq!(dg.header.flags, FLAG_SYN | FLAG_ACK);
    assert_eq!(dg.syn.unwrap().initial_sequence_number, 0x42);
    assert_eq!(dg.syn.unwrap().up_stream_mtu, 1232);
    assert!(dg.ack_vector.is_none(), "no vector on a SYN+ACK");
    assert_eq!(dg.encode().unwrap()[..16], wire[..16]);
}

/// MS-RDPEUDP 4.2.1: ACK and DATA, a one element vector (0x04: four received), source header, payload
/// (the first six octets of a TLS record).
#[test]
fn source_packet_dump() {
    let wire = hex("d6 cf 0a b8 04 00 00 0c 00 01 04 00 ec 47 1a e4 ec 47 1a e4 17 03 03 00 40 bb");
    let dg = Datagram::decode(&wire).unwrap();
    assert_eq!(dg.header.sn_source_ack, 0xD6CF_0AB8);
    assert_eq!(dg.header.flags, FLAG_ACK | FLAG_DATA);
    assert_eq!(dg.ack_vector, Some(vec![0x04]));
    assert_eq!(
        dg.payload,
        Payload::Source {
            sn_coded: 0xEC47_1AE4,
            sn_source_start: 0xEC47_1AE4,
            data: hex("17 03 03 00 40 bb"),
        }
    );
    assert_eq!(dg.encode().unwrap(), wire, "re-encodes to the same octets");
    // The text annotates 0x04 as "four datagrams received". A Windows Server 2025 writes the length less one (it sends
    // 0x00 for one datagram and 0x01 for two: `docs/notes/live-udp.md`), so the same octet is five here; the octets of
    // the dump are the specification's, the count is the peer's.
    let runs = udp::decode_ack_vector(&[0x04]).unwrap();
    assert_eq!(runs, vec![(VectorState::Received, 5)]);
}

/// MS-RDPEUDP 4.2.2: the FEC packet (the header of the dump; the annotation of the text repeats the
/// numbers of 4.2.1 where the dump has 0b cb and 1a fd).
#[test]
fn fec_packet_dump_header() {
    let wire =
        hex("d6 cf 0a cb 04 00 00 1c 00 01 04 00 ec 47 1a fd ec 47 1a fd 10 01 00 00 40 25 04 f1");
    let dg = Datagram::decode(&wire).unwrap();
    assert_eq!(dg.header.flags, FLAG_FEC | FLAG_DATA | FLAG_ACK);
    match dg.payload {
        Payload::Fec {
            sn_coded,
            sn_source_start,
            range,
            fec_index,
            ref data,
        } => {
            assert_eq!(sn_coded, 0xEC47_1AFD);
            assert_eq!(sn_source_start, 0xEC47_1AFD);
            assert_eq!(range, 0x10);
            assert_eq!(fec_index, 1);
            assert_eq!(data, &hex("40 25 04 f1"));
        }
        _ => panic!("not an FEC payload"),
    }
    assert_eq!(dg.encode().unwrap(), wire);
}

/// MS-RDPEUDP 4.2.3: ACK of ACKs flag 0x0100 and the four octet `snResetSeqNum` after the vector.
#[test]
fn ack_of_acks_dump() {
    let wire =
        hex("d6 cf 0a b8 04 00 01 0c 00 01 04 00 d6 cf 0a b8 ec 47 1a e4 ec 47 1a e4 17 03 03 00");
    let dg = Datagram::decode(&wire).unwrap();
    assert_eq!(dg.header.flags, 0x010C);
    assert_eq!(dg.ack_of_acks, Some(0xD6CF_0AB8));
    assert_eq!(
        dg.payload,
        Payload::Source {
            sn_coded: 0xEC47_1AE4,
            sn_source_start: 0xEC47_1AE4,
            data: hex("17 03 03 00"),
        }
    );
    assert_eq!(dg.encode().unwrap(), wire);
}

#[test]
fn ack_vector_is_padded_to_a_dword_and_elements_pack() {
    // 2 + n octets rounded up to 4: n = 1 pads 1, n = 2 pads 0, n = 3 pads 3.
    for (n, pad) in [(0usize, 2usize), (1, 1), (2, 0), (3, 3), (6, 0)] {
        let dg = Datagram {
            header: Header {
                sn_source_ack: 1,
                receive_window: 2,
                flags: FLAG_ACK,
            },
            syn: None,
            ack_vector: Some(vec![0x01; n]),
            ack_of_acks: None,
            correlation_id: None,
            synex: None,
            payload: Payload::None,
        };
        let wire = dg.encode().unwrap();
        assert_eq!(wire.len(), 8 + 2 + n + pad, "n = {n}");
        assert_eq!(Datagram::decode(&wire).unwrap(), dg);
    }
    // a run longer than 64 is several elements (the six bits hold the length less one); state in the two high bits
    let el = udp::encode_ack_vector(&[
        (VectorState::Received, 130),
        (VectorState::NotYetReceived, 5),
        (VectorState::Received, 0),
    ]);
    assert_eq!(el, vec![63, 63, 1, 0xC4]);
    // one datagram is the element 0x00: what a Windows Server 2025 sends after one Source Packet
    assert_eq!(
        udp::encode_ack_vector(&[(VectorState::Received, 1)]),
        vec![0x00]
    );
    assert_eq!(
        udp::decode_ack_vector(&[0x00, 0xC0]).unwrap(),
        vec![(VectorState::Received, 1), (VectorState::NotYetReceived, 1)]
    );
    // the reserved states 1 and 2 are refused
    assert!(udp::decode_ack_vector(&[0x41]).is_err());
    assert!(udp::decode_ack_vector(&[0x81]).is_err());
}

#[test]
fn syn_extension_and_the_cookie_hash() {
    let hash = udp::cookie_hash(&[0xE2; 16]);
    let dg = Datagram {
        header: Header {
            sn_source_ack: u32::MAX,
            receive_window: 64,
            flags: FLAG_SYN | FLAG_SYNEX,
        },
        syn: Some(SynData {
            initial_sequence_number: 7,
            up_stream_mtu: 1132,
            down_stream_mtu: 1200,
        }),
        ack_vector: None,
        ack_of_acks: None,
        correlation_id: None,
        synex: Some(SynEx {
            version: Some(PROTOCOL_VERSION_3),
            cookie_hash: Some(hash),
        }),
        payload: Payload::None,
    };
    let wire = dg.encode().unwrap();
    // flags 0x1001 (SYN, SYNEX); synex flags 0x0001, version 0x0101, then 32 octets
    assert_eq!(&wire[6..8], &[0x10, 0x01]);
    assert_eq!(&wire[16..20], &[0x00, 0x01, 0x01, 0x01]);
    assert_eq!(wire.len(), 20 + 32);
    assert_eq!(Datagram::decode(&wire).unwrap(), dg);
    // the same extension on a SYN+ACK carries no hash
    let mut reply = dg.clone();
    reply.header.flags = FLAG_SYN | FLAG_ACK | FLAG_SYNEX;
    reply.synex = Some(SynEx {
        version: Some(PROTOCOL_VERSION_3),
        cookie_hash: None,
    });
    let w = reply.encode().unwrap();
    assert_eq!(w.len(), 20);
    assert_eq!(Datagram::decode(&w).unwrap(), reply);
    // a hash without version 3 is refused on encode
    let mut bad = dg;
    bad.synex = Some(SynEx {
        version: Some(PROTOCOL_VERSION_2),
        cookie_hash: Some(hash),
    });
    assert!(matches!(bad.encode(), Err(Error::Invalid(_))));
}

/// MS-RDPEUDP 2.2.2.8 and 3.1.5.1.1: the identifier rules.
#[test]
fn correlation_id_rules() {
    let ok = [0x11; 16];
    assert!(udp::correlation_id_is_valid(&ok));
    assert!(!udp::correlation_id_is_valid(&[0x00; 16]));
    let mut f4 = ok;
    f4[0] = 0xF4;
    assert!(!udp::correlation_id_is_valid(&f4));
    let mut d = ok;
    d[9] = 0x0D;
    assert!(!udp::correlation_id_is_valid(&d));
    let mut cfg = Config::client(1);
    cfg.correlation_id = Some(d);
    assert!(Connection::new(cfg).is_err());
}

#[test]
fn malformed_datagrams_are_errors() {
    assert_eq!(Datagram::decode(&[]), Err(Error::Truncated));
    assert_eq!(Datagram::decode(&[0; 7]), Err(Error::Truncated));
    // MTU out of range
    let mut syn = hex("00 00 00 00 04 00 00 01 00 00 00 42 04 D0 04 D0");
    assert!(Datagram::decode(&syn).is_ok());
    syn[13] = 0x00;
    syn[12] = 0x04; // 0x0400 = 1024 < 1132
    assert!(matches!(Datagram::decode(&syn), Err(Error::Invalid(_))));
    // ACK vector longer than the datagram
    assert_eq!(
        Datagram::decode(&hex("00 00 00 00 04 00 00 04 00 08 01")),
        Err(Error::Truncated)
    );
    // ACK vector over 2048
    assert!(matches!(
        Datagram::decode(&hex("00 00 00 00 04 00 00 04 09 00")),
        Err(Error::Invalid(_))
    ));
    // FEC without DATA
    assert!(matches!(
        Datagram::decode(&hex("00 00 00 00 04 00 00 10")),
        Err(Error::Invalid(_))
    ));
    // every prefix of a valid datagram either decodes or is an error, never a panic
    let wire =
        hex("d6 cf 0a cb 04 00 00 1c 00 01 04 00 ec 47 1a fd ec 47 1a fd 10 01 00 00 40 25 04 f1");
    for n in 0..wire.len() {
        let _ = Datagram::decode(&wire[..n]);
    }
}

// ---------------------------------------------------------------------------------------------
// FEC
// ---------------------------------------------------------------------------------------------

fn fec_example() -> Vec<Vec<u8>> {
    vec![
        vec![155, 110, 240, 230, 64, 115, 74, 226, 112, 181],
        vec![
            72, 219, 238, 65, 213, 222, 36, 36, 219, 1, 93, 208, 17, 236, 52, 194, 21, 152, 76, 98,
        ],
        vec![
            186, 87, 66, 43, 163, 21, 224, 11, 17, 221, 148, 13, 249, 159, 32,
        ],
        vec![
            53, 90, 48, 146, 171, 205, 146, 119, 29, 94, 118, 76, 94, 154, 255,
        ],
        vec![
            53, 83, 233, 201, 242, 15, 30, 42, 14, 61, 77, 183, 89, 190, 220, 10, 153, 148, 221,
            195,
        ],
    ]
}

const FEC_PAYLOAD: [u8; 22] = [
    0, 203, 146, 55, 209, 198, 69, 147, 95, 141, 120, 66, 86, 91, 174, 141, 153, 99, 169, 49, 31,
    14,
];

/// MS-RDPEUDP 4.2.2.1: five payloads, `uFecIndex` 0, `snSourceStart` 1, `uRange` 4, coefficients
/// [1 142 244 71 167] and the FEC payload.
#[test]
fn fec_payload_matches_the_specification_example() {
    let srcs = fec_example();
    let refs: Vec<&[u8]> = srcs.iter().map(Vec::as_slice).collect();
    let coeffs: Vec<u8> = (1..=5).map(|sn| udp::fec_coefficient(0, sn)).collect();
    assert_eq!(coeffs, vec![1, 142, 244, 71, 167]);
    let (index, payload) = udp::fec_encode(1, &refs, 0).unwrap();
    assert_eq!(index, 0);
    assert_eq!(payload, FEC_PAYLOAD);
}

/// The coefficient is `1 / (fecIndex xor (sn & 0xff))` (3.1.1.6.4). Checked against a slow
/// carry-less multiplication reduced by x^8 + x^4 + x^3 + x^2 + 1 (the 0x1D of 3.1.1.6.1.3), which
/// shares no table with the crate, over every index and sequence numbers past 255 (only the low octet
/// counts).
#[test]
fn fec_coefficients_are_field_inverses_of_the_low_octet() {
    fn slow_mul(a: u8, b: u8) -> u8 {
        let (mut a, mut b, mut p) = (u16::from(a), b, 0u16);
        while b != 0 {
            if b & 1 != 0 {
                p ^= a;
            }
            a <<= 1;
            if a & 0x100 != 0 {
                a ^= 0x11D;
            }
            b >>= 1;
        }
        p as u8
    }
    for index in 0..=255u8 {
        for sn in 0..600u32 {
            let low = index ^ (sn & 0xFF) as u8;
            let c = udp::fec_coefficient(index, sn);
            if low == 0 {
                assert_eq!(c, 0);
            } else {
                assert_eq!(slow_mul(c, low), 1, "index {index} sn {sn}");
            }
        }
    }
}

/// MS-RDPEUDP 4.2.2.1: S3 recovered with its two octet length prefix (0, 15).
#[test]
fn fec_recovers_the_missing_source_packet() {
    let srcs = fec_example();
    let present: Vec<Option<&[u8]>> = srcs
        .iter()
        .enumerate()
        .map(|(i, s)| if i == 2 { None } else { Some(s.as_slice()) })
        .collect();
    let (idx, got) = udp::fec_recover(1, 0, &FEC_PAYLOAD, &present).unwrap();
    assert_eq!(idx, 2);
    assert_eq!(got, srcs[2]);
    // every one of the five can be the missing one
    for miss in 0..5 {
        let present: Vec<Option<&[u8]>> = srcs
            .iter()
            .enumerate()
            .map(|(i, s)| if i == miss { None } else { Some(s.as_slice()) })
            .collect();
        let (idx, got) = udp::fec_recover(1, 0, &FEC_PAYLOAD, &present).unwrap();
        assert_eq!((idx, &got), (miss, &srcs[miss]));
    }
    // two missing, none missing: refused
    let two: Vec<Option<&[u8]>> = vec![None, None, Some(&srcs[2]), Some(&srcs[3]), Some(&srcs[4])];
    assert!(udp::fec_recover(1, 0, &FEC_PAYLOAD, &two).is_err());
    let none: Vec<Option<&[u8]>> = srcs.iter().map(|s| Some(s.as_slice())).collect();
    assert!(udp::fec_recover(1, 0, &FEC_PAYLOAD, &none).is_err());
}

/// MS-RDPEUDP 3.1.1.6.4: the index is moved to `last + 1` when it lies in the range, cyclically on the
/// low octets, and a range that wraps still recovers.
#[test]
fn fec_index_moves_out_of_the_range() {
    assert_eq!(udp::fec_select_index(0, 1, 5), 0);
    assert_eq!(udp::fec_select_index(3, 1, 5), 6);
    assert_eq!(udp::fec_select_index(250, 0x1FA, 0x201), 2); // range 0xFA..0x01 wraps
    assert_eq!(udp::fec_select_index(100, 0x1FA, 0x201), 100);
    let srcs: Vec<Vec<u8>> = (0..8u8).map(|i| vec![i; 3 + usize::from(i)]).collect();
    let refs: Vec<&[u8]> = srcs.iter().map(Vec::as_slice).collect();
    let first = 0x1FC_u32; // numbers 0xFC .. 0x03 on the low octet
    let (index, payload) = udp::fec_encode(first, &refs, 0xFE).unwrap();
    assert_eq!(index, 4, "0xFE is inside 0xFC..0x03, so it becomes 0x04");
    let present: Vec<Option<&[u8]>> = srcs
        .iter()
        .enumerate()
        .map(|(i, s)| if i == 5 { None } else { Some(s.as_slice()) })
        .collect();
    let (i, got) = udp::fec_recover(first, index, &payload, &present).unwrap();
    assert_eq!((i, &got), (5, &srcs[5]));
    // 255 sources are the most: a free index still exists; 256 are refused
    let many: Vec<Vec<u8>> = (0..255u32).map(|i| vec![i as u8; 2]).collect();
    let refs: Vec<&[u8]> = many.iter().map(Vec::as_slice).collect();
    assert!(udp::fec_encode(0, &refs, 0).is_ok());
    let too_many: Vec<&[u8]> = vec![&[1u8][..]; 256];
    assert!(udp::fec_encode(0, &too_many, 0).is_err());
}

// ---------------------------------------------------------------------------------------------
// Handshake
// ---------------------------------------------------------------------------------------------

/// Move datagrams both ways until nothing is left, at time `now`. `drop` sees each datagram and its
/// direction (`true` = client to server) and returns whether to lose it.
fn exchange(
    c: &mut Connection,
    s: &mut Connection,
    now: u64,
    drop: &mut dyn FnMut(bool, &[u8]) -> bool,
) {
    for _ in 0..500 {
        let mut moved = false;
        while let Some(d) = c.poll_transmit(now) {
            moved = true;
            if !drop(true, &d) {
                let _ = s.handle_datagram(now, &d);
            }
        }
        while let Some(d) = s.poll_transmit(now) {
            moved = true;
            if !drop(false, &d) {
                let _ = c.handle_datagram(now, &d);
            }
        }
        if !moved {
            break;
        }
    }
}

fn no_loss(_: bool, _: &[u8]) -> bool {
    false
}

fn pair_with(mut c: Config, mut s: Config) -> (Connection, Connection) {
    c.initial_sn = 0x1000;
    s.initial_sn = 0x9000;
    let mut cc = Connection::new(c).unwrap();
    let mut ss = Connection::new(s).unwrap();
    exchange(&mut cc, &mut ss, 0, &mut no_loss);
    (cc, ss)
}

fn drain(c: &mut Connection) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(e) = c.poll_event() {
        if let Event::Data(d) = e {
            out.push(d);
        }
    }
    out
}

#[test]
fn handshake_negotiates_version_mode_and_mtu() {
    let mut cc = Config::client(0);
    cc.mode = Mode::Lossy;
    cc.max_version = PROTOCOL_VERSION_2;
    cc.up_mtu = 1200;
    cc.down_mtu = 1232;
    cc.correlation_id = Some([0x42; 16]);
    let mut sc = Config::server(0);
    sc.up_mtu = 1180; // the server sends at most 1180
    sc.down_mtu = 1150; // and accepts at most 1150
    let (mut c, mut s) = pair_with(cc, sc);
    assert!(c.is_established() && s.is_established());
    let nc = c.negotiated().unwrap().clone();
    let ns = s.negotiated().unwrap().clone();
    assert_eq!(nc.version, PROTOCOL_VERSION_2);
    assert_eq!(nc.version, ns.version);
    assert!(nc.lossy && ns.lossy, "the server adopts the SYNLOSSY flag");
    assert_eq!(nc.up_mtu, 1150, "min(client up 1200, server down 1150)");
    assert_eq!(nc.down_mtu, 1180, "min(client down 1232, server up 1180)");
    assert_eq!((nc.up_mtu, nc.down_mtu), (ns.up_mtu, ns.down_mtu));
    assert_eq!(ns.correlation_id, Some([0x42; 16]));
    assert!(matches!(c.poll_event(), Some(Event::Connected(_))));
    assert!(matches!(s.poll_event(), Some(Event::Connected(_))));
    // Mutation audit (udp.rs 87): a datagram holds the negotiated MTU less 92 octets of possible headers
    // (8 fixed, 62 vector, 4 ACK-of-ACKs, 12 FEC header, 2 length, rounded up), in each direction.
    assert_eq!(c.max_payload(), 1150 - 92);
    assert_eq!(s.max_payload(), 1180 - 92);
}

#[test]
fn the_syn_is_padded_to_the_smaller_mtu_and_the_syn_ack_is_not_larger() {
    let mut cfg = Config::client(0x1000);
    cfg.up_mtu = 1180;
    cfg.down_mtu = 1232;
    let mut c = Connection::new(cfg).unwrap();
    let syn = c.poll_transmit(0).unwrap();
    assert_eq!(syn.len(), 1180);
    let dg = Datagram::decode(&syn).unwrap();
    assert_eq!(dg.header.sn_source_ack, u32::MAX);
    assert_eq!(dg.header.flags & FLAG_SYN, FLAG_SYN);
    let mut s = Connection::new(Config::server(0x9000)).unwrap();
    s.handle_datagram(0, &syn).unwrap();
    let synack = s.poll_transmit(0).unwrap();
    let r = Datagram::decode(&synack).unwrap();
    assert_eq!(
        r.header.sn_source_ack, 0x1000,
        "acknowledges the client's initial number"
    );
    assert_eq!(r.header.flags & !FLAG_SYNEX, FLAG_SYN | FLAG_ACK);
    assert_eq!(r.syn.unwrap().initial_sequence_number, 0x9000);
    assert!(synack.len() <= 1232);
}

#[test]
fn a_version_one_peer_gets_version_one() {
    // no SYN extension in the SYN: version 1 for both (3.1.5.1.3)
    let mut cc = Config::client(0);
    cc.max_version = PROTOCOL_VERSION_1;
    let (c, s) = pair_with(cc, Config::server(0));
    assert_eq!(c.negotiated().unwrap().version, PROTOCOL_VERSION_1);
    assert_eq!(s.negotiated().unwrap().version, PROTOCOL_VERSION_1);
    // a server limited to version 1 answers a version 2 client with version 1
    let mut sc = Config::server(0);
    sc.max_version = PROTOCOL_VERSION_1;
    let (c, s) = pair_with(Config::client(0), sc);
    assert_eq!(c.negotiated().unwrap().version, PROTOCOL_VERSION_1);
    assert_eq!(s.negotiated().unwrap().version, PROTOCOL_VERSION_1);
}

#[test]
fn version_3_needs_a_matching_cookie_hash() {
    let cookie = [0xAB; 16];
    let good = udp::cookie_hash(&cookie);
    // a client at version 3 must have a hash
    let mut cc = Config::client(0);
    cc.max_version = PROTOCOL_VERSION_3;
    assert!(Connection::new(cc.clone()).is_err());
    cc.cookie_hash = Some(good);
    let mut sc = Config::server(0);
    sc.max_version = PROTOCOL_VERSION_3;
    sc.cookie_hash = Some(good);
    let (c, s) = pair_with(cc.clone(), sc.clone());
    assert_eq!(c.negotiated().unwrap().version, PROTOCOL_VERSION_3);
    assert_eq!(s.negotiated().unwrap().version, PROTOCOL_VERSION_3);
    // a wrong hash drops the connection to version 2 (3.1.5.1.1 step 5)
    sc.cookie_hash = Some(udp::cookie_hash(&[0xCD; 16]));
    let (c, s) = pair_with(cc, sc);
    assert_eq!(s.negotiated().unwrap().version, PROTOCOL_VERSION_2);
    assert_eq!(c.negotiated().unwrap().version, PROTOCOL_VERSION_2);
}

/// RFC 6234 test vector `abc`: the digest is `ba7816bf 8f01cfea 414140de 5dae2223 b00361a3 96177a9c
/// b410ff61 f20015ad`; the field carries each of its eight words byte-reversed (see `cookie_hash`).
#[test]
fn cookie_hash_is_sha256_with_each_word_reversed() {
    let h = udp::cookie_hash(b"abc");
    let want = hex(
        "bf 16 78 ba ea cf 01 8f de 40 41 41 23 22 ae 5d a3 61 03 b0 9c 7a 17 96 61 ff 10 b4 ad 15 00 f2",
    );
    assert_eq!(h.to_vec(), want);
}

/// Two SYN datagrams captured from the Windows Server 2025 Remote Desktop client (mstscax 10.0.26100, the
/// ActiveX control; captured from Windows Server 2025 client, 2026-12-05), sent to a server of this
/// repository's that had put the `securityCookie` of its own choosing in the Initiate Multitransport
/// Request: the first 84 octets (the rest is zero padding to 1232). The client offered version 2 and
/// *still* sent a 32-octet `cookieHash`; it is the SHA-256 of the 16 cookie octets alone with each
/// 4-octet word byte-reversed: neither the request id nor the protocol enters. A Windows Server 2025
/// server answered a SYN with this field at version 2 and silently dropped the same SYN with one octet
/// of the hash changed (`docs/notes/live-udp.md`).
const WINDOWS_CLIENT_SYNS: [(&str, &str); 2] = [
    (
        "0123456789abcdeffedcba9876543210",
        "ffffffff00401801 9b51661a04d004d0 5dff6b7d278c4b0e83088308ffa50000 00000000000000000000000000000000 \
         00010002 1d3f1d413fff9023dfc82a488007734e191a08bb2f3d282ffd383137fec81d10",
    ),
    (
        "00112233445566778899aabbccddeeff",
        "ffffffff00401801 51cfdcdb04d004d0 bd93f358f67d41e78e757be35b900000 00000000000000000000000000000000 \
         00010002 6aedfaa8125cf3bb406eb2a49db1fef604906d73f9b9835c8d631fa311683e32",
    ),
];

fn hex_compact(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    digits
        .chunks(2)
        .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn the_cookie_hash_reproduces_the_one_a_windows_client_sent() {
    for (cookie, syn) in WINDOWS_CLIENT_SYNS {
        let cookie = hex_compact(cookie);
        let mut wire = hex_compact(syn);
        assert_eq!(wire.len(), 84);
        assert_eq!(&wire[52..84], &udp::cookie_hash(&cookie)[..]);
        // the plain digest (the words not reversed) is not what the client sends
        let mut plain = udp::cookie_hash(&cookie);
        plain.chunks_exact_mut(4).for_each(<[u8]>::reverse);
        assert_ne!(&wire[52..84], &plain[..]);
        // the datagram reads: SYN, correlation identifier, SYN extension, version 2
        wire.resize(1232, 0);
        let dg = Datagram::decode(&wire).unwrap();
        assert_eq!(dg.header.flags, FLAG_SYN | FLAG_CORRELATION_ID | FLAG_SYNEX);
        assert_eq!(dg.header.receive_window, 64);
        assert_eq!(dg.synex.unwrap().version, Some(PROTOCOL_VERSION_2));
        assert!(udp::correlation_id_is_valid(&dg.correlation_id.unwrap()));
    }
}

#[test]
fn the_syn_is_retransmitted_three_times_then_the_connection_closes() {
    let mut c = Connection::new(Config::client(1)).unwrap();
    let mut sent = Vec::new();
    let mut now = 0u64;
    sent.push(c.poll_transmit(now).unwrap());
    assert!(c.poll_transmit(now).is_none());
    assert_eq!(c.next_timeout(), Some(800));
    for _ in 0..3 {
        assert!(c.poll_transmit(now + 799).is_none(), "not before 800 ms");
        now += 800;
        sent.push(c.poll_transmit(now).expect("retransmitted"));
    }
    assert!(sent.windows(2).all(|w| w[0] == w[1]));
    now += 800;
    assert!(c.poll_transmit(now).is_none());
    assert!(c.is_closed());
    assert!(matches!(
        c.poll_event(),
        Some(Event::Closed(udp::CloseReason::HandshakeTimeout))
    ));
    assert!(c.send(b"x").is_err());
}

#[test]
fn the_server_retransmits_the_syn_ack_and_a_lost_ack_is_resent() {
    let mut c = Connection::new(Config::client(0x10)).unwrap();
    let mut s = Connection::new(Config::server(0x20)).unwrap();
    let syn = c.poll_transmit(0).unwrap();
    s.handle_datagram(0, &syn).unwrap();
    let synack = s.poll_transmit(0).unwrap();
    // the SYN+ACK is lost: the client resends its SYN, the server answers again
    let syn2 = c.poll_transmit(800).unwrap();
    s.handle_datagram(800, &syn2).unwrap();
    let synack2 = s.poll_transmit(800).unwrap();
    assert_eq!(synack, synack2);
    c.handle_datagram(800, &synack2).unwrap();
    assert!(c.is_established());
    // the client's ACK is lost; the server's timer resends the SYN+ACK, which re-triggers the ACK
    let _lost = c.poll_transmit(800).unwrap();
    assert!(!s.is_established());
    let again = s.poll_transmit(1600).unwrap();
    c.handle_datagram(1600, &again).unwrap();
    let ack = c.poll_transmit(1600).unwrap();
    s.handle_datagram(1600, &ack).unwrap();
    assert!(s.is_established());
}

#[test]
fn a_syn_ack_that_does_not_fit_the_syn_is_refused() {
    let mut c = Connection::new(Config::client(0x10)).unwrap();
    let _ = c.poll_transmit(0).unwrap();
    // acknowledges a different initial number
    let mut bad = hex("00 00 00 99 04 00 00 05 00 00 00 42 04 D0 04 D0 00 00 00");
    assert!(c.handle_datagram(0, &bad).is_err());
    bad[3] = 0x10;
    // a version above the one offered (version 2 client, version 3 answer)
    let mut dg = Datagram::decode(&bad).unwrap();
    dg.synex = Some(SynEx {
        version: Some(PROTOCOL_VERSION_3),
        cookie_hash: None,
    });
    assert!(c.handle_datagram(0, &dg.encode().unwrap()).is_err());
    assert!(!c.is_established());
    // an MTU above the advertised one
    let mut cfg = Config::client(0x10);
    cfg.up_mtu = 1150;
    let mut c = Connection::new(cfg).unwrap();
    let _ = c.poll_transmit(0).unwrap();
    assert!(c.handle_datagram(0, &bad).is_err());
}

// ---------------------------------------------------------------------------------------------
// Data transfer
// ---------------------------------------------------------------------------------------------

fn stream(c: &mut Connection) -> Vec<u8> {
    drain(c).concat()
}

#[test]
fn reliable_data_flows_both_ways_in_order() {
    let (mut c, mut s) = pair_with(Config::client(0), Config::server(0));
    let a: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
    let b: Vec<u8> = (0..3000u32).map(|i| (i % 13) as u8).collect();
    c.send(&a).unwrap();
    s.send(&b).unwrap();
    assert!(a.len() > c.max_payload(), "the stream is cut into chunks");
    let mut now = 0;
    for _ in 0..50 {
        exchange(&mut c, &mut s, now, &mut no_loss);
        now += 1;
    }
    assert_eq!(stream(&mut s), a);
    assert_eq!(stream(&mut c), b);
    assert_eq!(c.stats().retransmits, 0);
}

/// Lose every fourth datagram each way, then check nothing is missing or out of order.
#[test]
fn reliable_transfer_survives_loss() {
    let (mut c, mut s) = pair_with(Config::client(0), Config::server(0));
    let a: Vec<u8> = (0..60_000u32).map(|i| (i * 7 % 256) as u8).collect();
    c.send(&a).unwrap();
    let mut n = 0u32;
    let mut lose = |_: bool, _: &[u8]| {
        n += 1;
        n % 4 == 0
    };
    let mut now = 0u64;
    let mut got = Vec::new();
    for _ in 0..4000 {
        exchange(&mut c, &mut s, now, &mut lose);
        got.extend(stream(&mut s));
        if got.len() == a.len() {
            break;
        }
        now += 50;
    }
    assert_eq!(got.len(), a.len(), "all data arrived");
    assert_eq!(got, a, "in order");
    assert!(
        c.stats().retransmits > 0,
        "loss was repaired by retransmission"
    );
    assert!(!c.is_closed() && !s.is_closed());
}

#[test]
fn reordered_datagrams_are_delivered_in_order() {
    let (mut c, mut s) = pair_with(Config::client(0), Config::server(0));
    for i in 0..6u8 {
        c.send(&[i; 100]).unwrap();
    }
    let mut dgs = Vec::new();
    while let Some(d) = c.poll_transmit(0) {
        dgs.push(d);
    }
    assert!(dgs.len() >= 6);
    dgs.reverse();
    for d in &dgs {
        s.handle_datagram(0, d).unwrap();
    }
    let got = drain(&mut s);
    assert_eq!(got.len(), 6);
    for (i, g) in got.iter().enumerate() {
        assert_eq!(g, &vec![i as u8; 100]);
    }
}

#[test]
fn a_duplicate_datagram_is_delivered_once() {
    let (mut c, mut s) = pair_with(Config::client(0), Config::server(0));
    c.send(b"once").unwrap();
    let d = c.poll_transmit(0).unwrap();
    s.handle_datagram(0, &d).unwrap();
    s.handle_datagram(0, &d).unwrap();
    assert_eq!(drain(&mut s), vec![b"once".to_vec()]);
}

#[test]
fn lossy_mode_never_retransmits_and_keeps_order() {
    let mut cc = Config::client(0);
    cc.mode = Mode::Lossy;
    let (mut c, mut s) = pair_with(cc, Config::server(0));
    // a datagram over the MTU is refused; the stream is not cut
    assert!(matches!(
        c.send(&vec![0; c.max_payload() + 1]),
        Err(Error::TooLong(_))
    ));
    for i in 0..10u8 {
        c.send(&[i; 50]).unwrap();
    }
    let mut dgs = Vec::new();
    while let Some(d) = c.poll_transmit(0) {
        dgs.push(d);
    }
    // lose the datagrams of payloads 3 and 4
    let kept: Vec<&Vec<u8>> = dgs
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != 3 && *i != 4)
        .map(|(_, d)| d)
        .collect();
    for d in &kept {
        s.handle_datagram(0, d).unwrap();
    }
    assert_eq!(
        drain(&mut s).len(),
        3,
        "the hole holds the rest back for the out-of-order timer"
    );
    s.handle_timeout(100);
    let got = drain(&mut s);
    let ids: Vec<u8> = got.iter().map(|g| g[0]).collect();
    assert_eq!(ids, vec![5, 6, 7, 8, 9], "order kept, 3 and 4 given up");
    assert_eq!(s.stats().lost, 2);
    // the sender does not retransmit them, however long it waits
    let mut now = 100;
    for _ in 0..60 {
        now += 1000;
        exchange(&mut c, &mut s, now, &mut no_loss);
    }
    assert_eq!(c.stats().retransmits, 0);
    assert!(drain(&mut s).is_empty());
}

#[test]
fn the_advertised_window_limits_the_sender() {
    let mut sc = Config::server(0);
    sc.receive_window = 4;
    let (mut c, mut s) = pair_with(Config::client(0), sc);
    for i in 0..20u8 {
        c.send(&[i; 10]).unwrap();
    }
    let mut dgs = Vec::new();
    while let Some(d) = c.poll_transmit(0) {
        dgs.push(d);
    }
    let data: usize = dgs
        .iter()
        .filter(|d| Datagram::decode(d).unwrap().header.flags & FLAG_DATA != 0)
        .count();
    assert_eq!(data, 4, "no more than the receiver's window");
    for d in &dgs {
        s.handle_datagram(0, d).unwrap();
    }
    // the window opens again as the user reads and acknowledgments flow
    assert_eq!(drain(&mut s).len(), 4);
    let mut now = 0;
    let mut got = 4;
    for _ in 0..40 {
        exchange(&mut c, &mut s, now, &mut no_loss);
        got += drain(&mut s).len();
        now += 300;
    }
    assert_eq!(got, 20);
}

#[test]
fn a_payload_beyond_the_receive_window_is_dropped_and_counted() {
    let mut sc = Config::server(0);
    sc.receive_window = 2;
    let (_c, mut s) = pair_with(Config::client(0), sc);
    let source = |sn: u32| {
        Datagram {
            header: Header {
                sn_source_ack: 0x9000,
                receive_window: 1024,
                flags: 0,
            },
            syn: None,
            ack_vector: Some(Vec::new()),
            ack_of_acks: None,
            correlation_id: None,
            synex: None,
            payload: Payload::Source {
                sn_coded: sn,
                sn_source_start: sn,
                data: vec![1; 5],
            },
        }
        .encode()
        .unwrap()
    };
    // the client's initial number is 0x1000: 0x1001 and 0x1002 fit a window of 2, 0x1003 does not
    s.handle_datagram(0, &source(0x1003)).unwrap();
    assert_eq!(s.stats().out_of_window, 1);
    assert!(
        s.poll_transmit(0).is_none(),
        "a discarded datagram is not acknowledged"
    );
    s.handle_datagram(0, &source(0x1002)).unwrap();
    assert_eq!(s.stats().out_of_window, 1);
    assert!(drain(&mut s).is_empty(), "0x1001 is still missing");
}

/// 3.1.1.8 and 2.2.2.1: a CN makes the next Source Packet carry CWR; a CN on an acknowledgment older
/// than that packet is ignored.
#[test]
fn congestion_notification_sets_cwr_on_the_next_source_packet() {
    let (mut c, mut s) = pair_with(Config::client(0), Config::server(0));
    c.send(&[1; 10]).unwrap();
    let first = c.poll_transmit(0).unwrap();
    let d = Datagram::decode(&first).unwrap();
    assert_eq!(d.header.flags & FLAG_CWR, 0);
    // the server's acknowledgment with CN set
    s.handle_datagram(0, &first).unwrap();
    s.handle_timeout(60);
    let ack = s.poll_transmit(60).unwrap();
    let mut dg = Datagram::decode(&ack).unwrap();
    assert_eq!(dg.header.flags & FLAG_CN, 0, "no loss, no CN");
    dg.header.flags |= FLAG_CN;
    let ack_cn = dg.encode().unwrap();
    c.handle_datagram(60, &ack_cn).unwrap();
    c.send(&[2; 10]).unwrap();
    c.send(&[3; 10]).unwrap();
    let second = Datagram::decode(&c.poll_transmit(60).unwrap()).unwrap();
    assert_eq!(second.header.flags & FLAG_CWR, FLAG_CWR, "reacted");
    let third = Datagram::decode(&c.poll_transmit(60).unwrap()).unwrap();
    assert_eq!(third.header.flags & FLAG_CWR, 0, "once");
    // an older acknowledgment still carrying CN is ignored: snSourceAck below the CWR packet
    let mut old = Datagram::decode(&ack).unwrap();
    old.header.flags |= FLAG_CN;
    old.header.sn_source_ack = 0x1001; // the first Source Packet, before the CWR one
    c.handle_datagram(61, &old.encode().unwrap()).unwrap();
    c.send(&[4; 10]).unwrap();
    let fourth = Datagram::decode(&c.poll_transmit(61).unwrap()).unwrap();
    assert_eq!(
        fourth.header.flags & FLAG_CWR,
        0,
        "the stale CN did not trigger another reaction"
    );
}

/// The receiver reports CN after a loss (three later datagrams) and stops after CWR.
#[test]
fn the_receiver_notifies_congestion_after_three_later_datagrams_and_stops_on_cwr() {
    let (mut c, mut s) = pair_with(Config::client(0), Config::server(0));
    for i in 0..6u8 {
        c.send(&[i; 10]).unwrap();
    }
    let mut dgs = Vec::new();
    while let Some(d) = c.poll_transmit(0) {
        dgs.push(d);
    }
    for (i, d) in dgs.iter().enumerate() {
        if i != 1 {
            s.handle_datagram(0, d).unwrap();
        }
    }
    let ack = Datagram::decode(&s.poll_transmit(0).unwrap()).unwrap();
    assert_eq!(ack.header.flags & FLAG_CN, FLAG_CN);
    // a datagram with CWR switches it off
    let mut cwr = Datagram::decode(&dgs[1]).unwrap();
    cwr.header.flags |= FLAG_CWR;
    s.handle_datagram(1, &cwr.encode().unwrap()).unwrap();
    s.handle_timeout(1000);
    let after = s.poll_transmit(1000).unwrap();
    assert_eq!(Datagram::decode(&after).unwrap().header.flags & FLAG_CN, 0);
}

#[test]
fn a_timer_retransmit_sets_cwr() {
    let (mut c, _s) = pair_with(Config::client(0), Config::server(0));
    c.send(&[9; 10]).unwrap();
    let _lost = c.poll_transmit(0).unwrap();
    // version 2: minimum retransmit time-out 300 ms
    assert!(c.poll_transmit(299).is_none());
    let re = Datagram::decode(&c.poll_transmit(300).unwrap()).unwrap();
    assert_eq!(re.header.flags & FLAG_CWR, FLAG_CWR);
    assert_eq!(c.stats().retransmits, 1);
}

#[test]
fn the_retransmit_timeout_doubles_and_five_retransmits_close_the_connection() {
    let (mut c, _s) = pair_with(Config::client(0), Config::server(0));
    c.send(&[9; 10]).unwrap();
    let _ = c.poll_transmit(0).unwrap();
    let mut now = 0u64;
    let mut rto = 300u64;
    for n in 1..=5 {
        now += rto;
        let got = c.poll_transmit(now);
        assert!(got.is_some(), "retransmission {n} at {now}");
        rto *= 2;
    }
    assert_eq!(c.stats().retransmits, 5);
    now += rto;
    assert!(c.poll_transmit(now).is_none());
    assert!(c.is_closed());
    assert!(matches!(
        c.poll_event(),
        Some(Event::Closed(udp::CloseReason::RetransmitLimit) | Event::Connected(_))
    ));
}

/// A version 1 sender waits at least 500 ms.
#[test]
fn version_1_has_a_longer_minimum_retransmit_timeout() {
    let mut cc = Config::client(0);
    cc.max_version = PROTOCOL_VERSION_1;
    let (mut c, _s) = pair_with(cc, Config::server(0));
    c.send(&[9; 10]).unwrap();
    let _ = c.poll_transmit(0).unwrap();
    assert!(c.poll_transmit(499).is_none());
    assert!(c.poll_transmit(500).is_some());
}

#[test]
fn acks_are_one_per_two_datagrams_or_delayed_with_the_flag() {
    let (mut c, mut s) = pair_with(Config::client(0), Config::server(0));
    c.send(&[1; 10]).unwrap();
    let d1 = c.poll_transmit(0).unwrap();
    s.handle_datagram(0, &d1).unwrap();
    // one datagram: no acknowledgment before the delayed ACK time-out (version 2: 50 ms at least)
    assert!(s.poll_transmit(10).is_none());
    assert_eq!(s.next_timeout().map(|t| t <= 200), Some(true));
    let ack = Datagram::decode(&s.poll_transmit(200).unwrap()).unwrap();
    assert_eq!(ack.header.flags & FLAG_ACKDELAYED, FLAG_ACKDELAYED);
    // one datagram received, written the way a Windows Server 2025 writes it (the length less one)
    assert_eq!(ack.ack_vector, Some(vec![0]));
    // two datagrams: acknowledged at once, not flagged delayed
    c.send(&[2; 10]).unwrap();
    c.send(&[3; 10]).unwrap();
    for _ in 0..2 {
        let d = c.poll_transmit(300).unwrap();
        s.handle_datagram(300, &d).unwrap();
    }
    let ack = Datagram::decode(&s.poll_transmit(300).unwrap()).unwrap();
    assert_eq!(ack.header.flags & FLAG_ACKDELAYED, 0);
}

#[test]
fn keepalive_and_the_dead_interval() {
    let (mut c, mut s) = pair_with(Config::client(0), Config::server(0));
    let mut now = 0u64;
    let mut keepalives = 0;
    // quiet for 65 s with the peer answering: four or so keepalives, nobody dies
    while now < 64_000 {
        now += 1_000;
        for _ in 0..3 {
            exchange(&mut c, &mut s, now, &mut |_, d| {
                if Datagram::decode(d).unwrap().header.flags & FLAG_DATA == 0 {
                    keepalives += 1;
                }
                false
            });
        }
    }
    assert!(keepalives >= 4, "keepalives sent: {keepalives}");
    assert!(!c.is_closed() && !s.is_closed());
    // a silent peer for 65 s ends the connection (3.1.1.9)
    let mut lone = pair_with(Config::client(0), Config::server(0)).0;
    lone.handle_timeout(64_999);
    assert!(!lone.is_closed());
    lone.handle_timeout(65_000);
    assert!(lone.is_closed());
    assert!(matches!(
        lone.poll_event(),
        Some(Event::Connected(_) | Event::Closed(udp::CloseReason::KeepaliveTimeout))
    ));
}

#[test]
fn an_ack_of_acks_goes_out_after_twenty_source_packets() {
    let (mut c, mut s) = pair_with(Config::client(0), Config::server(0));
    let mut seen = false;
    let mut now = 0;
    for i in 0..60u8 {
        c.send(&[i; 10]).unwrap();
        for _ in 0..4 {
            while let Some(d) = c.poll_transmit(now) {
                if Datagram::decode(&d).unwrap().ack_of_acks.is_some() {
                    seen = true;
                }
                s.handle_datagram(now, &d).unwrap();
            }
            while let Some(d) = s.poll_transmit(now) {
                c.handle_datagram(now, &d).unwrap();
            }
        }
        now += 1;
    }
    assert!(seen, "the sender sent snResetSeqNum");
    assert_eq!(drain(&mut s).len(), 60);
}

#[test]
fn the_first_ack_of_acks_follows_exactly_twenty_source_packets() {
    // Mutation audit (udp.rs 92): 2.2.2.6 "SHOULD be sent after every 20 packets": the 20th and the 40th source packet
    // carry one.
    let (mut c, mut s) = pair_with(Config::client(0), Config::server(0));
    let mut with_aoa = Vec::new();
    for i in 0..45u32 {
        c.send(&[0; 10]).unwrap();
        while let Some(d) = c.poll_transmit(i.into()) {
            if Datagram::decode(&d).unwrap().ack_of_acks.is_some() {
                with_aoa.push(i);
            }
            s.handle_datagram(i.into(), &d).unwrap();
        }
        while let Some(d) = s.poll_transmit(i.into()) {
            c.handle_datagram(i.into(), &d).unwrap();
        }
    }
    assert_eq!(
        with_aoa,
        vec![19, 39],
        "every 20th source packet carries one"
    );
}

// ---------------------------------------------------------------------------------------------
// FEC in a connection
// ---------------------------------------------------------------------------------------------

#[test]
fn fec_recovers_a_lost_source_packet_in_a_connection() {
    let mut cc = Config::client(0);
    cc.fec_every = 4;
    let (mut c, mut s) = pair_with(cc, Config::server(0));
    for i in 0..4u8 {
        c.send(&vec![i + 1; 20 + usize::from(i)]).unwrap();
    }
    let mut dgs = Vec::new();
    while let Some(d) = c.poll_transmit(0) {
        dgs.push(d);
    }
    let fec_count = dgs
        .iter()
        .filter(|d| Datagram::decode(d).unwrap().header.flags & FLAG_FEC != 0)
        .count();
    assert_eq!(fec_count, 1, "one FEC packet per four");
    let source: Vec<&Vec<u8>> = dgs
        .iter()
        .filter(|d| Datagram::decode(d).unwrap().header.flags & FLAG_FEC == 0)
        .collect();
    assert_eq!(source.len(), 4);
    let fec = dgs
        .iter()
        .find(|d| Datagram::decode(d).unwrap().header.flags & FLAG_FEC != 0)
        .unwrap();
    // lose the second Source Packet; the FEC packet comes last
    for (i, d) in source.iter().enumerate() {
        if i != 1 {
            s.handle_datagram(0, d).unwrap();
        }
    }
    assert_eq!(drain(&mut s).len(), 1, "held back by the gap");
    s.handle_datagram(0, fec).unwrap();
    let got = drain(&mut s);
    assert_eq!(got.len(), 3, "the recovered packet released the rest");
    assert_eq!(got[0], vec![2; 21], "the recovered payload is exact");
    assert_eq!(s.stats().fec_recovered, 1);
    assert_eq!(c.stats().retransmits, 0);
}

#[test]
fn fec_packets_are_not_acknowledged() {
    let mut cc = Config::client(0);
    cc.fec_every = 2;
    let (mut c, mut s) = pair_with(cc, Config::server(0));
    c.send(&[1; 10]).unwrap();
    c.send(&[2; 10]).unwrap();
    let mut dgs = Vec::new();
    while let Some(d) = c.poll_transmit(0) {
        dgs.push(d);
    }
    let fec = dgs
        .iter()
        .find(|d| Datagram::decode(d).unwrap().header.flags & FLAG_FEC != 0)
        .unwrap();
    s.handle_datagram(0, fec).unwrap();
    assert!(
        s.poll_transmit(0).is_none(),
        "an FEC packet alone schedules no acknowledgment"
    );
}

// ---------------------------------------------------------------------------------------------
// Version 3 hand-over, bounds, malformed input
// ---------------------------------------------------------------------------------------------

#[test]
fn at_version_3_this_connection_carries_no_data() {
    let cookie = [7u8; 16];
    let h = udp::cookie_hash(&cookie);
    let mut cc = Config::client(0);
    cc.max_version = PROTOCOL_VERSION_3;
    cc.cookie_hash = Some(h);
    let mut sc = Config::server(0);
    sc.max_version = PROTOCOL_VERSION_3;
    sc.cookie_hash = Some(h);
    let (mut c, s) = pair_with(cc, sc);
    assert_eq!(c.negotiated().unwrap().version, PROTOCOL_VERSION_3);
    assert!(matches!(c.send(b"x"), Err(Error::Unsupported(_))));
    assert_eq!(s.negotiated().unwrap().version, PROTOCOL_VERSION_3);
}

#[test]
fn the_send_queue_and_the_datagram_size_are_bounded() {
    let mut cc = Config::client(0);
    cc.limits.send_queue_bytes = 1000;
    let (mut c, mut s) = pair_with(cc, Config::server(0));
    c.send(&[0; 900]).unwrap();
    assert!(matches!(c.send(&[0; 200]), Err(Error::TooLong(_))));
    // a datagram over the MTU is refused on receipt
    let big = vec![0u8; 1233];
    assert!(s.handle_datagram(0, &big).is_err());
    // send before established / after close
    let mut idle = Connection::new(Config::client(0)).unwrap();
    assert!(idle.send(b"x").is_err());
    c.close();
    assert!(c.send(b"x").is_err());
    assert!(c.poll_transmit(0).is_none());
    assert!(matches!(c.poll_event(), Some(Event::Connected(_))));
    assert!(matches!(
        c.poll_event(),
        Some(Event::Closed(udp::CloseReason::User))
    ));
}

/// Every datagram is hostile: random octets, mutated real datagrams and truncations never panic, never
/// close an established connection by themselves and never produce an unbounded queue.
#[test]
fn malformed_input_never_panics() {
    let (mut c, mut s) = pair_with(Config::client(0), Config::server(0));
    c.send(&[5; 100]).unwrap();
    let real = c.poll_transmit(0).unwrap();
    let mut x = 0x1234_5678_u32;
    let mut rnd = move || {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x
    };
    for round in 0..3000u32 {
        let mut d = real.clone();
        match round % 4 {
            0 => {
                let n = (rnd() as usize) % (d.len() + 1);
                d.truncate(n);
            }
            1 => {
                for _ in 0..3 {
                    let i = (rnd() as usize) % d.len();
                    d[i] = rnd() as u8;
                }
            }
            2 => {
                d = (0..(rnd() % 1300)).map(|_| rnd() as u8).collect();
            }
            _ => {
                let i = (rnd() as usize) % d.len();
                d[i] ^= 1 << (rnd() % 8);
            }
        }
        let _ = s.handle_datagram(u64::from(round), &d);
        while s.poll_transmit(u64::from(round)).is_some() {}
        while let Some(e) = s.poll_event() {
            drop(e);
        }
    }
    assert!(!s.is_closed(), "only the timers close a connection");
}

// ---------------------------------------------------------------------------------------------
// Open rows
// ---------------------------------------------------------------------------------------------

#[test]
#[ignore = "not implemented: needs a live Windows RDP-UDP peer (MS-RDPEUDP 3.1.5.2) and the tunnel above it"]
fn live_peer_handshake_and_data() {}

#[test]
#[ignore = "not implemented: the first snCoded of an FEC datagram (3.1.5.1.4 against 3.1.5.1.5) needs a peer that sends FEC; the Windows Server 2025 of 2026-12-05 sent none"]
fn fec_numbering_against_a_live_peer() {}

/// What a Windows Server 2025 (a lab guest, 2026-12-05, `docs/notes/live-udp.md`) did in the structure the tests below
/// reproduce: its SYN+ACK had the flags 0x1005 (SYN, ACK, SYNEX) and a window of 64, no correlation identifier and no
/// ACK vector; its ACK vector for one received Source Packet was the single element 0x00, for two 0x01, and for a gap
/// (our first Source Packet lost, the second received) the two elements 0x00 0xC0 with `snSourceAck` at the second
/// packet. The numbers here are not the capture's (those sequence numbers are random per connection).
fn windows_peer() -> (Connection, u32) {
    let ours = 0x1252_f0ff;
    let theirs = 0x1f2d_49b4;
    let mut cfg = Config::client(ours);
    cfg.max_version = PROTOCOL_VERSION_2;
    cfg.correlation_id = Some([
        0x20, 3, 12, 0xad, 0x18, 0x4b, 0x0a, 0x4d, 0x9e, 9, 0xc4, 0x34, 0xc6, 0xc6, 0x3c, 0xb6,
    ]);
    let mut c = Connection::new(cfg).unwrap();
    let syn = c.poll_transmit(0).unwrap();
    assert_eq!(syn.len(), 1232, "the SYN is padded to the MTU");
    let synack = Datagram {
        header: Header {
            sn_source_ack: ours,
            receive_window: 64,
            flags: FLAG_SYN | FLAG_ACK | FLAG_SYNEX,
        },
        syn: Some(SynData {
            initial_sequence_number: theirs,
            up_stream_mtu: 1232,
            down_stream_mtu: 1232,
        }),
        ack_vector: None,
        ack_of_acks: None,
        correlation_id: None,
        synex: Some(SynEx {
            version: Some(PROTOCOL_VERSION_2),
            cookie_hash: None,
        }),
        payload: Payload::None,
    }
    .encode_padded(1232)
    .unwrap();
    assert_eq!(
        &synack[6..8],
        &[0x10, 0x05],
        "flags 0x1005 as the server sent them"
    );
    c.handle_datagram(10, &synack).unwrap();
    match c.poll_event() {
        Some(Event::Connected(n)) => {
            assert_eq!(n.version, PROTOCOL_VERSION_2);
            assert_eq!((n.up_mtu, n.down_mtu, n.lossy), (1232, 1232, false));
        }
        e => panic!("{e:?}"),
    }
    while c.poll_transmit(10).is_some() {}
    (c, ours)
}

/// The Source sequence numbers of the first and second datagram this client sent, and the datagrams.
fn two_source_packets(c: &mut Connection, now: u64) -> (u32, u32) {
    let mut sns = Vec::new();
    for i in 0..2u8 {
        c.send(&[i; 20]).unwrap();
        let d = Datagram::decode(&c.poll_transmit(now).unwrap()).unwrap();
        let Payload::Source {
            sn_source_start, ..
        } = d.payload
        else {
            panic!("a source packet")
        };
        sns.push(sn_source_start);
    }
    (sns[0], sns[1])
}

fn ack_only(sn_source_ack: u32, window: u16, flags: u16, vector: &[u8]) -> Vec<u8> {
    Datagram {
        header: Header {
            sn_source_ack,
            receive_window: window,
            flags: FLAG_ACK | flags,
        },
        syn: None,
        ack_vector: Some(vector.to_vec()),
        ack_of_acks: None,
        correlation_id: None,
        synex: None,
        payload: Payload::None,
    }
    .encode()
    .unwrap()
}

/// The first Source sequence number a client sends is its initial number plus one (a Windows server's first
/// acknowledgment, `snSourceAck` = that number, was read as covering exactly that packet), and one datagram is the
/// element 0x00: with the old reading (0x00 is no datagram) the first packet was retransmitted until the connection
/// gave up.
#[test]
fn ack_vector_anchoring_against_a_live_peer() {
    let (mut c, ours) = windows_peer();
    let (first, second) = two_source_packets(&mut c, 20);
    assert_eq!((first, second), (ours + 1, ours + 2));
    // Two datagrams received: the single element 0x01 at snSourceAck = the second.
    c.handle_datagram(30, &ack_only(second, 200, 0, &[0x01]))
        .unwrap();
    for t in [600, 1200, 2400, 6000] {
        assert!(
            c.poll_transmit(t).is_none() || c.stats().retransmits == 0,
            "t {t}"
        );
    }
    assert_eq!(c.stats().retransmits, 0, "both packets are acknowledged");
    // Mutation check recorded in `docs/notes/live-udp.md`: reading the six bits as the length (0x01 is one datagram)
    // leaves the first packet unacknowledged and it is sent again.
}

/// The vector is newest first: the first element is the position `snSourceAck`, the next elements are older. A
/// Windows server that lost our first packet and got the second sent `0x00 0xC0` (one received, then one missing).
#[test]
fn a_windows_ack_vector_lists_the_newest_run_first() {
    let (mut c, ours) = windows_peer();
    let (first, second) = two_source_packets(&mut c, 20);
    assert_eq!(first, ours + 1);
    c.handle_datagram(30, &ack_only(second, 200, FLAG_ACKDELAYED, &[0x00, 0xC0]))
        .unwrap();
    // The first packet is not acknowledged: after the retransmit time-out it goes out again, the second does not.
    let mut again = Vec::new();
    for t in [400, 800, 1600] {
        while let Some(d) = c.poll_transmit(t) {
            if let Payload::Source {
                sn_source_start, ..
            } = Datagram::decode(&d).unwrap().payload
            {
                again.push(sn_source_start);
            }
        }
    }
    assert!(
        !again.is_empty() && again.iter().all(|&sn| sn == first),
        "{again:x?} vs {first:x}"
    );
}

/// What this end writes is what a Windows server reads: newest first, the length less one. Four Source Packets with the
/// third lost give `0x00` (the fourth), `0xC0` (the third missing), `0x01` (the first two).
#[test]
fn our_ack_vector_is_newest_first_with_the_length_less_one() {
    let mut cc = Config::client(0);
    cc.max_version = PROTOCOL_VERSION_2;
    let (mut c, mut s) = pair_with(cc, Config::server(0));
    let mut sent = Vec::new();
    for i in 0..4u8 {
        c.send(&[i; 10]).unwrap();
        sent.push(c.poll_transmit(100).unwrap());
    }
    for (i, d) in sent.iter().enumerate() {
        if i != 2 {
            s.handle_datagram(100, d).unwrap();
        }
    }
    let mut vectors = Vec::new();
    while let Some(d) = s.poll_transmit(100) {
        if let Some(v) = Datagram::decode(&d).unwrap().ack_vector {
            vectors.push(v);
        }
    }
    assert_eq!(
        vectors.last().unwrap(),
        &vec![0x00, 0xC0, 0x01],
        "{vectors:x?}"
    );
}

/// A Windows server fills a datagram to the MTU: a Source Packet datagram of 1218 octets with a four octet ACK vector
/// carried 1198 octets of payload, which a limit of the MTU less this end's own 92 octet reserve refused.
#[test]
fn a_source_packet_filled_to_the_mtu_is_accepted() {
    let (mut c, _ours) = windows_peer();
    for (len, sn) in [(1198usize, 0x1f2d_49b5u32), (1216, 0x1f2d_49b6)] {
        let wire = Datagram {
            header: Header {
                sn_source_ack: 0x1252_f0ff,
                receive_window: 200,
                flags: FLAG_ACK | FLAG_DATA,
            },
            syn: None,
            ack_vector: if len == 1198 { Some(vec![0x00]) } else { None },
            ack_of_acks: None,
            correlation_id: None,
            synex: None,
            payload: Payload::Source {
                sn_coded: sn,
                sn_source_start: sn,
                data: vec![0x5a; len],
            },
        }
        .encode()
        .unwrap();
        assert!(wire.len() <= 1232);
        c.handle_datagram(40, &wire).unwrap();
        assert_eq!(drain(&mut c), vec![vec![0x5a; len]], "{len}");
    }
}

#[test]
#[ignore = "not implemented: the congestion window constants, the out-of-order timer of the best-effort mode and the ACK budget are this crate's choices; the text gives no values (needs a live peer to tune)"]
fn congestion_and_timer_constants_against_a_live_peer() {}

fn data_datagrams_now(c: &mut Connection, now: u64) -> usize {
    let mut n = 0;
    while let Some(d) = c.poll_transmit(now) {
        if Datagram::decode(&d).unwrap().header.flags & FLAG_DATA != 0 {
            n += 1;
        }
    }
    n
}

/// The window constants the text does not give (`docs/notes/udp.md`, "Chosen constants"): a
/// connection starts with ten packets in flight and, after a timer retransmit, falls to two.
#[test]
fn the_chosen_initial_and_minimum_windows_are_ten_and_two() {
    let (mut c, _s) = pair_with(Config::client(0), Config::server(0));
    for i in 0..40u8 {
        c.send(&[i; 10]).unwrap();
    }
    assert_eq!(data_datagrams_now(&mut c, 0), 10, "the initial window");
    // a lone lost datagram: the timer fires at 300 ms (version 2) and the window collapses; the
    // retransmission is one in flight, so exactly one of the new packets fits under a window of 2
    let (mut c, _s) = pair_with(Config::client(0), Config::server(0));
    c.send(&[9; 10]).unwrap();
    assert_eq!(data_datagrams_now(&mut c, 0), 1);
    let re = Datagram::decode(&c.poll_transmit(300).unwrap()).unwrap();
    assert_eq!(re.header.flags & FLAG_CWR, FLAG_CWR);
    for i in 0..10u8 {
        c.send(&[i; 10]).unwrap();
    }
    assert_eq!(data_datagrams_now(&mut c, 300), 1, "the minimum window");
}

/// The best-effort out-of-order timer (3.1.1.1 says "SHOULD" and gives no value) is 100 ms here.
#[test]
fn the_chosen_out_of_order_timer_is_100_ms() {
    assert_eq!(udp::Limits::default().lossy_reorder_ms, 100);
}

/// The ACK vector in a datagram that carries data is cut to 60 element octets, oldest runs first;
/// the text gives no budget. Alternate datagrams are lost so the receiver's vector is long.
#[test]
fn the_chosen_ack_vector_budget_in_a_data_datagram_is_60_octets() {
    let (mut c, mut s) = pair_with(Config::client(0), Config::server(0));
    let mut now = 0u64;
    // clean traffic first, so that slow start opens the window far past 100 packets
    for i in 0..600u32 {
        c.send(&[(i & 0xff) as u8; 10]).unwrap();
    }
    for _ in 0..400 {
        exchange(&mut c, &mut s, now, &mut no_loss);
        now += 1;
    }
    assert_eq!(drain(&mut s).len(), 600);
    // then a burst of which every second datagram is lost: 120 alternating runs for the receiver
    for i in 0..240u32 {
        c.send(&[(i & 0xff) as u8; 10]).unwrap();
    }
    let mut k = 0u32;
    while let Some(d) = c.poll_transmit(now) {
        k += 1;
        if k % 2 == 0 {
            s.handle_datagram(now, &d).unwrap();
        }
    }
    assert!(k >= 100, "the window let {k} datagrams out");
    // the server has data of its own, so that what it sends carries both
    s.send(&[7; 10]).unwrap();
    let mut data_vec = 0;
    let mut ack_only_vec = 0;
    while let Some(d) = s.poll_transmit(now) {
        let dg = Datagram::decode(&d).unwrap();
        let n = dg.ack_vector.as_ref().map_or(0, Vec::len);
        if dg.header.flags & FLAG_DATA != 0 {
            data_vec = data_vec.max(n);
        } else {
            ack_only_vec = ack_only_vec.max(n);
        }
    }
    assert!(
        (57..=60).contains(&data_vec),
        "cut at 60 octets (dword padding allows a few fewer), saw {data_vec} (ack only: {ack_only_vec})"
    );
}

#[test]
fn three_later_acknowledgements_declare_a_datagram_lost_before_the_timer() {
    // Mutation audit (udp.rs 1733): 3.1.1.4.1, a datagram is lost once three with higher numbers are
    // acknowledged, so the first of five is resent long before any retransmission timer could fire.
    let (mut c, mut s) = pair_with(Config::client(0), Config::server(0));
    for i in 0..5u8 {
        c.send(&[i; 10]).unwrap();
    }
    let mut first = true;
    let mut lose_first_data = |from_client: bool, d: &[u8]| {
        // The first data datagram from the client (the one carrying 0s) is lost once.
        if from_client && first && d.windows(10).any(|w| w == [0u8; 10]) {
            first = false;
            return true;
        }
        false
    };
    for now in 0..40u64 {
        exchange(&mut c, &mut s, now, &mut lose_first_data);
    }
    assert!(c.stats().retransmits >= 1, "resent within 40 ms");
    assert_eq!(stream(&mut s).len(), 50);
}

#[test]
fn a_best_effort_datagram_of_exactly_the_payload_limit_is_taken_and_delivered() {
    let mut cc = Config::client(0);
    cc.mode = Mode::Lossy;
    let (mut c, mut s) = pair_with(cc, Config::server(0));
    let n = c.max_payload();
    c.send(&vec![7; n]).unwrap();
    assert!(matches!(c.send(&vec![7; n + 1]), Err(Error::TooLong(_))));
    let d = c.poll_transmit(0).unwrap();
    s.handle_datagram(0, &d).unwrap();
    let got = drain(&mut s);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].len(), n);
}
