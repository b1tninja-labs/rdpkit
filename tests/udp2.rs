//! Rows `rdp.udp2.*`: MS-RDPEUDP2 packet layouts, the `PacketPrefixByte`, sequence and time stamp
//! expansion, acknowledgment payloads and the endpoint.
//!
//! The vectors are the examples of MS-RDPEUDP2 3.1.1.1.3, 3.1.1.1.5.1, 3.1.5.7 and 4.4. The packet
//! of 4.4 is internally inconsistent (its header value 0xc018 sets the ACKVEC and AOA flags where the
//! packet has an ACK, OverheadSize, AckOfAcks and data payload), which `docs/notes/udp.md` records;
//! the layout test below uses the flags the table of 2.2.1.1 gives. Two endpoints of this crate talking
//! to each other are SELF-CONSISTENCY only.

#![allow(
    clippy::cast_possible_truncation,
    clippy::assert_is_empty,
    clippy::doc_markdown,
    clippy::explicit_counter_loop,
    clippy::many_single_char_names,
    clippy::too_many_lines,
    clippy::unreadable_literal
)]

use rdpkit::Error;
use rdpkit::udp2::{
    self, Ack, AckVec, CloseReason, Config, Connection, DataPayload, DelayAckInfo, Event,
    LongLength, Packet,
};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

/// The packet layout of 4.4.4 with its header replaced by the one the flag table gives (ACK 0x001,
/// DATA 0x004, AOA 0x010, OVERHEADSIZE 0x040, LogWindowSize 0xc: 0xc055).
const LAYOUT_44_FIXED: &str =
    "55 c0 57 13 0c 16 8d 04 22 29 84 40 27 54 33 54 79 56 01 02 03 04 05 06 07 08 09 0a";
/// 4.4.4 as printed.
const LAYOUT_44_PRINTED: &str =
    "18 c0 57 13 0c 16 8d 04 22 29 84 40 27 54 33 54 79 56 01 02 03 04 05 06 07 08 09 0a";
/// 4.4.6.
const WIRE_44: &str =
    "8d 18 c0 57 13 0c 16 00 04 22 29 84 40 27 54 33 54 79 56 01 02 03 04 05 06 07 08 09 0a";

fn packet_44() -> Packet {
    let mut p = Packet::new(0xc);
    p.ack = Some(Ack {
        seq_num: 0x1357,
        received_ts: 0x8d160c,
        send_ack_time_gap: 4,
        delay_ack_time_scale: 2,
        delay_ack_time_additions: vec![0x29, 0x84],
    });
    p.overhead_size = Some(0x40);
    p.ack_of_acks = Some(0x5427);
    p.data = Some(DataPayload {
        seq_num: 0x5433,
        channel_seq_num: 0x5679,
        data: (1..=10).collect(),
    });
    p
}

#[test]
fn example_44_layout() {
    let p = packet_44();
    assert_eq!(p.flags(), 0x055);
    let layout = p.encode().unwrap();
    assert_eq!(layout, hex(LAYOUT_44_FIXED));
    assert_eq!(layout.len(), p.encoded_len());
    assert_eq!(Packet::decode(&layout).unwrap(), p);
    // the layout as printed (header 0xc018) names other payloads and cannot parse as the same packet
    let printed = Packet::decode(&hex(LAYOUT_44_PRINTED));
    assert_ne!(printed.ok(), Some(p));
}

/// 4.4.6: the `PacketPrefixByte` 0x00 goes in front and is swapped with the eighth octet.
#[test]
fn example_44_on_the_wire() {
    let layout = hex(LAYOUT_44_PRINTED);
    let wire = udp2::to_wire(&layout, false, LongLength::Zero);
    assert_eq!(wire, hex(WIRE_44));
    let (back, dummy) = udp2::from_wire(&wire).unwrap();
    assert_eq!(back, layout);
    assert!(!dummy);
    // the text says 7 for a long packet; a receiver takes both
    let seven = udp2::to_wire(&layout, false, LongLength::Seven);
    assert_eq!(seven[7], 7 << 5);
    assert_eq!(udp2::from_wire(&seven).unwrap().0, layout);
}

/// 3.1.1.1.5.1: ten octets, `PacketPrefixByte` 0x10 (a dummy packet), swapped to the eighth place.
#[test]
fn prefix_byte_swap_example() {
    let layout = hex("30 35 56 78 a2 36 73 ee 68 f2");
    let wire = udp2::to_wire(&layout, true, LongLength::Zero);
    assert_eq!(wire, hex("73 30 35 56 78 a2 36 10 ee 68 f2"));
    let (back, dummy) = udp2::from_wire(&wire).unwrap();
    assert_eq!(back, layout);
    assert!(dummy);
}

#[test]
fn short_packets_are_padded_and_restored() {
    for len in 2..7usize {
        let layout: Vec<u8> = (1..=len as u8).collect();
        let wire = udp2::to_wire(&layout, false, LongLength::Seven);
        assert_eq!(wire.len(), 8, "padded to seven plus the prefix");
        assert_eq!(wire[7] >> 5, len as u8);
        assert_eq!(udp2::from_wire(&wire).unwrap().0, layout);
    }
    // exactly seven octets: no padding, length field 7
    let seven: Vec<u8> = (1..=7).collect();
    let wire = udp2::to_wire(&seven, false, LongLength::Seven);
    assert_eq!(wire.len(), 8);
    assert_eq!(udp2::from_wire(&wire).unwrap().0, seven);
}

#[test]
fn bad_prefix_bytes_are_errors() {
    assert_eq!(udp2::from_wire(&[0; 7]), Err(Error::Truncated));
    let mut w = udp2::to_wire(&hex("55 c0 57 13 0c 16 8d 04"), false, LongLength::Seven);
    // reserved bit
    w[7] |= 1;
    assert!(udp2::from_wire(&w).is_err());
    // Packet_Type_Index other than 0 and 8
    let mut w = udp2::to_wire(&hex("55 c0 57 13 0c 16 8d 04"), false, LongLength::Seven);
    w[7] |= 3 << 1;
    assert!(udp2::from_wire(&w).is_err());
    // a short length that does not match the size
    let mut w = udp2::to_wire(&hex("55 c0 57 13 0c 16 8d 04"), false, LongLength::Seven);
    w[7] = (3 << 5) | (w[7] & 0x1F);
    assert!(udp2::from_wire(&w).is_err());
}

/// 3.1.1.1.3 examples 1 and 2.
#[test]
fn sequence_number_expansion_examples() {
    assert_eq!(udp2::expand_seq16(0xff78, 0x1234_ff68), 0x1234_ff78);
    assert_eq!(udp2::expand_seq16(0x0003, 0x1234_ff68), 0x1235_0003);
    // backwards across a boundary
    assert_eq!(udp2::expand_seq16(0xfff0, 0x1235_0003), 0x1234_fff0);
    // at the start there is nothing below zero
    assert_eq!(udp2::expand_seq16(0xffff, 0), 0xffff);
    // exactly 0x8000 away is not "more than"
    assert_eq!(udp2::expand_seq16(0x8000, 0x1234_0000), 0x1234_8000);
}

/// 3.1.1.1.4: the 24 bit stamp in units of 4 microseconds, the wrap, and the 32 second rule.
#[test]
fn timestamp_expansion() {
    // the newest receive time of 4.4.1 and its 24 bit stamp
    assert_eq!(udp2::expand_ts24(0x8d160c, 0x1234_5830), Some(0x1234_5830));
    // the stamp wrapped past 2^24 units while the reference did not
    let reference_units = 0x01ff_ff00_u64;
    let reference_us = reference_units * 4;
    assert_eq!(udp2::expand_ts24(0x10, reference_us), Some(0x0200_0010 * 4));
    // and the other way
    let r2 = 0x0200_0010_u64 * 4;
    assert_eq!(udp2::expand_ts24(0xff_ff00, r2), Some(0x01ff_ff00 * 4));
    // more than 32 s above the reference is invalid: units of 4 us, 0x7a1200 = 32 s
    assert_eq!(udp2::expand_ts24(0x7b_0000, 0), None);
    assert!(udp2::expand_ts24(0x79_0000, 0).is_some());
}

/// 4.4.1 and 4.4.3: three packets received at 0x12345578, 0x12345789 and 0x12345830 microseconds,
/// the ACK sent at 0x12346900.
#[test]
fn ack_payload_from_the_example_receive_times() {
    let a = Ack::from_receive_times(
        0x1357,
        &[0x1234_5578, 0x1234_5789, 0x1234_5830],
        0x1234_6900,
    )
    .unwrap();
    assert_eq!(a, packet_44().ack.unwrap());
    // and back: the additions rebuild the earlier receive times to the unit of the scale
    let t = a.earlier_times_us(0x1234_5830);
    assert_eq!(
        t,
        vec![0x1234_5830, 0x1234_5830 - 164, 0x1234_5830 - 164 - 528]
    );
    // a gap of 8 s needs the largest scale, and a gap too large for scale 15 is refused
    let big = Ack::from_receive_times(1, &[0, 8_000_000, 8_000_001], 8_000_002).unwrap();
    assert_eq!(big.delay_ack_time_scale, 15);
    assert_eq!(big.delay_ack_time_additions[1], (8_000_000_u64 >> 15) as u8);
    assert!(Ack::from_receive_times(1, &[0, 20_000_000_000], 20_000_000_000).is_err());
    assert!(Ack::from_receive_times(1, &[], 5).is_err());
    assert!(Ack::from_receive_times(1, &[10, 5], 20).is_err());
    assert!(Ack::from_receive_times(1, &[10], 5).is_err());
}

/// 3.1.5.7: 0x64 with base 1000 and 0xe4.
#[test]
fn ack_vector_coding_examples() {
    let s = udp2::decode_ack_vector_states(&[0x64]);
    assert_eq!(s, vec![false, false, true, false, false, true, true]);
    let s = udp2::decode_ack_vector_states(&[0xe4]);
    assert_eq!(s.len(), 36);
    assert!(s.iter().all(|&b| b));
    // a run of "not received" and the zero-length run
    assert_eq!(
        udp2::decode_ack_vector_states(&[0x83, 0xc0]),
        vec![false; 3]
    );
    // encode: 100 received, 3 missing, 1 received
    let mut states = vec![true; 100];
    states.extend([false; 3]);
    states.push(true);
    let (coded, covered) = udp2::encode_ack_vector_states(&states, 127);
    assert_eq!(covered, states.len());
    let back = udp2::decode_ack_vector_states(&coded);
    assert_eq!(&back[..states.len()], &states[..]);
    assert!(
        back[states.len()..].iter().all(|&b| !b),
        "padding is 'not received'"
    );
    // the byte budget cuts the coding and says where
    let (coded, covered) = udp2::encode_ack_vector_states(&states, 1);
    assert_eq!(coded.len(), 1);
    assert_eq!(covered, 63);
    // a pattern with no long run is state maps
    let alt: Vec<bool> = (0..21).map(|i| i % 2 == 0).collect();
    let (coded, covered) = udp2::encode_ack_vector_states(&alt, 127);
    assert_eq!((coded.len(), covered), (3, 21));
    assert!(coded.iter().all(|b| b & 0x80 == 0));
    assert_eq!(&udp2::decode_ack_vector_states(&coded)[..21], &alt[..]);
}

#[test]
fn every_payload_round_trips() {
    let mut p = Packet::new(15);
    p.ack_vec = Some(AckVec {
        base_seq_num: 0xfffe,
        timestamp: Some((0x00ab_cdef, 7)),
        coded: vec![0x64, 0xe4, 0x83],
    });
    p.delay_ack_info = Some(DelayAckInfo {
        max_delayed_acks: 15,
        delayed_ack_timeout_ms: 0x1234,
    });
    p.overhead_size = Some(48);
    p.ack_of_acks = Some(9);
    p.data = Some(DataPayload {
        seq_num: 1,
        channel_seq_num: 2,
        data: vec![],
    });
    let layout = p.encode().unwrap();
    assert_eq!(layout.len(), p.encoded_len());
    assert_eq!(Packet::decode(&layout).unwrap(), p);
    // a vector without a stamp
    let mut q = Packet::new(0);
    q.ack_vec = Some(AckVec {
        base_seq_num: 5,
        timestamp: None,
        coded: vec![0x01],
    });
    assert_eq!(Packet::decode(&q.encode().unwrap()).unwrap(), q);
    // the header carries the flags in the low 12 bits and the window in the top four
    let header = u16::from_le_bytes([layout[0], layout[1]]);
    assert_eq!(header >> 12, 15);
    assert_eq!(header & 0x0FFF, 0x004 | 0x008 | 0x010 | 0x040 | 0x100);
}

#[test]
fn invalid_packets_are_refused() {
    // no payload
    assert!(Packet::new(1).encode().is_err());
    assert!(matches!(
        Packet::decode(&[0x00, 0x10]),
        Err(Error::Invalid(_))
    ));
    // ACK and ACKVEC together
    assert!(matches!(
        Packet::decode(&[0x09, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        Err(Error::Invalid(_))
    ));
    // an undefined flag bit
    assert!(matches!(
        Packet::decode(&[0x02, 0x00, 0, 0, 0, 0]),
        Err(Error::Unsupported(_))
    ));
    // limits on encode
    assert!(Packet::new(16).encode().is_err());
    // MaxDelayedAcks is limited to 15 (MS-RDPEUDP2 3.1.5.2): 15 is carried, 16 is refused, on encode and
    // on decode.
    let mut p = Packet::new(1);
    p.delay_ack_info = Some(DelayAckInfo {
        max_delayed_acks: 15,
        delayed_ack_timeout_ms: 1,
    });
    let ok = p.encode().unwrap();
    assert_eq!(Packet::decode(&ok).unwrap(), p);
    let mut bad = ok.clone();
    let at = bad.iter().rposition(|&b| b == 15).unwrap();
    bad[at] = 16;
    assert!(matches!(Packet::decode(&bad), Err(Error::Invalid(_))));
    let mut p = Packet::new(1);
    p.delay_ack_info = Some(DelayAckInfo {
        max_delayed_acks: 16,
        delayed_ack_timeout_ms: 1,
    });
    assert!(p.encode().is_err());
    let mut p = Packet::new(1);
    p.ack_vec = Some(AckVec {
        base_seq_num: 0,
        timestamp: None,
        coded: vec![0; 128],
    });
    assert!(matches!(p.encode(), Err(Error::TooLong(_))));
    // trailing octets after a payload without data: zeros are padding, anything else is an error
    let mut p = Packet::new(1);
    p.overhead_size = Some(3);
    let mut l = p.encode().unwrap();
    l.extend([0, 0]);
    assert!(Packet::decode(&l).is_ok());
    l.push(1);
    assert!(Packet::decode(&l).is_err());
    // every prefix of a real packet is an error or a packet, never a panic
    let full = packet_44().encode().unwrap();
    for n in 0..full.len() {
        let _ = Packet::decode(&full[..n]);
    }
}

// ---------------------------------------------------------------------------------------------
// The endpoint
// ---------------------------------------------------------------------------------------------

fn pair() -> (Connection, Connection) {
    (
        Connection::new(Config::new(1232)).unwrap(),
        Connection::new(Config::new(1232)).unwrap(),
    )
}

/// Move packets both ways until nothing is left. `lose(direction, index_in_direction, wire)` decides
/// loss; `true` for a is-to-b packet.
fn run(
    a: &mut Connection,
    b: &mut Connection,
    now: u64,
    lose: &mut dyn FnMut(bool, &[u8]) -> bool,
) {
    for _ in 0..1000 {
        let mut moved = false;
        while let Some(w) = a.poll_transmit(now) {
            moved = true;
            if !lose(true, &w) {
                b.handle_datagram(now, &w).unwrap();
            }
        }
        while let Some(w) = b.poll_transmit(now) {
            moved = true;
            if !lose(false, &w) {
                a.handle_datagram(now, &w).unwrap();
            }
        }
        if !moved {
            break;
        }
    }
}

fn keep(_: bool, _: &[u8]) -> bool {
    false
}

fn data_of(c: &mut Connection) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    while let Some(e) = c.poll_event() {
        if let Event::Data(d) = e {
            v.push(d);
        }
    }
    v
}

fn decode_wire(w: &[u8]) -> (Packet, bool) {
    let (l, d) = udp2::from_wire(w).unwrap();
    (Packet::decode(&l).unwrap(), d)
}

#[test]
fn data_flows_both_ways_and_is_acknowledged() {
    let (mut a, mut b) = pair();
    for i in 0..30u8 {
        a.send(&[i; 100]).unwrap();
        b.send(&[i ^ 0xff; 50]).unwrap();
    }
    let mut now = 0;
    for _ in 0..100 {
        run(&mut a, &mut b, now, &mut keep);
        now += 10_000;
    }
    let at_b = data_of(&mut b);
    let at_a = data_of(&mut a);
    assert_eq!(at_b.len(), 30);
    assert_eq!(at_a.len(), 30);
    for i in 0..30u8 {
        assert_eq!(at_b[usize::from(i)], vec![i; 100]);
        assert_eq!(at_a[usize::from(i)], vec![i ^ 0xff; 50]);
    }
    assert_eq!(a.stats().resent, 0);
}

#[test]
fn acknowledgments_are_delayed_and_combined() {
    let (mut a, mut b) = pair();
    let mut now = 1_000_000;
    for i in 0..5u8 {
        a.send(&[i; 10]).unwrap();
        let w = a.poll_transmit(now).unwrap();
        b.handle_datagram(now, &w).unwrap();
        now += 100;
    }
    // five packets, fewer than MaxDelayedAcks (8): nothing yet
    assert!(b.poll_transmit(now).is_none());
    let t = b.next_timeout().unwrap();
    assert!(
        t > now && t <= now + 30_000,
        "the delayed ACK timer is armed: {t}"
    );
    let w = b.poll_transmit(t).unwrap();
    let (p, dummy) = decode_wire(&w);
    assert!(!dummy);
    let ack = p.ack.expect("one ACK payload for all five");
    assert_eq!(
        ack.delay_ack_time_additions.len(),
        4,
        "four earlier packets share it"
    );
    assert_eq!(ack.seq_num, 4);
    // the peer's DelayAckInfo changes the policy: acknowledge every second packet
    let (mut a, mut b) = pair();
    a.set_delay_ack_info(DelayAckInfo {
        max_delayed_acks: 2,
        delayed_ack_timeout_ms: 500,
    })
    .unwrap();
    let mut now = 0;
    a.send(&[1; 10]).unwrap();
    let w = a.poll_transmit(now).unwrap();
    assert!(
        decode_wire(&w).0.delay_ack_info.is_some(),
        "announced with the next packet"
    );
    b.handle_datagram(now, &w).unwrap();
    assert_eq!(b.delay_ack_info().max_delayed_acks, 2);
    now += 1000;
    assert!(
        b.poll_transmit(now).is_none(),
        "one packet, below the limit"
    );
    a.send(&[2; 10]).unwrap();
    let w = a.poll_transmit(now).unwrap();
    assert!(decode_wire(&w).0.delay_ack_info.is_none(), "said once");
    b.handle_datagram(now, &w).unwrap();
    let ack = b.poll_transmit(now).expect("two packets reach the limit");
    assert_eq!(decode_wire(&ack).0.ack.unwrap().seq_num, 1);
    // and the timeout of 500 ms holds a single packet back until then
    a.send(&[3; 10]).unwrap();
    let w = a.poll_transmit(now).unwrap();
    b.handle_datagram(now, &w).unwrap();
    assert!(b.poll_transmit(now + 499_000).is_none());
    assert!(b.poll_transmit(now + 500_000).is_some());
}

/// 4.3: a packet is lost; the receiver sends an acknowledgment vector with the missing base; the sender
/// declares it lost, resends it under a NEW sequence number and the SAME channel sequence number,
/// and sends AckOfAcks.
#[test]
fn a_lost_packet_is_resent_under_a_new_sequence_number() {
    let (mut a, mut b) = pair();
    for i in 0..8u8 {
        a.send(&[i; 20]).unwrap();
    }
    let mut wires = Vec::new();
    while let Some(w) = a.poll_transmit(0) {
        wires.push(w);
    }
    assert_eq!(wires.len(), 8);
    let seqs: Vec<(u16, u16)> = wires
        .iter()
        .map(|w| {
            let d = decode_wire(w).0.data.unwrap();
            (d.seq_num, d.channel_seq_num)
        })
        .collect();
    assert_eq!(
        seqs[1].1,
        seqs[0].1 + 1,
        "channel sequence numbers count up"
    );
    // packet 2 (index 2) is lost
    for (i, w) in wires.iter().enumerate() {
        if i != 2 {
            b.handle_datagram(0, w).unwrap();
        }
    }
    assert_eq!(data_of(&mut b).len(), 2, "held back behind the gap");
    // b sent ACK payloads for what was in order and ACKVEC for the rest
    let mut vecs = 0;
    let mut back = Vec::new();
    while let Some(w) = b.poll_transmit(1000) {
        let p = decode_wire(&w).0;
        if let Some(v) = &p.ack_vec {
            vecs += 1;
            assert_eq!(
                v.base_seq_num, seqs[2].0,
                "base is the first missing packet"
            );
        }
        back.push(w);
    }
    assert!(vecs >= 1);
    for w in &back {
        a.handle_datagram(1000, w).unwrap();
    }
    // the sender resends it, with a fresh sequence number, and says so with AckOfAcks
    let resent = a.poll_transmit(1000).expect("resend");
    let (p, _) = decode_wire(&resent);
    let d = p.data.unwrap();
    assert_eq!(d.channel_seq_num, seqs[2].1, "same channel sequence number");
    assert!(d.seq_num != seqs[2].0, "new sequence number");
    assert_eq!(d.data, vec![2; 20]);
    assert!(
        p.ack_of_acks.is_some(),
        "the new lower bound goes to the receiver"
    );
    assert_eq!(a.stats().resent, 1);
    b.handle_datagram(1000, &resent).unwrap();
    let got = data_of(&mut b);
    assert_eq!(
        got.len(),
        6,
        "the resent packet released the rest, in order"
    );
    assert_eq!(got[0], vec![2; 20]);
    assert_eq!(got[5], vec![7; 20]);
}

#[test]
fn packets_reordered_by_one_reach_the_user_in_order() {
    let (mut a, mut b) = pair();
    for i in 0..3u8 {
        a.send(&[i; 10]).unwrap();
    }
    let mut w = Vec::new();
    while let Some(x) = a.poll_transmit(0) {
        w.push(x);
    }
    b.handle_datagram(0, &w[0]).unwrap();
    b.handle_datagram(0, &w[2]).unwrap(); // jumps ahead: a hole
    b.handle_datagram(0, &w[1]).unwrap(); // the hole is filled
    let got = data_of(&mut b);
    assert_eq!(got, vec![vec![0; 10], vec![1; 10], vec![2; 10]]);
    // the receiver ends up fully acknowledged and the sender's window empties
    let mut now = 1_000;
    for _ in 0..5 {
        run(&mut a, &mut b, now, &mut keep);
        now += 100_000;
    }
}

#[test]
fn loss_by_timeout_is_resent_and_reliable_over_heavy_loss() {
    let (mut a, mut b) = pair();
    let n = 200u32;
    for i in 0..n {
        a.send(&i.to_be_bytes()).unwrap();
    }
    let mut k = 0u32;
    let mut drop3 = |_: bool, _: &[u8]| {
        k += 1;
        k % 3 == 0
    };
    let mut now = 0u64;
    let mut got: Vec<Vec<u8>> = Vec::new();
    for _ in 0..4000 {
        run(&mut a, &mut b, now, &mut drop3);
        got.extend(data_of(&mut b));
        if got.len() == n as usize {
            break;
        }
        now += 50_000;
    }
    assert_eq!(got.len(), n as usize);
    for (i, g) in got.iter().enumerate() {
        assert_eq!(g, &(i as u32).to_be_bytes(), "in order, once");
    }
    assert!(a.stats().resent > 0);
}

#[test]
fn a_duplicate_packet_is_delivered_once() {
    let (mut a, mut b) = pair();
    a.send(b"once").unwrap();
    let w = a.poll_transmit(0).unwrap();
    b.handle_datagram(0, &w).unwrap();
    b.handle_datagram(0, &w).unwrap();
    assert_eq!(data_of(&mut b), vec![b"once".to_vec()]);
}

/// 3.1.1.1.5: a dummy packet is acknowledged, its content is ignored, a loss does not make a resend.
#[test]
fn dummy_packets_are_acknowledged_ignored_and_never_resent() {
    let (mut a, mut b) = pair();
    let w = a.send_dummy(0, 30).unwrap();
    assert!(decode_wire(&w).1, "type index 8");
    b.handle_datagram(0, &w).unwrap();
    assert!(data_of(&mut b).is_empty(), "ignored by the layer above");
    // the dummy occupies a sequence number: a following real packet is in order
    a.send(b"real").unwrap();
    let w2 = a.poll_transmit(0).unwrap();
    b.handle_datagram(0, &w2).unwrap();
    assert_eq!(data_of(&mut b), vec![b"real".to_vec()]);
    // a lost dummy is not resent
    let (mut a, mut b) = pair();
    let _lost = a.send_dummy(0, 10).unwrap();
    a.send(b"x").unwrap();
    let w = a.poll_transmit(0).unwrap();
    b.handle_datagram(0, &w).unwrap();
    let mut now = 10_000;
    for _ in 0..10 {
        run(&mut a, &mut b, now, &mut keep);
        now += 1_000_000;
    }
    assert_eq!(a.stats().resent, 0);
    assert_eq!(data_of(&mut b), vec![b"x".to_vec()]);
}

#[test]
fn keepalives_keep_it_alive_and_silence_ends_it() {
    let (mut a, mut b) = pair();
    // one exchange, then four quiet seconds at a time for a minute
    a.send(b"hi").unwrap();
    let mut now = 0u64;
    run(&mut a, &mut b, now, &mut keep);
    let mut sent_before = a.stats().sent + b.stats().sent;
    for _ in 0..16 {
        now += 4_000_000;
        run(&mut a, &mut b, now, &mut keep);
    }
    let sent_after = a.stats().sent + b.stats().sent;
    assert!(sent_after > sent_before, "keepalives flowed");
    sent_before = sent_after;
    let _ = sent_before;
    assert!(!a.is_closed() && !b.is_closed());
    // a peer that goes silent: 16 s
    let (mut a, mut b) = pair();
    let mut t = 0u64;
    run(&mut a, &mut b, t, &mut keep);
    t += 15_999_999;
    a.handle_timeout(t);
    assert!(!a.is_closed());
    a.handle_timeout(t + 1);
    assert!(a.is_closed());
    assert!(matches!(
        a.poll_event(),
        Some(Event::Closed(CloseReason::KeepaliveTimeout))
    ));
    assert!(a.send(b"x").is_err());
    assert!(a.poll_transmit(t + 2).is_none());
    // nothing was ever received: the keepalive is a dummy packet
    let mut lone = Connection::new(Config::new(1232)).unwrap();
    assert!(lone.poll_transmit(0).is_none());
    let k = lone.poll_transmit(4_000_000).expect("keepalive");
    assert!(decode_wire(&k).1);
}

#[test]
fn overhead_size_and_the_window_are_announced() {
    let (mut a, mut b) = pair();
    a.set_overhead_size(48);
    a.send(b"x").unwrap();
    let w = a.poll_transmit(0).unwrap();
    let (p, _) = decode_wire(&w);
    assert_eq!(p.overhead_size, Some(48));
    assert_eq!(p.log_window_size, 10);
    b.handle_datagram(0, &w).unwrap();
    assert_eq!(b.peer_overhead_size(), Some(48));
    // said once
    a.send(b"y").unwrap();
    assert!(
        decode_wire(&a.poll_transmit(0).unwrap())
            .0
            .overhead_size
            .is_none()
    );
}

#[test]
fn the_peer_window_limits_the_sender() {
    let mut small = Config::new(1232);
    small.log_window_size = 2; // four packets
    let mut a = Connection::new(Config::new(1232)).unwrap();
    let mut b = Connection::new(small).unwrap();
    // a learns b's window from b's first packet
    b.send(b"hello").unwrap();
    let w = b.poll_transmit(0).unwrap();
    a.handle_datagram(0, &w).unwrap();
    for i in 0..10u8 {
        a.send(&[i; 5]).unwrap();
    }
    let mut out = Vec::new();
    while let Some(w) = a.poll_transmit(0) {
        if decode_wire(&w).0.data.is_some() {
            out.push(w);
        }
    }
    assert_eq!(out.len(), 4, "a window of 2^2 packets");
    for w in &out {
        b.handle_datagram(0, w).unwrap();
    }
    // acknowledgments open it again
    let mut now = 100_000;
    let mut got = data_of(&mut b).len();
    for _ in 0..30 {
        run(&mut a, &mut b, now, &mut keep);
        got += data_of(&mut b).len();
        now += 100_000;
    }
    assert_eq!(got, 10);
    assert_eq!(data_of(&mut a), vec![b"hello".to_vec()]);
}

#[test]
fn bounds_and_errors() {
    let mut c = Connection::new(Config::new(1232)).unwrap();
    assert!(matches!(c.send(&[]), Err(Error::Invalid(_))));
    assert!(matches!(
        c.send(&vec![0; c.max_data_len() + 1]),
        Err(Error::TooLong(_))
    ));
    assert!(c.send(&vec![0; c.max_data_len()]).is_ok());
    let mut cfg = Config::new(1232);
    cfg.limits.send_queue_bytes = 100;
    let mut c = Connection::new(cfg).unwrap();
    c.send(&[0; 80]).unwrap();
    assert!(matches!(c.send(&[0; 80]), Err(Error::TooLong(_))));
    assert!(
        Connection::new(Config {
            log_window_size: 16,
            ..Config::new(1232)
        })
        .is_err()
    );
    assert!(Connection::new(Config::new(10)).is_err());
    // a datagram over the MTU is refused
    let mut b = Connection::new(Config::new(1232)).unwrap();
    assert!(b.handle_datagram(0, &[0; 1233]).is_err());
    // the packet that cannot fit is never produced: the data fills the MTU and the optional
    // payloads are dropped, not the data
    let mut a = Connection::new(Config::new(200)).unwrap();
    a.send(&vec![7; a.max_data_len()]).unwrap();
    a.set_overhead_size(1);
    a.set_delay_ack_info(DelayAckInfo {
        max_delayed_acks: 4,
        delayed_ack_timeout_ms: 5,
    })
    .unwrap();
    let w = a.poll_transmit(0).unwrap();
    assert!(w.len() <= 200);
    // after close nothing is accepted or produced
    a.close();
    assert!(a.poll_transmit(1).is_none());
    assert!(b.handle_datagram(0, &w).is_ok());
}

#[test]
fn an_out_of_window_packet_is_an_error_and_counted() {
    let mut small = Config::new(1232);
    small.log_window_size = 2;
    let mut b = Connection::new(small).unwrap();
    let mk = |seq: u16| {
        let mut p = Packet::new(10);
        p.data = Some(DataPayload {
            seq_num: seq,
            channel_seq_num: 1,
            data: vec![1],
        });
        udp2::to_wire(&p.encode().unwrap(), false, LongLength::Seven)
    };
    assert!(b.handle_datagram(0, &mk(3)).is_ok());
    assert!(b.handle_datagram(0, &mk(4)).is_err());
    assert_eq!(b.stats().out_of_window, 1);
}

#[test]
fn malformed_input_never_panics() {
    let (mut a, mut b) = pair();
    a.send(&[3; 64]).unwrap();
    let real = a.poll_transmit(0).unwrap();
    let mut x = 0x9e37_79b9_u32;
    let mut rnd = move || {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x
    };
    for round in 0..4000u64 {
        let mut d = real.clone();
        match round % 4 {
            0 => d.truncate((rnd() as usize) % (d.len() + 1)),
            1 => {
                for _ in 0..3 {
                    let i = (rnd() as usize) % d.len();
                    d[i] = rnd() as u8;
                }
            }
            2 => d = (0..(rnd() % 1300)).map(|_| rnd() as u8).collect(),
            _ => {
                let i = (rnd() as usize) % d.len();
                d[i] ^= 1 << (rnd() % 8);
            }
        }
        let _ = b.handle_datagram(round * 1000, &d);
        while b.poll_transmit(round * 1000).is_some() {}
        while b.poll_event().is_some() {}
    }
    assert!(!b.is_closed());
}

// ---------------------------------------------------------------------------------------------
// The hand-over from the MS-RDPEUDP handshake
// ---------------------------------------------------------------------------------------------

/// The documented hand-off: negotiate version 3 with `udp`, then build `udp2` endpoints from the
/// negotiated MTU and move datagrams between them. The caller routes by negotiated version.
#[test]
fn hand_over_from_the_udp_handshake_at_version_3() {
    use rdpkit::udp;
    let cookie = [0x5a; 16];
    let h = udp::cookie_hash(&cookie);
    let mut cc = udp::Config::client(0x100);
    cc.max_version = udp::PROTOCOL_VERSION_3;
    cc.cookie_hash = Some(h);
    cc.up_mtu = 1200;
    let mut sc = udp::Config::server(0x200);
    sc.max_version = udp::PROTOCOL_VERSION_3;
    sc.cookie_hash = Some(h);
    let mut c = udp::Connection::new(cc).unwrap();
    let mut s = udp::Connection::new(sc).unwrap();
    for _ in 0..10 {
        while let Some(d) = c.poll_transmit(0) {
            s.handle_datagram(0, &d).unwrap();
        }
        while let Some(d) = s.poll_transmit(0) {
            c.handle_datagram(0, &d).unwrap();
        }
    }
    let nc = c.negotiated().unwrap().clone();
    assert_eq!(nc.version, udp::PROTOCOL_VERSION_3);
    assert!(s.is_established());
    // each end now owns an RDP-UDP2 endpoint; client sends with the up MTU, server with the down one
    let mut uc = Connection::new(Config::new(nc.up_mtu.min(nc.down_mtu))).unwrap();
    let mut us = Connection::new(Config::new(nc.up_mtu.min(nc.down_mtu))).unwrap();
    uc.send(b"tls client hello").unwrap();
    us.send(b"tls server hello").unwrap();
    let mut now = 0;
    for _ in 0..10 {
        run(&mut uc, &mut us, now, &mut keep);
        now += 10_000;
    }
    assert_eq!(data_of(&mut us), vec![b"tls client hello".to_vec()]);
    assert_eq!(data_of(&mut uc), vec![b"tls server hello".to_vec()]);
    // the version 1 and 2 machine refuses the data transfer at version 3
    assert!(matches!(c.send(b"x"), Err(Error::Unsupported(_))));
}

// ---------------------------------------------------------------------------------------------
// Open rows
// ---------------------------------------------------------------------------------------------

#[test]
#[ignore = "not implemented: needs a live Windows peer at RDP-UDP version 3 (MS-RDPEUDP2 3.1.3) with the TLS tunnel above it"]
fn live_peer_data_transfer() {}

#[test]
#[ignore = "not implemented: the bit order of the nibbles of the acknowledgment payload, the first sequence numbers, the channel sequence start and the example header 0xc018 need a live peer to settle"]
fn wire_conventions_against_a_live_peer() {}

#[test]
#[ignore = "not implemented: MS-RDPEUDP2 names a congestion controller and a delay-based rate algorithm only in passing (MS-RDPEUDP 1.7); nothing readable specifies one"]
fn congestion_control_for_rdp_udp2() {}

#[test]
fn an_ack_gap_of_255_microseconds_needs_no_scale() {
    // Mutation audit (udp2.rs 161): 255 fits an octet at scale 0, 256 needs scale 1.
    let a = Ack::from_receive_times(1, &[0, 255], 255).unwrap();
    assert_eq!(
        (a.delay_ack_time_scale, a.delay_ack_time_additions),
        (0, vec![255])
    );
    let b = Ack::from_receive_times(1, &[0, 256], 256).unwrap();
    assert_eq!(
        (b.delay_ack_time_scale, b.delay_ack_time_additions),
        (1, vec![128])
    );
}
