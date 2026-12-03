//! Static virtual channel framing (MS-RDPBCGR 2.2.6.1.1, 3.1.5.2.1, 3.1.5.2.2.1). The vector is the
//! decrypted channel data of the annotated dump in MS-RDPBCGR 4.4; the 2062 / 1000 split is the
//! worked example in 3.1.5.2.2.1.

use rdpkit::Error;
use rdpkit::channel::{
    CHANNEL_CHUNK_LENGTH, CHANNEL_FLAG_FIRST, CHANNEL_FLAG_LAST, CHANNEL_FLAG_SHOW_PROTOCOL,
    CHANNEL_PACKET_COMPRESSED, ChannelPduHeader, Reassembler, encode_chunks,
};

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

#[test]
fn header_matches_dump_4_4() {
    // MS-RDPBCGR 4.4: length 8, flags FIRST | LAST, then 8 octets of channel data.
    let dump = [
        0x08, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];
    let (h, data) = ChannelPduHeader::decode(&dump).unwrap();
    assert_eq!(h.length, 8);
    assert_eq!(h.flags, CHANNEL_FLAG_FIRST | CHANNEL_FLAG_LAST);
    assert!(h.is_first() && h.is_last());
    assert_eq!(data, &dump[8..]);
    assert_eq!(h.encode(), dump[..8]);

    let mut r = Reassembler::new(1 << 20);
    assert_eq!(r.push(&dump).unwrap().as_deref(), Some(&dump[8..]));
    // The encoder reproduces the dump byte for byte.
    assert_eq!(
        encode_chunks(&dump[8..], CHANNEL_CHUNK_LENGTH).unwrap(),
        [dump.to_vec()]
    );
}

#[test]
fn chunking_example_2062_by_1000() {
    let msg = pattern(2062);
    let chunks = encode_chunks(&msg, 1000).unwrap();
    assert_eq!(chunks.len(), 3);
    let flags: Vec<u32> = chunks
        .iter()
        .map(|c| ChannelPduHeader::decode(c).unwrap().0.flags)
        .collect();
    // 3.1.5.2.1: SHOW_PROTOCOL on every chunk of a chunked message; FIRST and LAST at the ends.
    assert_eq!(
        flags,
        [
            CHANNEL_FLAG_FIRST | CHANNEL_FLAG_SHOW_PROTOCOL,
            CHANNEL_FLAG_SHOW_PROTOCOL,
            CHANNEL_FLAG_LAST | CHANNEL_FLAG_SHOW_PROTOCOL,
        ]
    );
    let lens: Vec<usize> = chunks.iter().map(|c| c.len() - 8).collect();
    assert_eq!(lens, [1000, 1000, 62]);
    for c in &chunks {
        assert_eq!(ChannelPduHeader::decode(c).unwrap().0.length, 2062);
    }
}

#[test]
fn chunking_round_trips() {
    for (n, max) in [
        (0, 1600),
        (1, 1600),
        (1600, 1600),
        (1601, 1600),
        (5000, 1600),
        (3, 1),
        (16256 * 2 + 1, 16256),
    ] {
        let msg = pattern(n);
        let chunks = encode_chunks(&msg, max).unwrap();
        let mut r = Reassembler::new(1 << 20);
        let mut done = None;
        for (i, c) in chunks.iter().enumerate() {
            assert!(c.len() - 8 <= max);
            let out = r.push(c).unwrap();
            if i + 1 < chunks.len() {
                assert!(out.is_none() && r.in_progress());
            } else {
                done = out;
            }
        }
        assert_eq!(done.as_deref(), Some(msg.as_slice()), "n={n} max={max}");
        assert!(!r.in_progress());
    }
}

#[test]
fn encoder_rejects_zero_chunk_size() {
    assert_eq!(encode_chunks(b"x", 0), Err(Error::Invalid("chunk size")));
}

#[test]
fn orphan_dispatch_option_dispatches_a_chunk_with_no_flags() {
    // MS-RDPBCGR 3.1.5.2.2: neither FIRST nor LAST, no sequence in progress, "can be dispatched"
    // (review finding E4). Strict stays the default, so the old behaviour is unchanged.
    let chunks = encode_chunks(&pattern(250), 100).unwrap();
    let mut strict = Reassembler::new(1 << 20);
    assert!(matches!(strict.push(&chunks[1]), Err(Error::Invalid(_))));

    let mut r = Reassembler::new(1 << 20).with_orphan_dispatch();
    assert_eq!(
        r.push(&chunks[1]).unwrap(),
        Some(pattern(250)[100..200].to_vec())
    );
    assert!(!r.in_progress());
    // A last chunk with no start is still an error.
    assert!(matches!(r.push(&chunks[2]), Err(Error::Invalid(_))));
    // Inside a sequence a middle chunk is still reassembled, not dispatched.
    assert_eq!(r.push(&chunks[0]).unwrap(), None);
    assert_eq!(r.push(&chunks[1]).unwrap(), None);
    assert_eq!(r.push(&chunks[2]).unwrap(), Some(pattern(250)));
    // Data longer than the announced length is refused.
    let mut bad = chunks[1].clone();
    bad[0] = 10;
    assert!(matches!(r.push(&bad), Err(Error::Invalid(_))));
}

#[test]
fn unused_and_compression_type_constants() {
    // MS-RDPBCGR 2.2.6.1.1 (review finding E7).
    assert_eq!(rdpkit::channel::CHANNEL_FLAG_SHADOW_PERSISTENT, 0x80);
    assert_eq!(rdpkit::channel::CHANNEL_COMPRESSION_TYPE_MASK, 0x000F_0000);
}

#[test]
fn reassembler_rejects_out_of_order() {
    let chunks = encode_chunks(&pattern(250), 100).unwrap();
    // Middle chunk with no start.
    let mut r = Reassembler::new(1 << 20);
    assert!(matches!(r.push(&chunks[1]), Err(Error::Invalid(_))));
    // Last chunk with no start.
    assert!(matches!(r.push(&chunks[2]), Err(Error::Invalid(_))));
    // Start inside a message, which also discards the partial one.
    r.push(&chunks[0]).unwrap();
    assert!(matches!(r.push(&chunks[0]), Err(Error::Invalid(_))));
    assert!(!r.in_progress());
    // Skipped middle chunk: the last one leaves the message short.
    r.push(&chunks[0]).unwrap();
    assert!(matches!(r.push(&chunks[2]), Err(Error::Invalid(_))));
    // The stream recovers at the next start.
    for c in &chunks[..2] {
        assert_eq!(r.push(c).unwrap(), None);
    }
    assert!(r.push(&chunks[2]).unwrap().is_some());
}

#[test]
fn reassembler_rejects_oversized_and_inconsistent_data() {
    let msg = pattern(250);
    let chunks = encode_chunks(&msg, 100).unwrap();
    // Announced length above the bound: refused before anything is reserved.
    let mut r = Reassembler::new(249);
    assert_eq!(r.push(&chunks[0]), Err(Error::TooLong("channel message")));
    // A hostile header claiming 4 GiB.
    let mut huge = chunks[0].clone();
    huge[..4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        Reassembler::new(1 << 20).push(&huge),
        Err(Error::TooLong("channel message"))
    );
    // More data than announced.
    let mut r = Reassembler::new(1 << 20);
    let mut extra = chunks[1].clone();
    extra.extend_from_slice(&[0; 200]);
    r.push(&chunks[0]).unwrap();
    assert!(matches!(r.push(&extra), Err(Error::Invalid(_))));
    // Length changing between chunks.
    let mut r = Reassembler::new(1 << 20);
    let mut changed = chunks[1].clone();
    changed[..4].copy_from_slice(&251u32.to_le_bytes());
    r.push(&chunks[0]).unwrap();
    assert!(matches!(r.push(&changed), Err(Error::Invalid(_))));
    // A FIRST | LAST chunk whose data is not `length` long.
    let mut single = encode_chunks(b"abcd", 100).unwrap().remove(0);
    single.pop();
    assert!(matches!(
        Reassembler::new(100).push(&single),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn reassembler_rejects_truncated_header_and_compression() {
    let mut r = Reassembler::new(100);
    assert_eq!(r.push(&[0; 7]), Err(Error::Truncated));
    let mut c = encode_chunks(b"abcd", 100).unwrap().remove(0);
    let flags = CHANNEL_FLAG_FIRST | CHANNEL_FLAG_LAST | CHANNEL_PACKET_COMPRESSED;
    c[4..8].copy_from_slice(&flags.to_le_bytes());
    assert_eq!(
        r.push(&c),
        Err(Error::Unsupported("compressed channel chunk"))
    );
}
