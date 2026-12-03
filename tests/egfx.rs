//! Row `rdp.egfx`. MS-RDPEGFX has no annotated dump for any graphics command PDU, so every PDU vector
//! below is DERIVED by hand from the field tables of 2.2.1 to 2.2.3 (marked so). The verbatim vectors
//! are the bulk-compression samples of 4.2.1.1.1, 4.2.1.1.2 and 4.2.1.1.4.

use rdpkit::Error;
use rdpkit::bulk::Rdp8Decompressor;
use rdpkit::egfx::{
    CAPS_FLAG_AVC_DISABLED, CAPS_FLAG_SMALL_CACHE, CacheEntryMetadata, CapSet, CodecId, Color32,
    Header, MonitorDef, Pdu, PixelFormat, Point16, RESET_GRAPHICS_PDU_LEN, Rect16,
    SUSPEND_FRAME_ACKNOWLEDGEMENT, Segment, SegmentedData, WireToSurface1,
};

fn roundtrip(pdu: &Pdu, bytes: &[u8]) {
    assert_eq!(pdu.encode().unwrap(), bytes, "encode {pdu:?}");
    let (back, n) = Pdu::decode(bytes).unwrap();
    assert_eq!(&back, pdu);
    assert_eq!(n, bytes.len());
}

// ---- verbatim: MS-RDPEGFX 4.2.1.1 ----

const TEXT: &[u8] = b"The quick brown fox jumps over the lazy dog";

/// MS-RDPEGFX 4.2.1.1.2: SINGLE, type 4 without `PACKET_COMPRESSED`, then the input unchanged.
fn bulk_example_2() -> Vec<u8> {
    let mut v = vec![0xE0, 0x04];
    v.extend_from_slice(TEXT);
    v
}

/// MS-RDPEGFX 4.2.1.1.4: MULTIPART, three segments, the first two unencoded, the third encoded.
const BULK_EXAMPLE_4: [u8; 66] = [
    0xE1, 0x03, 0x00, 0x2B, 0x00, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00, 0x04, 0x54, 0x68, 0x65, 0x20,
    0x71, 0x75, 0x69, 0x63, 0x6B, 0x20, 0x62, 0x72, 0x6F, 0x77, 0x6E, 0x20, 0x0E, 0x00, 0x00, 0x00,
    0x04, 0x66, 0x6F, 0x78, 0x20, 0x6A, 0x75, 0x6D, 0x70, 0x73, 0x20, 0x6F, 0x76, 0x65, 0x10, 0x00,
    0x00, 0x00, 0x24, 0x39, 0x08, 0x0E, 0x91, 0xF8, 0xD8, 0x61, 0x3D, 0x1E, 0x44, 0x06, 0x43, 0x79,
    0x9C, 0x02,
];

/// MS-RDPEGFX 4.2.1.1.1: SINGLE, `PACKET_COMPRESSED`.
const BULK_EXAMPLE_1: [u8; 8] = [0xE0, 0x24, 0xCE, 0x9B, 0x19, 0x62, 0x18, 0x00];

#[test]
fn bulk_single_unencoded_segment_example_2() {
    let bytes = bulk_example_2();
    let sd = SegmentedData::decode(&bytes).unwrap();
    assert_eq!(
        sd,
        SegmentedData::Single(Segment {
            compressed: false,
            data: TEXT.to_vec()
        })
    );
    assert_eq!(sd.encode().unwrap(), bytes);
    assert_eq!(sd.into_bytes().unwrap(), TEXT);
}

#[test]
fn bulk_multipart_structure_example_4() {
    let sd = SegmentedData::decode(&BULK_EXAMPLE_4).unwrap();
    let SegmentedData::Multipart {
        uncompressed_size,
        segments,
    } = &sd
    else {
        panic!("not multipart");
    };
    assert_eq!(*uncompressed_size, 0x2B);
    assert_eq!(segments.len(), 3);
    assert!(!segments[0].compressed && !segments[1].compressed && segments[2].compressed);
    assert_eq!(segments[0].data, b"The quick brown ");
    assert_eq!(segments[1].data, b"fox jumps ove");
    assert_eq!(segments[2].data.len(), 15);
    // The wrapper re-encodes to the dump, and the compressed segment is refused, not guessed.
    assert_eq!(sd.encode().unwrap(), BULK_EXAMPLE_4);
    assert_eq!(
        sd.into_bytes(),
        Err(Error::Unsupported("RDP8 bulk decompression"))
    );
}

#[test]
fn bulk_compressed_single_is_unsupported_example_1() {
    let sd = SegmentedData::decode(&BULK_EXAMPLE_1).unwrap();
    let SegmentedData::Single(s) = &sd else {
        panic!("not single");
    };
    assert!(s.compressed);
    assert_eq!(s.data, [0xCE, 0x9B, 0x19, 0x62, 0x18, 0x00]);
    assert_eq!(sd.encode().unwrap(), BULK_EXAMPLE_1);
    assert!(matches!(
        Pdu::decode_segmented(&BULK_EXAMPLE_1),
        Err(Error::Unsupported(_))
    ));
}

#[test]
fn bulk_multipart_unencoded_reassembles_and_checks_size() {
    // DERIVED: the first two segments of example 4 with a matching `uncompressedSize` (16 + 13).
    let mut v = vec![0xE1, 0x02, 0x00, 0x1D, 0x00, 0x00, 0x00];
    v.extend_from_slice(&BULK_EXAMPLE_4[7..7 + 4 + 17 + 4 + 14]);
    let sd = SegmentedData::decode(&v).unwrap();
    assert_eq!(
        sd.clone().into_bytes().unwrap(),
        b"The quick brown fox jumps ove"
    );
    assert_eq!(sd.encode().unwrap(), v);
    v[3] = 0x1E; // uncompressedSize disagrees with the segments
    assert_eq!(
        SegmentedData::decode(&v).unwrap().into_bytes(),
        Err(Error::Invalid("uncompressedSize"))
    );
}

#[test]
fn bulk_rejects_malformed_wrappers() {
    assert_eq!(SegmentedData::decode(&[]), Err(Error::Truncated));
    assert!(matches!(
        SegmentedData::decode(&[0xE2, 0x04]),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        SegmentedData::decode(&[0xE0]),
        Err(Error::Invalid(_))
    ));
    // Compression type other than 4.
    assert!(matches!(
        SegmentedData::decode(&[0xE0, 0x03, 1]),
        Err(Error::Unsupported(_))
    ));
    // Trailing octet after the last segment of example 4.
    let mut v = BULK_EXAMPLE_4.to_vec();
    v.push(0);
    assert!(matches!(SegmentedData::decode(&v), Err(Error::Invalid(_))));
    // Every strict prefix of example 4 fails and never panics.
    for n in 0..BULK_EXAMPLE_4.len() {
        assert!(SegmentedData::decode(&BULK_EXAMPLE_4[..n]).is_err(), "{n}");
    }
    // A segment count the data cannot hold is refused before allocating.
    assert_eq!(
        SegmentedData::decode(&[0xE1, 0xFF, 0xFF, 0, 0, 0, 0]),
        Err(Error::Truncated)
    );
}

// ---- DERIVED PDU vectors ----

#[test]
fn end_frame_and_start_frame() {
    // DERIVED from 2.2.1.5 and 2.2.2.12: cmdId 0x000C, flags 0, pduLength 12, frameId 5.
    roundtrip(
        &Pdu::EndFrame { frame_id: 5 },
        &[0x0C, 0, 0, 0, 0x0C, 0, 0, 0, 5, 0, 0, 0],
    );
    // DERIVED from 2.2.2.11: timestamp (raw) then frameId.
    roundtrip(
        &Pdu::StartFrame {
            timestamp: 0x0102_0304,
            frame_id: 9,
        },
        &[0x0B, 0, 0, 0, 0x10, 0, 0, 0, 4, 3, 2, 1, 9, 0, 0, 0],
    );
}

#[test]
fn create_and_delete_surface() {
    // DERIVED from 2.2.2.9: surfaceId 1, 1024 x 768, XRGB; pduLength 15.
    roundtrip(
        &Pdu::CreateSurface {
            surface_id: 1,
            width: 1024,
            height: 768,
            pixel_format: PixelFormat::Xrgb8888,
        },
        &[
            0x09, 0, 0, 0, 0x0F, 0, 0, 0, 1, 0, 0x00, 0x04, 0x00, 0x03, 0x20,
        ],
    );
    // DERIVED from 2.2.2.10.
    roundtrip(
        &Pdu::DeleteSurface { surface_id: 7 },
        &[0x0A, 0, 0, 0, 0x0A, 0, 0, 0, 7, 0],
    );
}

#[test]
fn solid_fill_color_is_wire_order_bgra() {
    // DERIVED from 2.2.2.4 and 2.2.1.3: the four colour octets are B, G, R, XA.
    let pdu = Pdu::SolidFill {
        surface_id: 2,
        fill_pixel: Color32 {
            b: 1,
            g: 2,
            r: 3,
            xa: 0xFF,
        },
        rects: vec![Rect16 {
            left: 0,
            top: 0,
            right: 16,
            bottom: 16,
        }],
    };
    roundtrip(
        &pdu,
        &[
            0x04, 0, 0, 0, 0x18, 0, 0, 0, 2, 0, 1, 2, 3, 0xFF, 1, 0, 0, 0, 0, 0, 0x10, 0, 0x10, 0,
        ],
    );
}

#[test]
fn cache_pdus_field_order_differs() {
    // DERIVED from 2.2.2.6: surfaceId, cacheKey, cacheSlot, rectSrc.
    roundtrip(
        &Pdu::SurfaceToCache {
            surface_id: 1,
            cache_key: 0x1122_3344_5566_7788,
            cache_slot: 3,
            rect_src: Rect16 {
                left: 1,
                top: 2,
                right: 3,
                bottom: 4,
            },
        },
        &[
            0x06, 0, 0, 0, 0x1C, 0, 0, 0, 1, 0, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 3,
            0, 1, 0, 2, 0, 3, 0, 4, 0,
        ],
    );
    // DERIVED from 2.2.2.7: here cacheSlot comes BEFORE surfaceId, and points are signed.
    roundtrip(
        &Pdu::CacheToSurface {
            cache_slot: 0x0102,
            surface_id: 0x0304,
            dest_pts: vec![Point16 { x: -1, y: 2 }],
        },
        &[
            0x07, 0, 0, 0, 0x12, 0, 0, 0, 0x02, 0x01, 0x04, 0x03, 1, 0, 0xFF, 0xFF, 2, 0,
        ],
    );
    // DERIVED from 2.2.2.8.
    roundtrip(
        &Pdu::EvictCacheEntry { cache_slot: 0x0102 },
        &[0x08, 0, 0, 0, 0x0A, 0, 0, 0, 0x02, 0x01],
    );
}

#[test]
fn surface_to_surface_and_map_pdus() {
    roundtrip(
        &Pdu::SurfaceToSurface {
            surface_id_src: 1,
            surface_id_dest: 2,
            rect_src: Rect16 {
                left: 0,
                top: 0,
                right: 8,
                bottom: 8,
            },
            dest_pts: vec![Point16 { x: 10, y: 20 }, Point16 { x: -10, y: -20 }],
        },
        // DERIVED from 2.2.2.5; pduLength 8 + 2 + 2 + 8 + 2 + 8 = 30.
        &[
            0x05, 0, 0, 0, 0x1E, 0, 0, 0, 1, 0, 2, 0, 0, 0, 0, 0, 8, 0, 8, 0, 2, 0, 10, 0, 20, 0,
            0xF6, 0xFF, 0xEC, 0xFF,
        ],
    );
    // DERIVED from 2.2.2.15: surfaceId, reserved zero, two u32 origins.
    roundtrip(
        &Pdu::MapSurfaceToOutput {
            surface_id: 1,
            output_origin_x: 100,
            output_origin_y: 200,
        },
        &[
            0x0F, 0, 0, 0, 0x14, 0, 0, 0, 1, 0, 0, 0, 100, 0, 0, 0, 200, 0, 0, 0,
        ],
    );
    // 2.2.2.20, 2.2.2.21, 2.2.2.22, 2.2.2.23: round trips only (no independent bytes derived).
    for pdu in [
        Pdu::MapSurfaceToWindow {
            surface_id: 1,
            window_id: 0x0102_0304_0506_0708,
            mapped_width: 640,
            mapped_height: 480,
        },
        Pdu::QoeFrameAcknowledge {
            frame_id: 1,
            timestamp: 2,
            time_diff_se: 3,
            time_diff_edr: 4,
        },
        Pdu::MapSurfaceToScaledOutput {
            surface_id: 1,
            output_origin_x: 2,
            output_origin_y: 3,
            target_width: 4,
            target_height: 5,
        },
        Pdu::MapSurfaceToScaledWindow {
            surface_id: 1,
            window_id: 2,
            mapped_width: 3,
            mapped_height: 4,
            target_width: 5,
            target_height: 6,
        },
    ] {
        let bytes = pdu.encode().unwrap();
        assert_eq!(Pdu::decode(&bytes).unwrap(), (pdu, bytes.len()));
    }
    // The scaled output PDU is 8 + 2 + 2 + 4 * 4 = 28 octets (derived).
    assert_eq!(
        Pdu::MapSurfaceToScaledOutput {
            surface_id: 0,
            output_origin_x: 0,
            output_origin_y: 0,
            target_width: 0,
            target_height: 0
        }
        .encode()
        .unwrap()
        .len(),
        28
    );
}

#[test]
fn frame_acknowledge_with_suspend() {
    // DERIVED from 2.2.2.13: queueDepth, frameId, totalFramesDecoded; pduLength 20.
    roundtrip(
        &Pdu::FrameAcknowledge {
            queue_depth: SUSPEND_FRAME_ACKNOWLEDGEMENT,
            frame_id: 1,
            total_frames_decoded: 2,
        },
        &[
            0x0D, 0, 0, 0, 0x14, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 1, 0, 0, 0, 2, 0, 0, 0,
        ],
    );
}

#[test]
fn reset_graphics_is_340_octets_with_ignored_pad() {
    let pdu = Pdu::ResetGraphics {
        width: 1920,
        height: 1080,
        monitors: vec![MonitorDef {
            left: 0,
            top: 0,
            right: 1919,
            bottom: 1079,
            flags: 1,
        }],
    };
    let bytes = pdu.encode().unwrap();
    // DERIVED from 2.2.2.14 and MS-RDPBCGR 2.2.1.3.6.1.
    assert_eq!(bytes.len(), RESET_GRAPHICS_PDU_LEN);
    assert_eq!(
        bytes[..44],
        [
            0x0E, 0, 0, 0, 0x54, 0x01, 0, 0, 0x80, 0x07, 0, 0, 0x38, 0x04, 0, 0, 1, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0x7F, 0x07, 0, 0, 0x37, 0x04, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0
        ]
    );
    assert!(bytes[40..].iter().all(|&b| b == 0));
    assert_eq!(Pdu::decode(&bytes).unwrap(), (pdu.clone(), 340));
    // The pad content is ignored.
    let mut dirty = bytes.clone();
    dirty[339] = 0xAA;
    assert_eq!(Pdu::decode(&dirty).unwrap().0, pdu);
    // pduLength other than 340 is refused, as are 17 monitors and oversized dimensions.
    let mut short = bytes[..339].to_vec();
    short[4] = 0x53;
    assert!(matches!(Pdu::decode(&short), Err(Error::Invalid(_))));
    let mut many = bytes.clone();
    many[16] = 17;
    assert!(matches!(Pdu::decode(&many), Err(Error::Invalid(_))));
    let mut big = bytes;
    big[8..12].copy_from_slice(&32767u32.to_le_bytes());
    assert!(matches!(Pdu::decode(&big), Err(Error::Invalid(_))));
    assert!(
        Pdu::ResetGraphics {
            width: 1,
            height: 1,
            monitors: vec![
                MonitorDef {
                    left: 0,
                    top: 0,
                    right: 0,
                    bottom: 0,
                    flags: 0
                };
                17
            ]
        }
        .encode()
        .is_err()
    );
}

#[test]
fn caps_confirm_version_bytes_are_little_endian() {
    // DERIVED from 2.2.2.19, 2.2.1.6 and 2.2.3.1: version 0x00080004 is 04 00 08 00 on the wire.
    roundtrip(
        &Pdu::CapsConfirm {
            caps_set: CapSet::V8(CAPS_FLAG_SMALL_CACHE),
        },
        &[
            0x13, 0, 0, 0, 0x14, 0, 0, 0, 0x04, 0x00, 0x08, 0x00, 4, 0, 0, 0, 2, 0, 0, 0,
        ],
    );
}

#[test]
fn caps_advertise_all_versions() {
    // DERIVED from 2.2.3.4: version 0x000A0100, capsDataLength 0x10, sixteen zero octets.
    let mut v101 = vec![
        0x12, 0, 0, 0, 0x22, 0, 0, 0, 1, 0, 0x00, 0x01, 0x0A, 0x00, 0x10, 0, 0, 0,
    ];
    v101.extend_from_slice(&[0; 16]);
    roundtrip(
        &Pdu::CapsAdvertise {
            caps_sets: vec![CapSet::V101],
        },
        &v101,
    );

    let all = vec![
        CapSet::V8(1),
        CapSet::V81(0x12),
        CapSet::V10(CAPS_FLAG_AVC_DISABLED),
        CapSet::V101,
        CapSet::V102(2),
        CapSet::V103(0x20),
        CapSet::V104(0x40),
        CapSet::V105(0x62),
        CapSet::V106(0),
        CapSet::V107(0x80),
        CapSet::Unknown {
            version: 0x1234_5678,
            data: vec![9, 8, 7],
        },
    ];
    let versions: Vec<u32> = all.iter().map(CapSet::version).collect();
    assert_eq!(
        versions[..10],
        [
            0x0008_0004,
            0x0008_0105,
            0x000A_0002,
            0x000A_0100,
            0x000A_0200,
            0x000A_0301,
            0x000A_0400,
            0x000A_0502,
            0x000A_0600,
            0x000A_0701
        ]
    );
    let pdu = Pdu::CapsAdvertise { caps_sets: all };
    let bytes = pdu.encode().unwrap();
    assert_eq!(Pdu::decode(&bytes).unwrap(), (pdu, bytes.len()));
}

#[test]
fn caps_reject_wrong_length_and_reserved() {
    let base = Pdu::CapsConfirm {
        caps_set: CapSet::V10(0),
    }
    .encode()
    .unwrap();
    // capsDataLength 4 -> 8 (and PDU grown to match): wrong for this version.
    let mut long = base.clone();
    long[12] = 8;
    long.extend_from_slice(&[0; 4]);
    long[4] = u8::try_from(long.len()).unwrap();
    assert!(matches!(Pdu::decode(&long), Err(Error::Invalid(_))));
    // Version 10.1 reserved octets non-zero.
    let mut v101 = Pdu::CapsConfirm {
        caps_set: CapSet::V101,
    }
    .encode()
    .unwrap();
    v101[20] = 1;
    assert!(matches!(Pdu::decode(&v101), Err(Error::Invalid(_))));
}

#[test]
fn cache_import_pdus() {
    // DERIVED from 2.2.2.16 and 2.2.2.16.1: count, then (cacheKey u64, bitmapLength u32).
    roundtrip(
        &Pdu::CacheImportOffer {
            entries: vec![CacheEntryMetadata {
                cache_key: 0x0807_0605_0403_0201,
                bitmap_length: 0x100,
            }],
        },
        &[
            0x10, 0, 0, 0, 0x16, 0, 0, 0, 1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 1, 0, 0,
        ],
    );
    // DERIVED from 2.2.2.17: the worked example of the text, slots [6, 9, 2].
    roundtrip(
        &Pdu::CacheImportReply {
            cache_slots: vec![6, 9, 2],
        },
        &[0x11, 0, 0, 0, 0x10, 0, 0, 0, 3, 0, 6, 0, 9, 0, 2, 0],
    );
    // The entry count limit is exclusive: 0x1556 is refused.
    let mut v = vec![0x10, 0, 0, 0, 0, 0, 0, 0, 0x56, 0x15];
    v.resize(10 + 0x1556 * 12, 0);
    let n = u32::try_from(v.len()).unwrap().to_le_bytes();
    v[4..8].copy_from_slice(&n);
    assert!(matches!(Pdu::decode(&v), Err(Error::Invalid(_))));
}

#[test]
fn wire_to_surface_opaque_codecs_and_uncompressed_pixels() {
    // DERIVED from 2.2.2.1: an uncompressed 2 x 1 ARGB bitmap (destRect right/bottom exclusive).
    let w = WireToSurface1 {
        surface_id: 1,
        codec: CodecId::Uncompressed,
        pixel_format: PixelFormat::Argb8888,
        dest_rect: Rect16 {
            left: 0,
            top: 0,
            right: 2,
            bottom: 1,
        },
        bitmap_data: vec![1, 2, 3, 4, 5, 6, 7, 8],
    };
    let mut bytes = vec![0x01, 0, 0, 0, 0x21, 0, 0, 0]; // cmdId 1, flags 0, pduLength 33
    bytes.extend_from_slice(&[1, 0, 0, 0, 0x21]); // surfaceId, codecId, pixelFormat
    bytes.extend_from_slice(&[0, 0, 0, 0, 2, 0, 1, 0]); // destRect
    bytes.extend_from_slice(&[8, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]); // length, data
    assert_eq!(bytes.len(), 33);
    roundtrip(&Pdu::WireToSurface1(w.clone()), &bytes);
    assert_eq!(w.uncompressed_pixels().unwrap(), [1, 2, 3, 4, 5, 6, 7, 8]);

    // Wrong length for the rectangle.
    let mut bad = w.clone();
    bad.bitmap_data.pop();
    assert!(bad.uncompressed_pixels().is_err());
    // Another codec is carried verbatim and not interpreted.
    for codec in [
        CodecId::CaVideo,
        CodecId::ClearCodec,
        CodecId::Planar,
        CodecId::Avc420,
        CodecId::Alpha,
        CodecId::Avc444,
        CodecId::Avc444V2,
    ] {
        let mut o = w.clone();
        o.codec = codec;
        o.bitmap_data = vec![0xDE, 0xAD, 0xBE];
        assert!(matches!(
            o.uncompressed_pixels(),
            Err(Error::Unsupported(_))
        ));
        let pdu = Pdu::WireToSurface1(o);
        let b = pdu.encode().unwrap();
        assert_eq!(Pdu::decode(&b).unwrap().0, pdu);
        assert_eq!(u16::from_le_bytes([b[10], b[11]]), codec.to_u16());
    }
    // Progressive belongs to PDU 2 only.
    let mut p = w;
    p.codec = CodecId::CaProgressive;
    assert!(Pdu::WireToSurface1(p).encode().is_err());
}

#[test]
fn wire_to_surface_2_progressive_context() {
    // DERIVED from 2.2.2.2: surfaceId, codecId 0x0009, codecContextId, pixelFormat, length, data.
    roundtrip(
        &Pdu::WireToSurface2 {
            surface_id: 1,
            codec_context_id: 0x0A0B_0C0D,
            pixel_format: PixelFormat::Xrgb8888,
            bitmap_data: vec![0xAA, 0xBB],
        },
        &[
            0x02, 0, 0, 0, 0x17, 0, 0, 0, 1, 0, 9, 0, 0x0D, 0x0C, 0x0B, 0x0A, 0x20, 2, 0, 0, 0,
            0xAA, 0xBB,
        ],
    );
    roundtrip(
        &Pdu::DeleteEncodingContext {
            surface_id: 1,
            codec_context_id: 2,
        },
        &[0x03, 0, 0, 0, 0x0E, 0, 0, 0, 1, 0, 2, 0, 0, 0],
    );
    // A codec other than 0x0009 in PDU 2 is invalid.
    let mut v = Pdu::WireToSurface2 {
        surface_id: 1,
        codec_context_id: 0,
        pixel_format: PixelFormat::Xrgb8888,
        bitmap_data: vec![],
    }
    .encode()
    .unwrap();
    v[10] = 3;
    assert!(matches!(Pdu::decode(&v), Err(Error::Invalid(_))));
}

#[test]
fn segmented_message_with_two_pdus() {
    // DERIVED: one SINGLE wrapper holding two concatenated PDUs (2.1: one wrapper yields one or more).
    let mut inner = Pdu::EndFrame { frame_id: 1 }.encode().unwrap();
    inner.extend(Pdu::DeleteSurface { surface_id: 2 }.encode().unwrap());
    let wrapped = SegmentedData::Single(Segment {
        compressed: false,
        data: inner,
    })
    .encode()
    .unwrap();
    assert_eq!(
        Pdu::decode_segmented(&wrapped).unwrap(),
        [
            Pdu::EndFrame { frame_id: 1 },
            Pdu::DeleteSurface { surface_id: 2 }
        ]
    );
}

// ---- RDP 8.0 decompression wired into the wrapper (MS-RDPEGFX 3.1.9.1, 4.2.1.1) ----

#[test]
fn compressed_single_decompresses_with_state_example_1() {
    let sd = SegmentedData::decode(&BULK_EXAMPLE_1).unwrap();
    let mut d = Rdp8Decompressor::new();
    assert_eq!(
        sd.into_bytes_with(&mut d).unwrap(),
        [0x01, 0x02, 0xFF, 0x65, 0x65, 0x65, 0x65, 0x65]
    );
    assert_eq!(d.history_len(), 8);
}

#[test]
fn compressed_multipart_matches_into_earlier_segments_example_4() {
    let sd = SegmentedData::decode(&BULK_EXAMPLE_4).unwrap();
    let mut d = Rdp8Decompressor::new();
    assert_eq!(
        sd.clone().into_bytes_with(&mut d).unwrap(),
        b"The quick brown fox jumps over the lazy dog"
    );
    // Without the unencoded segments in the history the third segment cannot be decoded.
    let SegmentedData::Multipart { segments, .. } = sd else {
        panic!("not multipart");
    };
    let alone = SegmentedData::Single(segments[2].clone());
    assert!(matches!(
        alone.into_bytes_with(&mut Rdp8Decompressor::new()),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn multipart_size_mismatch_is_refused_with_state() {
    for size in [0x2A, 0x2C] {
        let mut v = BULK_EXAMPLE_4;
        v[3] = size;
        let mut d = Rdp8Decompressor::new();
        assert_eq!(
            SegmentedData::decode(&v).unwrap().into_bytes_with(&mut d),
            Err(Error::Invalid("uncompressedSize"))
        );
    }
}

#[test]
fn unencoded_segments_work_with_state_and_enter_the_history() {
    let bytes = bulk_example_2();
    let mut d = Rdp8Decompressor::new();
    let sd = SegmentedData::decode(&bytes).unwrap();
    assert_eq!(sd.into_bytes_with(&mut d).unwrap(), TEXT);
    assert_eq!(d.history_len(), TEXT.len());
}

#[test]
fn history_carries_across_channel_messages() {
    // DERIVED: message 1 is an unencoded EndFrame (12 octets). Message 2 is a compressed segment
    // holding one match token (distance 12, length 12): bits 10001 01100, then length 1 1 0 100.
    let frame = Pdu::EndFrame { frame_id: 5 }.encode().unwrap();
    assert_eq!(frame.len(), 12);
    let m1 = SegmentedData::Single(Segment {
        compressed: false,
        data: frame,
    })
    .encode()
    .unwrap();
    let m2 = [0xE0, 0x24, 0b1000_1011, 0b0011_0100, 0x00];
    let mut d = Rdp8Decompressor::new();
    assert_eq!(
        Pdu::decode_segmented_with(&m1, &mut d).unwrap(),
        [Pdu::EndFrame { frame_id: 5 }]
    );
    assert_eq!(
        Pdu::decode_segmented_with(&m2, &mut d).unwrap(),
        [Pdu::EndFrame { frame_id: 5 }]
    );
    // A decompressor that never saw message 1 refuses message 2, and the stateless path stays
    // Unsupported.
    assert!(matches!(
        Pdu::decode_segmented_with(&m2, &mut Rdp8Decompressor::new()),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        Pdu::decode_segmented(&m2),
        Err(Error::Unsupported(_))
    ));
}

// ---- rejection ----

fn sample_pdus() -> Vec<Pdu> {
    vec![
        Pdu::SolidFill {
            surface_id: 1,
            fill_pixel: Color32 {
                b: 0,
                g: 0,
                r: 0,
                xa: 0,
            },
            rects: vec![Rect16 {
                left: 0,
                top: 0,
                right: 1,
                bottom: 1,
            }],
        },
        Pdu::CapsAdvertise {
            caps_sets: vec![CapSet::V8(0), CapSet::V101],
        },
        Pdu::WireToSurface1(WireToSurface1 {
            surface_id: 1,
            codec: CodecId::ClearCodec,
            pixel_format: PixelFormat::Xrgb8888,
            dest_rect: Rect16 {
                left: 0,
                top: 0,
                right: 1,
                bottom: 1,
            },
            bitmap_data: vec![1, 2, 3],
        }),
        Pdu::CacheToSurface {
            cache_slot: 1,
            surface_id: 1,
            dest_pts: vec![Point16 { x: 1, y: 1 }; 3],
        },
        Pdu::MapSurfaceToScaledWindow {
            surface_id: 1,
            window_id: 2,
            mapped_width: 3,
            mapped_height: 4,
            target_width: 5,
            target_height: 6,
        },
    ]
}

#[test]
fn every_prefix_of_every_pdu_fails_cleanly() {
    for pdu in sample_pdus() {
        let bytes = pdu.encode().unwrap();
        for n in 0..bytes.len() {
            assert_eq!(
                Pdu::decode(&bytes[..n]),
                Err(Error::Truncated),
                "{pdu:?} {n}"
            );
        }
    }
}

#[test]
fn pdu_length_must_match_the_structure() {
    for pdu in sample_pdus() {
        let mut bytes = pdu.encode().unwrap();
        // One extra octet counted by pduLength but not used by the structure.
        bytes.push(0);
        let n = u32::try_from(bytes.len()).unwrap().to_le_bytes();
        bytes[4..8].copy_from_slice(&n);
        assert!(
            matches!(Pdu::decode(&bytes), Err(Error::Invalid(_))),
            "{pdu:?}"
        );
        // pduLength one short of the structure.
        let mut short = pdu.encode().unwrap();
        let n = u32::try_from(short.len() - 1).unwrap().to_le_bytes();
        short[4..8].copy_from_slice(&n);
        short.pop();
        assert!(Pdu::decode(&short).is_err(), "{pdu:?}");
    }
}

#[test]
fn header_checks() {
    let ok = Pdu::EndFrame { frame_id: 1 }.encode().unwrap();
    assert_eq!(
        Header::decode(&ok).unwrap(),
        Header {
            cmd_id: 0x0C,
            pdu_length: 12
        }
    );
    // Non-zero flags (MUST be zero).
    let mut f = ok.clone();
    f[2] = 1;
    assert!(matches!(Pdu::decode(&f), Err(Error::Invalid(_))));
    // pduLength below the header size.
    let mut s = ok.clone();
    s[4] = 7;
    assert!(matches!(Pdu::decode(&s), Err(Error::Invalid(_))));
    // pduLength beyond the buffer.
    let mut l = ok.clone();
    l[4] = 13;
    assert_eq!(Pdu::decode(&l), Err(Error::Truncated));
    // Unknown cmdId (0x14 is not defined): Unsupported, and the length lets a caller skip it.
    let mut u = ok;
    u[0] = 0x14;
    assert!(matches!(Pdu::decode(&u), Err(Error::Unsupported(_))));
    assert_eq!(Header::decode(&u).unwrap().pdu_length, 12);
}

#[test]
fn counts_larger_than_the_data_do_not_allocate() {
    // SolidFill claiming 0xFFFF rectangles in a PDU that holds none.
    let v = [0x04, 0, 0, 0, 0x10, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0xFF, 0xFF];
    assert_eq!(Pdu::decode(&v), Err(Error::Truncated));
    // CapsAdvertise claiming 0xFFFF capability sets.
    let v = [0x12, 0, 0, 0, 0x0A, 0, 0, 0, 0xFF, 0xFF];
    assert_eq!(Pdu::decode(&v), Err(Error::Truncated));
    // WireToSurface1 with bitmapDataLength far beyond the PDU.
    let mut v = Pdu::WireToSurface1(WireToSurface1 {
        surface_id: 1,
        codec: CodecId::Planar,
        pixel_format: PixelFormat::Xrgb8888,
        dest_rect: Rect16 {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        },
        bitmap_data: vec![],
    })
    .encode()
    .unwrap();
    let at = v.len() - 4;
    v[at..].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    assert_eq!(Pdu::decode(&v), Err(Error::Truncated));
}

#[test]
fn reserved_and_enumerated_fields_are_checked() {
    // MapSurfaceToOutput reserved field non-zero.
    let mut v = Pdu::MapSurfaceToOutput {
        surface_id: 1,
        output_origin_x: 0,
        output_origin_y: 0,
    }
    .encode()
    .unwrap();
    v[10] = 1;
    assert!(matches!(Pdu::decode(&v), Err(Error::Invalid(_))));
    // Unknown pixel format.
    let mut v = Pdu::CreateSurface {
        surface_id: 1,
        width: 1,
        height: 1,
        pixel_format: PixelFormat::Xrgb8888,
    }
    .encode()
    .unwrap();
    v[14] = 0x22;
    assert!(matches!(Pdu::decode(&v), Err(Error::Invalid(_))));
}

#[test]
fn decode_all_walks_concatenated_pdus_and_reports_the_bad_one() {
    let mut v = Pdu::EndFrame { frame_id: 1 }.encode().unwrap();
    v.extend(Pdu::EndFrame { frame_id: 2 }.encode().unwrap());
    assert_eq!(Pdu::decode_all(&v).unwrap().len(), 2);
    v.push(0);
    assert_eq!(Pdu::decode_all(&v), Err(Error::Truncated));
}

#[test]
fn frame_timestamp_fields_follow_the_diagram_order() {
    // DERIVED: no dump exists. 2.2.2.11 lists milliseconds, seconds, minutes, hours from bit 0;
    // 13:45:30.250 is 250 | 30 << 10 | 45 << 16 | 13 << 22.
    let t = rdpkit::egfx::FrameTime {
        milliseconds: 250,
        seconds: 30,
        minutes: 45,
        hours: 13,
    };
    assert_eq!(t.to_raw(), 0xFA | 0x1E << 10 | 0x2D << 16 | 0x0D << 22);
    assert_eq!(rdpkit::egfx::FrameTime::from_raw(t.to_raw()), t);
    assert_eq!(t.to_raw().to_le_bytes(), [0xFA, 0x78, 0x6D, 0x03]);
}
