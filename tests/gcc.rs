//! Row `rdp.gcc`. The vectors are the `userData` octets of the annotated dumps in MS-RDPBCGR
//! 4.1.3 (Conference Create Request, 307 octets) and 4.1.4 (Conference Create Response, 287).

use rdpkit::Error;
use rdpkit::gcc::{
    CS_MCS_MSGCHANNEL, ChannelDef, ClientBlock, ClientClusterData, ClientCoreData,
    ClientCoreOptional, ClientNetworkData, ClientSecurityData, ConferenceCreateRequest,
    ConferenceCreateResponse, SC_MCS_MSGCHANNEL, ServerBlock, ServerCoreData, ServerNetworkData,
    ServerSecurityData, UnknownBlock, decode_client_blocks, decode_server_blocks,
    encode_client_blocks, encode_server_blocks, pack_utf16, requests_message_channel,
    server_message_channel_id, with_server_selected_protocol,
};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

fn request_dump() -> Vec<u8> {
    hex("00 05 00 14 7c 00 01 81 2a 00 08 00 10 00 01 c0
         00 44 75 63 61 81 1c 01 c0 d8 00 04 00 08 00 00
         05 00 04 01 ca 03 aa 09 04 00 00 ce 0e 00 00 45
         00 4c 00 54 00 4f 00 4e 00 53 00 2d 00 44 00 45
         00 56 00 32 00 00 00 00 00 00 00 00 00 00 00 04
         00 00 00 00 00 00 00 0c 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 01 ca 01 00 00
         00 00 00 18 00 07 00 01 00 36 00 39 00 37 00 31
         00 32 00 2d 00 37 00 38 00 33 00 2d 00 30 00 33
         00 35 00 37 00 39 00 37 00 34 00 2d 00 34 00 32
         00 37 00 31 00 34 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 04
         c0 0c 00 0d 00 00 00 00 00 00 00 02 c0 0c 00 1b
         00 00 00 00 00 00 00 03 c0 2c 00 03 00 00 00 72
         64 70 64 72 00 00 00 00 00 80 80 63 6c 69 70 72
         64 72 00 00 00 a0 c0 72 64 70 73 6e 64 00 00 00
         00 00 c0")
}

fn response_dump() -> Vec<u8> {
    hex("00 05 00 14 7c 00 01 2a 14 76 0a 01 01 00 01 c0
         00 4d 63 44 6e 81 08 01 0c 0c 00 04 00 08 00 00
         00 00 00 03 0c 10 00 eb 03 03 00 ec 03 ed 03 ee
         03 00 00 02 0c ec 00 02 00 00 00 02 00 00 00 20
         00 00 00 b8 00 00 00 10 11 77 20 30 61 0a 12 e4
         34 a1 1e f2 c3 9f 31 7d a4 5f 01 89 34 96 e0 ff
         11 08 69 7f 1a c3 d2 01 00 00 00 01 00 00 00 01
         00 00 00 06 00 5c 00 52 53 41 31 48 00 00 00 00
         02 00 00 3f 00 00 00 01 00 01 00 cb 81 fe ba 6d
         61 c3 55 05 d5 5f 2e 87 f8 71 94 d6 f1 a5 cb f1
         5f 0c 3d f8 70 02 96 c4 fb 9b c8 3c 2d 55 ae e8
         ff 32 75 ea 68 79 e5 a2 01 fd 31 a0 b1 1f 55 a6
         1f c1 f6 d1 83 88 63 26 56 12 bc 00 00 00 00 00
         00 00 00 08 00 48 00 e9 e1 d6 28 46 8b 4e f5 0a
         df fd ee 21 99 ac b4 e1 8f 5f 81 57 82 ef 9d 96
         52 63 27 18 29 db b3 4a fd 9a da 42 ad b5 69 21
         89 0e 1d c0 4c 1a a8 aa 71 3e 0f 54 b9 9a e4 99
         68 3f 6c d6 76 84 61 00 00 00 00 00 00 00 00")
}

fn core_of(blocks: &[ClientBlock]) -> &ClientCoreData {
    match &blocks[0] {
        ClientBlock::Core(c) => c,
        other => panic!("not core: {other:?}"),
    }
}

fn request_with_width(width: u16) -> Vec<u8> {
    let mut req = ConferenceCreateRequest::decode(&request_dump()).unwrap();
    let ClientBlock::Core(c) = &mut req.blocks[0] else {
        panic!()
    };
    c.desktop_width = width;
    req.encode().unwrap()
}

#[test]
fn request_dump_decodes() {
    let dump = request_dump();
    assert_eq!(dump.len(), 307);
    let req = ConferenceCreateRequest::decode(&dump).unwrap();
    assert_eq!(req.blocks.len(), 4);
    let c = core_of(&req.blocks);
    assert_eq!(c.version, 0x0008_0004);
    assert_eq!((c.desktop_width, c.desktop_height), (1280, 1024));
    assert_eq!(c.color_depth, 0xCA01);
    assert_eq!(c.sas_sequence, 0xAA03);
    assert_eq!(c.keyboard_layout, 0x409);
    assert_eq!(c.client_build, 3790);
    assert_eq!(c.client_name, pack_utf16::<32>("ELTONS-DEV2").unwrap());
    assert_eq!(c.keyboard_type, 4);
    assert_eq!(c.keyboard_function_key, 12);
    assert_eq!(c.ime_file_name, [0u8; 64]);
    let o = &c.optional;
    assert_eq!(o.post_beta2_color_depth, Some(0xCA01));
    assert_eq!(o.client_product_id, Some(1));
    assert_eq!(o.serial_number, Some(0));
    assert_eq!(o.high_color_depth, Some(24));
    assert_eq!(o.supported_color_depths, Some(7));
    assert_eq!(o.early_capability_flags, Some(1));
    assert_eq!(
        o.client_dig_product_id,
        Some(pack_utf16::<64>("69712-783-0357974-42714").unwrap())
    );
    assert_eq!(o.connection_type, Some(0));
    assert_eq!(o.pad1octet, Some(0));
    assert_eq!(o.server_selected_protocol, Some(0));
    assert_eq!(o.desktop_physical_width, None);

    // CS_CLUSTER (0xC004): flags 0x0D is REDIRECTION_SUPPORTED with version value 3.
    assert_eq!(
        req.blocks[1],
        ClientBlock::Cluster(ClientClusterData {
            flags: 0x0D,
            redirected_session_id: 0
        })
    );
    assert_eq!(
        req.blocks[2],
        ClientBlock::Security(ClientSecurityData {
            encryption_methods: 0x1B,
            ext_encryption_methods: 0
        })
    );
    let ClientBlock::Network(n) = &req.blocks[3] else {
        panic!()
    };
    let names: Vec<_> = n.channels.iter().map(|c| c.name).collect();
    assert_eq!(names, [*b"rdpdr\0\0\0", *b"cliprdr\0", *b"rdpsnd\0\0"]);
    let options: Vec<_> = n.channels.iter().map(|c| c.options).collect();
    assert_eq!(options, [0x8080_0000, 0xC0A0_0000, 0xC000_0000]);
}

#[test]
fn request_dump_round_trips_byte_exact() {
    let dump = request_dump();
    let req = ConferenceCreateRequest::decode(&dump).unwrap();
    assert_eq!(req.encode().unwrap(), dump);
}

#[test]
fn response_dump_decodes() {
    let dump = response_dump();
    assert_eq!(dump.len(), 287);
    // The dump's connectPDU length (0x2a) is wrong; the decoder must not care.
    assert_eq!(dump[7], 0x2A);
    let rsp = ConferenceCreateResponse::decode(&dump).unwrap();
    assert_eq!(rsp.node_id, 31219);
    assert_eq!(rsp.tag, 1);
    assert_eq!(rsp.blocks.len(), 3);
    assert_eq!(
        rsp.blocks[0],
        ServerBlock::Core(ServerCoreData {
            version: 0x0008_0004,
            client_requested_protocols: Some(0),
            early_capability_flags: None
        })
    );
    assert_eq!(
        rsp.blocks[1],
        ServerBlock::Network(ServerNetworkData {
            mcs_channel_id: 1003,
            channel_ids: vec![1004, 1005, 1006]
        })
    );
    let ServerBlock::Security(s) = &rsp.blocks[2] else {
        panic!()
    };
    assert_eq!((s.encryption_method, s.encryption_level), (2, 2));
    assert_eq!(s.server_random.len(), 32);
    assert_eq!(&s.server_random[..4], &[0x10, 0x11, 0x77, 0x20]);
    assert_eq!(s.server_certificate.len(), 184);
    assert_eq!(&s.server_certificate[..4], &[1, 0, 0, 0]);
}

#[test]
fn response_re_encodes_with_the_true_connect_pdu_length() {
    let dump = response_dump();
    let rsp = ConferenceCreateResponse::decode(&dump).unwrap();
    let enc = rsp.encode().unwrap();
    // 15 octets of GCC response header + 264 of blocks = 279 = 0x117, a two-octet PER length.
    let mut want = dump[..7].to_vec();
    want.extend_from_slice(&[0x81, 0x17]);
    want.extend_from_slice(&dump[8..]);
    assert_eq!(enc, want);
    assert_eq!(ConferenceCreateResponse::decode(&enc).unwrap(), rsp);
}

#[test]
fn byte_order_is_little_endian_in_blocks_and_big_endian_in_per() {
    // desktopWidth 0x0102 is `02 01` on the wire. Offsets: 7 key + 2 PER length + 12 request
    // prefix and key + 2 PER length = 23, then 4 header + 4 version.
    let enc = request_with_width(0x0102);
    assert_eq!(&enc[23 + 8..23 + 10], &[0x02, 0x01]);
    assert_eq!(
        core_of(&ConferenceCreateRequest::decode(&enc).unwrap().blocks).desktop_width,
        0x0102
    );
    // The PER length of the blocks (284 = 0x011C) is big-endian: `81 1c`.
    assert_eq!(&enc[21..23], &[0x81, 0x1C]);
    // nodeID is stored big-endian, minus 1001: 31219 -> 0x760A.
    let rsp = ConferenceCreateResponse {
        node_id: 31219,
        tag: 1,
        blocks: vec![],
    };
    // Empty blocks: connectPDU is 15 octets, so a one-octet length; 7 + 1 + head 1 = 9.
    assert_eq!(&rsp.encode().unwrap()[9..11], &[0x76, 0x0A]);
}

#[test]
fn every_truncation_and_overlong_input_is_an_error() {
    let dump = request_dump();
    for n in 0..dump.len() {
        assert!(
            ConferenceCreateRequest::decode(&dump[..n]).is_err(),
            "request prefix {n}"
        );
    }
    let mut longer = dump.clone();
    longer.push(0);
    assert!(ConferenceCreateRequest::decode(&longer).is_err());

    let dump = response_dump();
    for n in 0..dump.len() {
        assert!(
            ConferenceCreateResponse::decode(&dump[..n]).is_err(),
            "response prefix {n}"
        );
    }
    let mut longer = dump.clone();
    longer.push(0);
    assert!(ConferenceCreateResponse::decode(&longer).is_err());
}

#[test]
fn foreign_gcc_pattern_is_rejected() {
    let mut dump = request_dump();
    dump[2] = 0x01; // t124Identifier
    assert!(matches!(
        ConferenceCreateRequest::decode(&dump),
        Err(Error::Unsupported(_))
    ));
    // A server key in a client request.
    let mut dump = request_dump();
    dump[19..23].copy_from_slice(b"McDn");
    assert!(ConferenceCreateRequest::decode(&dump).is_err());
    // Fragmented PER length.
    let mut dump = request_dump();
    dump[7] = 0xC1;
    assert_eq!(
        ConferenceCreateRequest::decode(&dump),
        Err(Error::Unsupported("fragmented PER length"))
    );
}

#[test]
fn malformed_blocks_are_errors_not_panics() {
    // Header says 3 octets, less than the header itself.
    assert!(decode_client_blocks(&[0x01, 0xC0, 0x03, 0x00]).is_err());
    // Header says 8 octets, one is present.
    assert_eq!(
        decode_client_blocks(&[0x01, 0xC0, 0x08, 0x00, 0x00]),
        Err(Error::Truncated)
    );
    // Only part of a header.
    assert_eq!(
        decode_client_blocks(&[0x01, 0xC0, 0x08]),
        Err(Error::Truncated)
    );
    // CS_CORE missing most of its fixed part.
    assert!(decode_client_blocks(&[0x01, 0xC0, 0x08, 0x00, 4, 0, 8, 0]).is_err());
    // CS_NET: 32 channels is above the limit of 31.
    let mut net = vec![0x03, 0xC0, 0x08, 0x00, 32, 0, 0, 0];
    assert!(decode_client_blocks(&net).is_err());
    // CS_NET: count says 1, body holds none.
    net[4] = 1;
    assert_eq!(decode_client_blocks(&net), Err(Error::Truncated));
    // CS_NET: count says 0, body holds one more octet.
    net[4] = 0;
    net.push(0);
    net[2] = 9;
    assert!(decode_client_blocks(&net).is_err());
    // CS_SECURITY with a trailing octet.
    assert!(decode_client_blocks(&[2, 0xC0, 13, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
    // SC_NET: count 3 with only one octet of the array after the second identifier.
    let net = [3, 0x0C, 13, 0, 0xEB, 3, 3, 0, 1, 0, 2, 0, 3];
    assert_eq!(decode_server_blocks(&net), Err(Error::Truncated));
    // SC_NET: count 2 followed by four spare octets, which is not a pad.
    let net = [3, 0x0C, 18, 0, 0xEB, 3, 2, 0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0];
    assert!(decode_server_blocks(&net).is_err());
    // SC_NET: count 3 followed by one spare octet.
    let net = [3, 0x0C, 15, 0, 0xEB, 3, 3, 0, 1, 0, 2, 0, 3, 0, 9];
    assert!(decode_server_blocks(&net).is_err());
    // SC_SECURITY: encryption on, serverRandomLen not 32.
    let sec = [
        2, 0x0C, 20, 0, 2, 0, 0, 0, 2, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0,
    ];
    assert!(decode_server_blocks(&sec).is_err());
    // SC_SECURITY: a certificate length that overruns the block.
    let sec = [
        2, 0x0C, 20, 0, 2, 0, 0, 0, 2, 0, 0, 0, 32, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0x7F,
    ];
    assert_eq!(decode_server_blocks(&sec), Err(Error::Truncated));
    // SC_CORE with a half-present optional field.
    assert!(decode_server_blocks(&[1, 0x0C, 10, 0, 4, 0, 8, 0, 0, 0]).is_err());
}

#[test]
fn encode_rejects_what_the_layout_forbids() {
    let mut core = core_of(
        &ConferenceCreateRequest::decode(&request_dump())
            .unwrap()
            .blocks,
    )
    .clone();
    // serverSelectedProtocol present but its predecessors cleared.
    core.optional = ClientCoreOptional {
        server_selected_protocol: Some(0),
        ..ClientCoreOptional::default()
    };
    assert!(encode_client_blocks(&[ClientBlock::Core(core)]).is_err());

    let too_many = ClientNetworkData {
        channels: vec![
            ChannelDef {
                name: *b"x\0\0\0\0\0\0\0",
                options: 0
            };
            32
        ],
    };
    assert!(encode_client_blocks(&[ClientBlock::Network(too_many)]).is_err());

    let bad_random = ServerSecurityData {
        encryption_method: 2,
        encryption_level: 2,
        server_random: vec![0; 31],
        server_certificate: vec![],
    };
    assert!(encode_server_blocks(&[ServerBlock::Security(bad_random)]).is_err());

    let huge = ClientBlock::Unknown(UnknownBlock {
        block_type: 0xC00A,
        data: vec![0; 65532],
    });
    assert_eq!(
        encode_client_blocks(&[huge]),
        Err(Error::TooLong("data block"))
    );
    let rsp = ConferenceCreateResponse {
        node_id: 1000,
        tag: 1,
        blocks: vec![],
    };
    assert!(rsp.encode().is_err());
}

#[test]
fn server_variants_round_trip() {
    let blocks = vec![
        ServerBlock::Core(ServerCoreData {
            version: 0x0008_0005,
            client_requested_protocols: Some(3),
            early_capability_flags: Some(8),
        }),
        // No encryption: no lengths, no random, no certificate.
        ServerBlock::Security(ServerSecurityData {
            encryption_method: 0,
            encryption_level: 0,
            server_random: vec![],
            server_certificate: vec![],
        }),
        // Even channel count: no pad.
        ServerBlock::Network(ServerNetworkData {
            mcs_channel_id: 1003,
            channel_ids: vec![1004, 1005],
        }),
        // Odd: pad added, block length a multiple of 4.
        ServerBlock::Network(ServerNetworkData {
            mcs_channel_id: 1003,
            channel_ids: vec![1004],
        }),
        ServerBlock::Unknown(UnknownBlock {
            block_type: 0x0C08,
            data: vec![1, 2, 3, 4],
        }),
    ];
    let enc = encode_server_blocks(&blocks).unwrap();
    assert_eq!(decode_server_blocks(&enc).unwrap(), blocks);
    let rsp = ConferenceCreateResponse {
        node_id: 1002,
        tag: 7,
        blocks,
    };
    assert_eq!(
        ConferenceCreateResponse::decode(&rsp.encode().unwrap()).unwrap(),
        rsp
    );
}

#[test]
fn full_optional_tail_round_trips() {
    let mut req = ConferenceCreateRequest::decode(&request_dump()).unwrap();
    let ClientBlock::Core(c) = &mut req.blocks[0] else {
        panic!()
    };
    c.optional.desktop_physical_width = Some(300);
    c.optional.desktop_physical_height = Some(200);
    c.optional.desktop_orientation = Some(90);
    c.optional.desktop_scale_factor = Some(100);
    c.optional.device_scale_factor = Some(180);
    let enc = req.encode().unwrap();
    assert_eq!(ConferenceCreateRequest::decode(&enc).unwrap(), req);
}

#[test]
fn per_length_limits() {
    // The two-octet PER determinant stops at 16383; the outer length here would exceed it.
    let big = ConferenceCreateRequest {
        blocks: vec![ClientBlock::Unknown(UnknownBlock {
            block_type: 0xC0F0,
            data: vec![0; 16379],
        })],
    };
    assert_eq!(big.encode(), Err(Error::TooLong("PER length")));
    // 124 octets of body: blocks length 128 needs the two-octet form.
    let small = ConferenceCreateRequest {
        blocks: vec![ClientBlock::Unknown(UnknownBlock {
            block_type: 0xC0F0,
            data: vec![0; 124],
        })],
    };
    let enc = small.encode().unwrap();
    assert_eq!(&enc[21..23], &[0x80, 0x80]);
    assert_eq!(ConferenceCreateRequest::decode(&enc).unwrap(), small);
}

/// MS-RDPBCGR 2.2.1.4.4 puts the pad on the sender: present for an odd count, absent for an even
/// one, value ignored. 3.2.5.3.4 asks a receiver only for enough data to extract `count`
/// identifiers, so a block without the odd pad, or with a spare pad after an even count, is read
/// (B3 of docs/notes/review-2026-12-02.md).
#[test]
fn server_network_pad_is_tolerated_either_way() {
    let want = |ids: &[u16]| {
        vec![ServerBlock::Network(ServerNetworkData {
            mcs_channel_id: 0x03EB,
            channel_ids: ids.to_vec(),
        })]
    };
    // Odd count, pad absent.
    let net = [3, 0x0C, 14, 0, 0xEB, 3, 3, 0, 1, 0, 2, 0, 3, 0];
    assert_eq!(decode_server_blocks(&net).unwrap(), want(&[1, 2, 3]));
    // Odd count, pad present with a non-zero value (ignored).
    let net = [3, 0x0C, 16, 0, 0xEB, 3, 3, 0, 1, 0, 2, 0, 3, 0, 0xAA, 0xBB];
    assert_eq!(decode_server_blocks(&net).unwrap(), want(&[1, 2, 3]));
    // Even count with a spare pad.
    let net = [3, 0x0C, 14, 0, 0xEB, 3, 2, 0, 1, 0, 2, 0, 0, 0];
    assert_eq!(decode_server_blocks(&net).unwrap(), want(&[1, 2]));
    // Even count, no pad: the canonical form.
    let net = [3, 0x0C, 12, 0, 0xEB, 3, 2, 0, 1, 0, 2, 0];
    assert_eq!(decode_server_blocks(&net).unwrap(), want(&[1, 2]));
    // The encoder still writes the canonical block.
    let enc = encode_server_blocks(&want(&[1, 2, 3])).unwrap();
    assert_eq!(enc, [3, 0x0C, 16, 0, 0xEB, 3, 3, 0, 1, 0, 2, 0, 3, 0, 0, 0]);
}

/// 2.2.1.4.3: with method and level both zero the two length words MUST NOT be present. The
/// sender is bound, not the receiver, so two zero words are skipped; any other trailing data is
/// still an error (B4).
#[test]
fn server_security_zero_method_tolerates_zero_length_words() {
    let none = vec![ServerBlock::Security(ServerSecurityData {
        encryption_method: 0,
        encryption_level: 0,
        server_random: Vec::new(),
        server_certificate: Vec::new(),
    })];
    let canonical = [2, 0x0C, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(decode_server_blocks(&canonical).unwrap(), none);
    let with_words = [
        2, 0x0C, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    assert_eq!(decode_server_blocks(&with_words).unwrap(), none);
    // Non-zero words, or a different amount of trailing data, stay errors.
    let mut bad = with_words;
    bad[12] = 0x20;
    assert!(decode_server_blocks(&bad).is_err());
    let short = [2, 0x0C, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert!(decode_server_blocks(&short).is_err());
    // Encoding still writes the canonical form.
    assert_eq!(encode_server_blocks(&none).unwrap(), canonical);
}

/// 3.2.5.3.4: the client ignores every field of the Conference Create Response but `userData`,
/// so a `tag` INTEGER of two octets decodes (B5). Zero or more than four octets is not read.
#[test]
fn response_tag_of_any_small_length_is_skipped() {
    let dump = response_dump();
    // The tag is `01 01` (length one, value one), right before the result and the user-data set.
    let at = dump
        .windows(5)
        .position(|w| w == [0x01, 0x01, 0x00, 0x01, 0xc0])
        .unwrap();
    let mut two = dump[..at].to_vec();
    two.extend_from_slice(&[0x02, 0x00, 0x01]);
    two.extend_from_slice(&dump[at + 2..]);
    let got = ConferenceCreateResponse::decode(&two).unwrap();
    let base = ConferenceCreateResponse::decode(&dump).unwrap();
    assert_eq!(got.tag, 0x01);
    assert_eq!(got.blocks, base.blocks);
    let mut zero = dump[..at].to_vec();
    zero.push(0x00);
    zero.extend_from_slice(&dump[at + 2..]);
    assert!(ConferenceCreateResponse::decode(&zero).is_err());
    let mut five = dump[..at].to_vec();
    five.extend_from_slice(&[0x05, 0, 0, 0, 0, 0x01]);
    five.extend_from_slice(&dump[at + 2..]);
    assert!(ConferenceCreateResponse::decode(&five).is_err());
}

/// A1: `serverSelectedProtocol` in the encoded Connect Initial user data is rewritten and
/// nothing else changes.
#[test]
fn server_selected_protocol_is_patched_in_encoded_user_data() {
    let original = request_dump();
    let same = with_server_selected_protocol(&original, 0).unwrap();
    assert_eq!(same, original, "the dump already carries PROTOCOL_RDP");
    let tls = with_server_selected_protocol(&original, 1).unwrap();
    assert_eq!(tls.len(), original.len());
    let diff: Vec<usize> = (0..tls.len()).filter(|i| tls[*i] != original[*i]).collect();
    assert_eq!(diff.len(), 1, "one octet differs");
    let req = ConferenceCreateRequest::decode(&tls).unwrap();
    assert_eq!(
        core_of(&req.blocks).optional.server_selected_protocol,
        Some(1)
    );
    // Without the field the protocol cannot be set; without a core block likewise.
    let mut short = ConferenceCreateRequest::decode(&original).unwrap();
    for b in &mut short.blocks {
        if let ClientBlock::Core(c) = b {
            c.optional = ClientCoreOptional::default();
        }
    }
    assert!(with_server_selected_protocol(&short.encode().unwrap(), 2).is_err());
    let none = ConferenceCreateRequest { blocks: Vec::new() }
        .encode()
        .unwrap();
    assert!(with_server_selected_protocol(&none, 0).is_err());
}

#[test]
fn message_channel_blocks_are_found() {
    let blocks = vec![
        ServerBlock::Unknown(UnknownBlock {
            block_type: SC_MCS_MSGCHANNEL,
            data: vec![0xEF, 0x03],
        }),
        ServerBlock::Network(ServerNetworkData {
            mcs_channel_id: 1003,
            channel_ids: Vec::new(),
        }),
    ];
    assert_eq!(server_message_channel_id(&blocks).unwrap(), Some(1007));
    assert_eq!(server_message_channel_id(&blocks[1..]).unwrap(), None);
    let bad = vec![ServerBlock::Unknown(UnknownBlock {
        block_type: SC_MCS_MSGCHANNEL,
        data: vec![1],
    })];
    assert!(server_message_channel_id(&bad).is_err());
    let client = vec![ClientBlock::Unknown(UnknownBlock {
        block_type: CS_MCS_MSGCHANNEL,
        data: vec![0; 4],
    })];
    assert!(requests_message_channel(&client));
    assert!(!requests_message_channel(&[]));
}

// ---------------------------------------------------------------------------------------------
// The PER wrapper derived from T.124 (01/2007) Parts 2 and 3 with X.691 (02/2021), ALIGNED variant.
// `PerWriter` is written from the X.691 clauses cited at each method, not from the dumps.
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct PerWriter {
    bits: Vec<bool>,
}

impl PerWriter {
    fn bit(&mut self, b: bool) -> &mut Self {
        self.bits.push(b);
        self
    }
    fn field(&mut self, value: u32, width: u32) -> &mut Self {
        for i in (0..width).rev() {
            self.bits.push(value >> i & 1 == 1);
        }
        self
    }
    fn align(&mut self) -> &mut Self {
        while self.bits.len() % 8 != 0 {
            self.bits.push(false);
        }
        self
    }
    fn octets(&mut self, o: &[u8]) -> &mut Self {
        self.align();
        for &b in o {
            self.field(u32::from(b), 8);
        }
        self
    }
    /// X.691 11.9.3.5 to 11.9.3.7: unconstrained length, one octet below 128, two below 16K.
    fn length(&mut self, n: usize) -> &mut Self {
        self.align();
        let n = u32::try_from(n).unwrap();
        if n < 128 {
            self.field(n, 8)
        } else {
            self.field(0x8000 | n, 16)
        }
    }
    /// X.691 30.5: `SimpleNumericString`, 4 bits per digit (0 to 9 map to 0 to 9), length 1..255
    /// as an 8-bit bit-field (range 255, X.691 11.5.7.1), the characters octet-aligned.
    fn numeric(&mut self, digits: &str) -> &mut Self {
        self.field(u32::try_from(digits.len() - 1).unwrap(), 8)
            .align();
        for c in digits.bytes() {
            self.field(u32::from(c - b'0'), 4);
        }
        self
    }
    /// X.691 24: an OBJECT IDENTIFIER is its BER contents behind an unconstrained length. The
    /// `Key` CHOICE bit (X.691 23) is written first: 0 selects `object`.
    fn oid_key(&mut self, contents: &[u8]) -> &mut Self {
        self.bit(false).length(contents.len()).octets(contents)
    }
    /// `Key` CHOICE bit 1 selects `h221NonStandard`, an OCTET STRING of 4..255 octets (range 252,
    /// an 8-bit bit-field, X.691 11.5.7.1), then the octets aligned (X.691 17).
    fn h221_key(&mut self, key: &[u8]) -> &mut Self {
        self.bit(true)
            .field(u32::try_from(key.len() - 4).unwrap(), 8)
            .octets(key)
    }
    fn finish_octets(&mut self) -> Vec<u8> {
        self.align();
        self.bits
            .chunks(8)
            .map(|c| c.iter().fold(0u8, |a, &b| a << 1 | u8::from(b)))
            .collect()
    }
}

/// `ConnectData` (T.124 Part 3): `t124Identifier` Key `object` {0 0 20 124 0 1}, then `connectPDU`.
fn connect_data(pdu: &[u8]) -> Vec<u8> {
    let mut w = PerWriter::default();
    w.oid_key(&[0x00, 0x14, 0x7C, 0x00, 0x01]).length(pdu.len());
    let mut out = w.finish_octets();
    out.extend_from_slice(pdu);
    out
}

fn client_blocks_of(dump: &[u8]) -> Vec<u8> {
    dump[23..].to_vec()
}

/// The request RDP sends, built field by field from the ASN.1 of `ConferenceCreateRequest`.
fn derived_request(blocks: &[u8]) -> Vec<u8> {
    let mut w = PerWriter::default();
    w.bit(false).field(0, 3); // ConnectGCCPDU: extension bit, index 0 of 8 (X.691 23)
    w.bit(false); // ConferenceCreateRequest extension bit (X.691 19.1)
    w.field(0b0000_0001, 8); // eight optional components, only userData present (19.2)
    w.bit(false).bit(false).numeric("1"); // ConferenceName: extension, text absent, numeric "1"
    w.bit(false).bit(false).bit(false); // locked, listed, conductible: FALSE (X.691 12)
    w.bit(false).bit(false); // TerminationMethod: extension bit, automatic (X.691 14)
    w.length(1); // userData SET OF: one element (X.691 20.6, 11.9)
    w.bit(true); // value present
    w.h221_key(b"Duca");
    w.length(blocks.len()).octets(blocks);
    connect_data(&w.finish_octets())
}

#[test]
fn request_wrapper_is_the_x691_encoding_of_the_t124_asn1() {
    let dump = request_dump();
    let blocks = client_blocks_of(&dump);
    let derived = derived_request(&blocks);
    // The derivation reproduces the 4.1.3 dump octet for octet.
    assert_eq!(derived, dump);
    // And the encoder agrees with it.
    let req = ConferenceCreateRequest::decode(&derived).unwrap();
    assert_eq!(req.encode().unwrap(), derived);
}

#[test]
fn response_wrapper_is_the_x691_encoding_of_the_t124_asn1() {
    let dump = response_dump();
    let blocks = dump[dump.len() - 264..].to_vec();
    let mut w = PerWriter::default();
    w.bit(false).field(1, 3); // ConnectGCCPDU index 1: conferenceCreateResponse
    w.bit(false).bit(true); // ConferenceCreateResponse: extension bit, userData present
    w.align().field(0x760A, 16); // nodeID less 1001 (range 64535: two aligned octets)
    w.length(1).octets(&[1]); // tag INTEGER 1 (X.691 13.2.4)
    w.bit(false).field(0, 3); // result: extension bit, success (X.691 14)
    w.length(1); // userData SET OF: one element
    w.bit(true);
    w.h221_key(b"McDn");
    w.length(blocks.len()).octets(&blocks);
    let derived = connect_data(&w.finish_octets());
    let resp = ConferenceCreateResponse::decode(&derived).unwrap();
    assert_eq!(resp.node_id, 0x760A + 1001);
    assert_eq!(resp.tag, 1);
    // The dump has the same octets after its (wrong, ignored) connectPDU length.
    assert_eq!(&derived[10..], &dump[9..]);
    assert_eq!(resp.encode().unwrap(), derived);
}

#[test]
fn request_decoder_reads_general_per_not_a_pattern() {
    let dump = request_dump();
    let blocks = client_blocks_of(&dump);
    let want = ConferenceCreateRequest::decode(&dump).unwrap();
    let mut w = PerWriter::default();
    w.bit(false).field(0, 3).bit(false);
    // convenerPassword, password, conductorPrivileges, conductedPrivileges, nonConductedPrivileges,
    // conferenceDescription, callerIdentifier, userData all present.
    w.field(0xFF, 8);
    w.bit(false).bit(true).numeric("123456"); // name with text
    w.align().field(2, 8); // SimpleTextString length (range 256, one aligned octet)
    w.field(u32::from(b'h'), 8).field(u32::from(b'i'), 8); // 8 bits per character (FROM 0..255)
    w.bit(false).bit(false).numeric("42"); // convenerPassword: numeric only
    w.bit(false).bit(false).numeric("7"); // password
    w.bit(true).bit(false).bit(true); // locked, listed, conductible
    w.bit(false).bit(true); // TerminationMethod manual
    w.length(2); // conductorPrivileges: two entries
    w.bit(false).field(0, 3).bit(false).field(4, 3);
    w.length(1).bit(false).field(2, 3); // conductedPrivileges
    w.length(0); // nonConductedPrivileges: empty
    w.align().field(1, 8).field(0x0041, 16); // conferenceDescription: TextString, 16 bits a char
    w.align().field(0, 8); // callerIdentifier: empty
    // userData: an unrelated object-keyed set without a value first, then the Duca set.
    w.length(2);
    w.bit(false).bit(false).length(2).octets(&[0x2A, 0x03]);
    w.bit(true).h221_key(b"Duca");
    w.length(blocks.len()).octets(&blocks);
    let got = ConferenceCreateRequest::decode(&connect_data(&w.finish_octets())).unwrap();
    assert_eq!(got, want);
}

#[test]
fn request_decoder_refuses_what_it_cannot_read() {
    let dump = request_dump();
    let blocks = client_blocks_of(&dump);
    let build = |f: &dyn Fn(&mut PerWriter)| {
        let mut w = PerWriter::default();
        f(&mut w);
        connect_data(&w.finish_octets())
    };
    // ConnectGCCPDU extension bit set.
    let got = build(&|w| {
        w.bit(true).field(0, 3);
    });
    assert!(matches!(
        ConferenceCreateRequest::decode(&got),
        Err(Error::Unsupported(_))
    ));
    // A conferenceCreateResponse where a request is expected.
    let got = build(&|w| {
        w.bit(false).field(1, 3);
    });
    assert!(matches!(
        ConferenceCreateRequest::decode(&got),
        Err(Error::Unsupported(_))
    ));
    // No userData in the presence bitmap.
    let got = build(&|w| {
        w.bit(false).field(0, 3).bit(false).field(0, 8);
        w.bit(false).bit(false).numeric("1");
        w.field(0, 3).field(0, 2);
    });
    assert!(matches!(
        ConferenceCreateRequest::decode(&got),
        Err(Error::Unsupported(_))
    ));
    // A user-data set that is not Duca.
    let got = build(&|w| {
        w.bit(false).field(0, 3).bit(false).field(1, 8);
        w.bit(false).bit(false).numeric("1");
        w.field(0, 3).field(0, 2);
        w.length(1).bit(true).h221_key(b"McDn");
        w.length(blocks.len()).octets(&blocks);
    });
    assert!(matches!(
        ConferenceCreateRequest::decode(&got),
        Err(Error::Unsupported(_))
    ));
    // A non-digit in the conference name is refused: the digit nibble of the dump's name.
    let mut bad = request_dump();
    let at = bad.windows(2).position(|w| w == [0x00, 0x10]).unwrap() + 1;
    bad[at] = 0xF0;
    assert!(ConferenceCreateRequest::decode(&bad).is_err());
}

#[test]
fn response_tag_at_or_above_128_is_a_two_octet_integer() {
    let dump = response_dump();
    let mut resp = ConferenceCreateResponse::decode(&dump).unwrap();
    resp.tag = 0x80;
    let wire = resp.encode().unwrap();
    // INTEGER 128 needs a leading zero octet in two's complement (X.691 13.2.4, X.690 8.3).
    assert_eq!(&wire[12..15], &[0x02, 0x00, 0x80]);
    assert_eq!(ConferenceCreateResponse::decode(&wire).unwrap().tag, 0x80);
}
