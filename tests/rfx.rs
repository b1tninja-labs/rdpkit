//! Row `rdp.rfx`, first half: `RemoteFX` framing, RLGR entropy decoding and dequantisation.
//!
//! The vectors are the MS-RDPRFX examples, copied verbatim: 4.2.2 (encode header messages),
//! 4.2.3 (encode data messages) and 4.2.4.1 (a tileset with one 64 x 64 tile), checked against the
//! entropy-decoded Y component of 4.2.4.2.1 and the LL3 and HL3 dumps of 4.2.4.3.1. Tests named
//! `..._derived` use vectors worked out by hand from the pseudo-code; no specification vector
//! exists for them. The inverse DWT, colour conversion and the tileset-to-pixels function are not
//! built (`docs/notes/rfx.md`), so no test covers them.

#![allow(clippy::too_many_lines)]

/// MS-RDPRFX 4.2.3 encode data messages, verbatim.
const DATA_423: &[&str] = &[
    "c4cc0e0000000100000000000100c6cc170000000100cd010000000000400040",
    "00c1ca0100c7ccd90300000100c2ca0000515001400100be0300006666778898",
    "c3cabe0300000000000000000026013d01480119821d10629d28852ca214b288",
    "52ca214b28852ca214b28852ca214b28852ca214b28852ca214b28852ca214b2",
    "8852ca214b28852ca214b28852ca214b28852ca214b28852ca214b28852ca214",
    "b28852ca214b28852ca214b00020f4400cc11e202622203323c423888650f122",
    "684c918510344c8478a20d13211e290689908f148344f423c520d13d08f14834",
    "4f423c520d13d08f148344f423c520d13d08f148344f423c520d13d08f148344",
    "f423c520000847701502e07fe49dc25171f499c957ff32879d17d6506e062fac",
    "a09c0c5f59413818beb28270317d65000010ff9c3341f1c4b03cffa215bd7bea",
    "869b5ffc788cf5eda868dafd3c457af4d4346d7e9e22bd7a6a1a36bf4f115ebd",
    "350d1b5fa788af5e9a868dafd3c457af4d4346d7e9e22030001b047f04315fc2",
    "94af05295e0a52bc14a578292578292578292568524af0524af0524ad0a495e0",
    "a495e0a495a1492bc1492bc1492b4292578292578292568524af0524af0524ad",
    "0a495e0a495e0a495a1492bc1492bc1492b429257829257800020f0200ac13fc",
    "c00a20102b27f980b008aa3d608c0b24ff3080c0aa13fcc20305909fe610182c",
    "84ff308182c84ff308182c84ff310305909fffd840605909fe6101816427f984",
    "060b213fcc20305909fe610305909fe610305909fe620000421500101501fe20",
    "84d5010a8ff140337817f9c203830178e101c100bc7080e0805e384070402f1c",
    "203820178e10000087d50870ef81a2d8fffffffbd12d4ea6ce20a4ef0578353a",
    "9b388293bc15e0d4ea66710527782bc129d4cce20a4ef0578253a999c4149de0",
    "af04a7533388293bc15e094ea66710527782bc0018001bfc11c10f4ac14f4ac1",
    "4f4aa14d95429e95429e95429b2a853d2a853d2a8536550a7a550a7a550a6caa",
    "14f4aa14f4aa14d95429e95429e95429b2a853d2a853d2a8536550a7a550a7a5",
    "50a6caa14f4aa14f4aa14d95429e95429e95429b2a800041e3803fe2099c0022",
    "0703e1267006071f04670061df0267000c3bfe013380061dff0099c0030eff80",
    "4ce001877fc0267000c3bfe013380061dff0099c0030eff804ce001877fc0267",
    "000c3bfe013380061dff0099c0030eff804ce001877fc026700000083c201ff1",
    "00f0050293843d20f05281c7ffffea54018005f54a803000b6a54018005f54a8",
    "03000bea950060016d4a80300000223fba08102b1ff2203e499c1f6e0f5a0ffb",
    "1846ae279b83cb41f31846ae279b83c5a0f98c22d7138dc1e2d07cc6116b89c6",
    "e0f1683e6308b5c4e37078b41f31845ae271b83c5a0f98c22d713083c000c5cc",
    "080000000100",
];
/// MS-RDPRFX 4.2.4.1 input `TS_RFX_TILESET`, verbatim.
const TILESET_4241: &[&str] = &[
    "c7cc3e0b00000100c2ca0000515001400100230b00006666778898c3ca230b00",
    "0000000000000000ae03cf039303c00101154899c741a1126811dc222974effd",
    "2092e04ea8693bfd4183bf28530c1fe2540c777ca3057c30d09ce809391a5dff",
    "e2012213809087d29ffdfd50090d24a08fabfe3c0484c69cdef880c32250af4c",
    "2a7ffee05ca9528a067d3d090365a3afd2611f7204508d3e164a3ffffd414287",
    "243706172e56059c1cb3846afffb438ba37a324328e11f5054fccaa5dfff0804",
    "481561d97643f82a07e965f7c6892d40a1c3358df5edf591ae2fcc01ce0348c0",
    "8d63f4fd50202d0c9bb08d13c08a09521b026e423bd0134e840126886a048434",
    "2aa500ba544858ea5402b41da7fa4782ec7a77fd0092666204a69bfff680c069",
    "01c23e9014202ffc409659580cb11368202eb5f5dffff8fc5688602453b54146",
    "5ff8f17ede4a0897e055038fe5756103f2e19001a28e88049805936bffeac060",
    "a1880449bff7ff8cb4599080306453fff5c448dadacb80386157b2af00e87b46",
    "e6d802038a0618143283d08aeebc81b428c47ff9a1690091c551fffe3fe9f170",
    "302410a7cb1f8a2493ed83003620d150e7d8ad5820092280d0ca5d1ad7f16075",
    "2af2d7f8c0324586004301fe80f7428174844ca1604ccb1458014d18a1aa470e",
    "111a407d4102e330cd338134064683a2471c04aa2012a28b81c49ca02e0632f8",
    "868501e870f946096abfe0f5a4c878e7d2970bbc3c97ffd54094b2c11818111f",
    "43c118c3837f9a31c48e7056daf617ded1020d422113dc3a3c409ef40143ea0c",
    "4673a27b0c80ffe4ad2e09b463b08c5459faac76361005f098888342002071cc",
    "c1a9973e5a0d04509223200d0a1c57d7ff10f2030f581ba511f8f1b412db1a48",
    "561fe3c750e916b4bcb04093eab55b2ffc500a6fcc25e006ab5f24fe8bcb4243",
    "7e690225c738006ee580a8a43044158fe90cd3a6c214344afe037f06a5910254",
    "f1a1a153bf11f28f8367800908123ffd4491c28330500702824d31340641796f",
    "f0cc0379002c0524ec8d2915af44c8eb4fe1fdf141488108affe5148cee7f9b6",
    "0a308311f00c3bd2a62424ef25fa5a3e923e790e3561c8aa1c2e9a277ffff07d",
    "305bbc91fffe43242866a77099286e2b182bd4a1773b969ff7ebbe1f04347584",
    "31424c65aa0950a0c45131d3263a1bf46e4a4e172584787d2c3f4618ca5ff9e5",
    "382fd8719494e2cca315b0daa9cb58e41877938a51c623c44e6dd9141e9b8dbc",
    "cb9dc41805f5a929f86d2938c744e53acdba61984a5702964202d93711de2dd4",
    "3ffe61e733d7894addb03447f4dcadaac99d7e6d4bccdc178957fdbb3775475a",
    "ec2c6e3c159254642cab9eab2bdd3c66a08f475e931a3716f489230000b03356",
    "fa141eff487a7e0f101ff491c8105684ff08ecb4ac0e0fffadc5e01a2f82049f",
    "91c20efe483679014214fffe30f00818f181459a60c179f0141210ceea315aff",
    "fc2013822fc9021f81cb00e110d2b4be87ffb01e2781b704063cc204f6060e28",
    "bc40bf121e86d46a7f181b96854c1680df2ca58d86a34a8ab41ba138a9d5ffff",
    "ea0620d2951ef42fb2120e61784a17525de4251ffec0b31fffffec0282809041",
    "88de482c42520b2f437e5078f2677841343dc80f67a1eb21fec01f2260416c00",
    "924b6010d00d0135050e87a2a05d1fa3af7ff1be8fcda5001c104015768105ef",
    "ee0060840099404a8217e9fcc47ffffd04800606dcafa77e9475740100e09100",
    "857f8ed60b202130ca628e0704e945405f474a301541cbdffffcbfc3b4466a01",
    "40d0a73418241c2a45fea8050861fda8807101259cc1471737027a15fff30145",
    "7fd680608367f89d2ff4dd8c30015142bc437a6b9f841e0048c1e0b7e07e99f2",
    "4ae9400281c300243ac5520f91c868254099a4251a04d0a291ddeb9300214924",
    "8b40753814a1fd3f8825bf3200e319fcb9f86f81c001b3932009082584e134d4",
    "1b488811a01559d70781813ba1402e2f487009c476490f2e502e4619a416a21b",
    "84a28958fc4f3f40904ca301320902809c91132cbade5d99f2ffff3d5a1fa902",
    "908ff308bd01f8d02a95410c400a20c4d4cc6b0ff080b15d283d08c2f8310249",
    "881428ede8863b009f95063715a459c880b610f0e5b81800561cff95210e7f2b",
    "c5085910e146318dece0a199bb21fffe3010d005e30850fcf30e008d688e07a6",
    "803442ed1f8800f08a21aef7fb8028860fffff82ea479591e00401440c29ff0e",
    "33e8c0540423fc815bf03c07107030d8216fefde460943fa5fff0d7230dd00db",
    "e44824970846b149c44d801260ffa4a6fff68c00400502b40ff03efc84388194",
    "8bfe49efc010498828a21c2a8b64d486d7ffffffeb916b111000694cbfb41cd8",
    "00071680600a1c8242278243c90a64205a5f4ebf8c388236020772790723b4bb",
    "575fe804dd39e90795be042bdd8e22dc142c61a3a9cd4f825da044dff496fff5",
    "2bfffe0119d2a29e43a57ff04c4c2b3c33e255ff0406292c0d225d7c93ba18af",
    "f932a6c3994679e306a6388b92224bdb1b3620b06c20ce3742e166d44934428b",
    "fa9c1299dc0687fa46f82f04a9d88207a6300fc0df35e890f0ffffa8e0d70260",
    "1ac32028a231293ceb04a5dd480e82a4b656220657e0da1027310e1177fe0260",
    "1648818c0d05177fcbbb7e252a41fd8a7fc9367ce0987e92ef7e0603133e203a",
    "bf4cc30f2e8074bf393cf0a6b2e93f41551f2cf5d27e8cae4eaa613cbc3fc4c7",
    "36dc23c8b852e28a80180000b246a2560d1294aabd0107fffa340c5ff80c1250",
    "afd6d18940a4ffe0cec449259dc1ff7e60245dcc10c0be5a12d3c3fe2d407c28",
    "9e7101d26e860bc8f29b45084c04527ef27ed9cc0b1c2080aeaffeb06d23f241",
    "e32e20114b7489ddffa838a3958215f0d0d5f1928eeec02681e947ffee0d2034",
    "313aef40b22947197f0427f1908509867d42e2545d5fe80ed02caa16bf04a7f8",
    "a2460b087a79e928627c33f40b1482fa61ebc1ff4ca4117f036844c11f813a6c",
    "7795022b5380e5101e90e8fd1fa6400b13ff4e4d7f52e8af9ac1800f0a14023c",
    "c00913e7dcc01a28a0e4838e0388d5af1abd9100b74ebadff8dbcc0243c4142a",
    "3fc80d091c44f4013cca285680a68500ea3e8feb9ffc6e07c4e03078a01e6f54",
    "7851ff564a0147024c213bfb900acc1dd247fffc701822c0b92fe97f91d3662f",
    "802c24a7fa8451ab6b7200ab3304cf43ff1751840c0150108f90344144848e08",
    "1904485084383d0252f97cd2d01f1342a02141c402023d09c8fd607d354f7fff",
    "f9976ad800c3830009504b908ac7944d47c16232282409522e2e1c9644a009c8",
    "ce64a91c190e523e3e1993a0362622089a00dd663a93d589d14006d4a822737b",
    "3d3fe30494ffffffff0c5677ace0c4061fb8a580fd681c321603de712a3d1419",
    "bec288d924925fc5900a85c23f8703a82617c406861287760a4816ed9693ec1b",
    "3073e81a3fff4dce40f30c514b849e672b15401aa0fc100fd8813587ff980f40",
    "00bac071e2001828b382cc806aa043ff2dd6048a68fffffffc1af31a2a06c001",
    "400c30c1d0d74fcb741f07d3b40d8898eada9fce2b3c55b34014ffffffeadb9b",
    "92d868080b410926408cf1b09a98c0808bf03de7ec19682103297fe16d4c0f01",
    "d151011a502a592780c16e33f180e14908e917ffffff805a1010365ecaf83a00",
    "1eb0068401f3071b4ac01e21438ea55577c7657cc2df5e0c4220d24861c81c65",
    "f8fe4c88711f825081a35409132852f5e082c3067ffa2ccff8f47ffffd0149a4",
    "b8de6284feed651f3c3cb25076305b03c008a66490c8cd146e69467ac61c87d7",
    "487b49052d5e7fcb67f0d90d1e9e53b764a5a5103906113fb1a9a6e84d4777da",
    "437689450970c2380f096fe72d823507fe64182eb80442548043126c9a55c90a",
    "a0794752652aff5011c94efe5b30a4e83063ff21121bdc1c0141511ffffac3e3",
    "55f166e2d5785efa4df261012615a9f9d9324190364eaee30b16568c6e425dd8",
    "1efe1d403a509f0914eb6e487a91887b7d8f724239b01c6518238b603000",
];

use rdpkit::Error;
use rdpkit::rfx::{
    Band, Message, Quant, Rlgr, TILE_COEFFS, decode_subbands, decode_tile_subbands, parse_message,
    parse_messages, rlgr_decode,
};

fn unhex(s: &[&str]) -> Vec<u8> {
    let joined: String = s.concat();
    (0..joined.len() / 2)
        .map(|i| u8::from_str_radix(&joined[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn hex(s: &str) -> Vec<u8> {
    unhex(&[s])
}

/// MS-RDPRFX 4.2.2 encode header messages (sync, context, codec versions, channels), verbatim.
fn header_422() -> Vec<u8> {
    hex(concat!(
        "c0cc0c000000caacccca0001",
        "c3cc0d00000001ff00400028a8",
        "c1cc0a00000001010001",
        "c2cc0c000000010040004000"
    ))
}

fn tileset_4241() -> Vec<u8> {
    unhex(TILESET_4241)
}

/// The tileset of 4.2.4.1 and its only tile.
fn tileset_message(buf: &[u8]) -> rdpkit::rfx::TileSet<'_> {
    match parse_message(buf).unwrap().0 {
        Message::TileSet(t) => t,
        other => panic!("not a tileset: {other:?}"),
    }
}

// Quantisation factors of the 4.2.3 and 4.2.4.1 examples: `66 66 77 88 98`.
fn example_quant() -> Quant {
    Quant {
        ll3: 6,
        lh3: 6,
        hl3: 6,
        hh3: 6,
        lh2: 7,
        hl2: 7,
        hh2: 8,
        lh1: 8,
        hl1: 8,
        hh1: 9,
    }
}

#[test]
fn spec_4_2_2_header_messages_parse() {
    let header = header_422();
    let msgs = parse_messages(&header).unwrap();
    assert_eq!(msgs.len(), 4);
    assert_eq!(msgs[0], Message::Sync);
    let Message::Context(c) = &msgs[1] else {
        panic!("context expected")
    };
    // 4.2.2 annotates: video mode (flags 0), cct 1, xft 1, et RLGR3 (4), qt 1, tile size 64.
    assert_eq!(
        (c.ctx_id, c.tile_size, c.flags, c.cct, c.xft, c.et, c.qt),
        (0, 64, 0, 1, 1, 4, 1)
    );
    assert_eq!(msgs[2], Message::CodecVersions(vec![(1, 0x0100)]));
    let Message::Channels(ch) = &msgs[3] else {
        panic!("channels expected")
    };
    assert_eq!(ch.len(), 1);
    assert_eq!((ch[0].channel_id, ch[0].width, ch[0].height), (0, 64, 64));
}

#[test]
fn context_properties_are_packed_from_the_low_bit() {
    // Convention-sensitive: `28 a8` read little-endian is 0xa828. Reading the fields from the
    // most significant bit instead gives flags 1 and et 5, which the 4.2.2 annotation contradicts.
    let mut m = header_422();
    let at = 12 + 11; // the properties word of the context block
    assert_eq!(&m[at..at + 2], &[0x28, 0xa8]);
    // Set CODEC_MODE (flags bit 1) and keep everything else.
    m[at] |= 0x02;
    let Message::Context(c) = parse_message(&m[12..25]).unwrap().0 else {
        panic!("context expected")
    };
    assert_eq!((c.flags, c.cct, c.xft, c.et, c.qt), (2, 1, 1, 4, 1));
}

#[test]
fn spec_4_2_3_data_messages_parse() {
    let buf = unhex(DATA_423);
    assert_eq!(buf.len(), 0x406);
    let msgs = parse_messages(&buf).unwrap();
    assert_eq!(msgs.len(), 4);
    assert_eq!(
        msgs[0],
        Message::FrameBegin {
            frame_idx: 0,
            num_regions: 1
        }
    );
    let Message::Region(r) = &msgs[1] else {
        panic!("region expected")
    };
    // 4.2.3 annotates regionFlags as 0x0d, but its dump has the octet 0xcd. Only bit 0 (`lrf`)
    // is defined, and it is set in both; the parser keeps the raw octet.
    assert_eq!(r.region_flags, 0xcd);
    assert_eq!(r.region_flags & 1, 1);
    assert_eq!(r.num_tilesets, 1);
    assert_eq!(r.rects.len(), 1);
    assert_eq!(
        (
            r.rects[0].x,
            r.rects[0].y,
            r.rects[0].width,
            r.rects[0].height
        ),
        (0, 0, 64, 64)
    );
    let Message::TileSet(t) = &msgs[2] else {
        panic!("tileset expected")
    };
    assert!(t.last);
    assert_eq!(t.entropy, Rlgr::Rlgr3);
    assert_eq!(t.quants, vec![example_quant()]);
    assert_eq!(t.tiles.len(), 1);
    let tile = &t.tiles[0];
    assert_eq!((tile.x_idx, tile.y_idx), (0, 0));
    assert_eq!(
        (tile.y_data.len(), tile.cb_data.len(), tile.cr_data.len()),
        (294, 317, 328)
    );
    // The annotation of 4.2.3 prints tilesDataSize as `df 03 00 00` = 991, but the dump holds
    // `be 03 00 00` = 958, which is the tile block's length and what the parser checks.
    assert_eq!(t.tiles_data_size, 958);
    assert_eq!(msgs[3], Message::FrameEnd);
}

#[test]
fn spec_4_2_4_1_tileset_parses() {
    let buf = tileset_4241();
    assert_eq!(buf.len(), 2878);
    let t = tileset_message(&buf);
    assert_eq!(t.entropy, Rlgr::Rlgr3);
    assert_eq!(t.quants, vec![example_quant()]);
    assert_eq!(t.tiles_data_size, 2851);
    let tile = &t.tiles[0];
    assert_eq!(
        (tile.y_data.len(), tile.cb_data.len(), tile.cr_data.len()),
        (942, 975, 915)
    );
}

#[test]
fn quant_nibbles_are_low_first() {
    // Convention-sensitive: `98` is HL1 = 8 (low nibble) and HH1 = 9 (high nibble).
    let q = example_quant();
    let buf = tileset_4241();
    assert_eq!(tileset_message(&buf).quants[0], q);
    assert_eq!((q.hl1, q.hh1), (8, 9));
}

#[test]
fn rlgr3_decodes_the_spec_y_component() {
    // 4.2.4.2.1: rows of the entropy-decoded Y component of the tile in 4.2.4.1.
    let buf = tileset_4241();
    let t = tileset_message(&buf);
    let mut c = vec![0i16; TILE_COEFFS];
    rlgr_decode(Rlgr::Rlgr3, t.tiles[0].y_data, &mut c).unwrap();
    assert_eq!(&c[0..16], &[0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        &c[0x60..0x70],
        &[1, 0, 2, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(
        &c[0x70..0x80],
        &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]
    );
    assert_eq!(
        &c[0x440..0x450],
        &[0, 0, 0, 0, 0, 0, 0, 0, 1, 0, -1, -1, 0, 0, -1, -1]
    );
    assert_eq!(
        &c[0xF00..0xF10],
        &[0, 0, -2, -2, 1, 0, -1, -2, 0, -1, 8, 6, 3, 0, -1, -6]
    );
    assert_eq!(
        &c[0xFC0..0xFD0],
        &[
            -1, 1, -1, -14, 3, 0, -7, -4, 50, -13, -11, 34, -26, -23, -3, -1
        ]
    );
    assert_eq!(
        &c[0xFF0..0x1000],
        &[
            15, -31, 20, -26, 142, -18, -23, -95, 69, -7, -13, -9, 5, 18, -38, -18
        ]
    );
}

#[test]
fn subbands_match_the_spec_ll3_and_hl3_dumps() {
    // 4.2.4.3.1.1 (LL3) and 4.2.4.3.1.2 (HL3), the 11.5 fixed-point dumps: LL3 is differentially
    // decoded and then dequantised, HL3 only dequantised.
    let buf = tileset_4241();
    let t = tileset_message(&buf);
    let s = decode_subbands(Rlgr::Rlgr3, t.tiles[0].y_data, &t.quants[0]).unwrap();
    assert_eq!(s.len(), TILE_COEFFS);
    let ll3 = Band::Ll3.offset();
    assert_eq!(
        &s[ll3..ll3 + 8],
        &[-32, 0, -32, -480, -384, -384, -608, -736]
    );
    assert_eq!(
        &s[ll3 + 8..ll3 + 16],
        &[864, 448, 96, 1184, 352, -384, -480, -512]
    );
    assert_eq!(
        &s[ll3 + 56..ll3 + 64],
        &[1888, 1664, 1248, 960, 1120, 1696, 480, -96]
    );
    let hl3 = Band::Hl3.offset();
    assert_eq!(&s[hl3..hl3 + 8], &[0, 0, -64, -64, 32, 0, -32, -64]);
    assert_eq!(&s[hl3 + 8..hl3 + 16], &[0, -32, 256, 192, 96, 0, -32, -192]);
    assert_eq!(
        &s[hl3 + 56..hl3 + 64],
        &[256, -96, 96, -160, -128, -32, -160, -64]
    );
}

#[test]
fn tile_subbands_carry_the_tile_position() {
    let buf = tileset_4241();
    let t = tileset_message(&buf);
    let d = decode_tile_subbands(&t, &t.tiles[0]).unwrap();
    assert_eq!((d.x, d.y), (0, 0));
    assert!(d.planes.iter().all(|p| p.len() == TILE_COEFFS));
}

// DERIVED vectors: no specification vector exists for these. They were worked out on paper from
// the pseudo-code of 3.1.8.1.7.3.1, starting from k = 1, kp = 8, kr = 1, krp = 8.

#[test]
fn rlgr1_run_then_golomb_rice_derived() {
    // bits 1 1 0 0 1 | 1 1 1 0: no escape, run bits "1" -> one zero; sign 0; GR code "0" then
    // remainder bit "1" -> magnitude 1 + 1 = 2, so +2. That GR code had vk = 0, so kr falls from
    // 1 to 0 and k (from kp = 8 - 6) to 0: Golomb-Rice mode with kr = 0. "1 1 1 0" is vk = 3 and
    // no remainder bits, mag 3 = 2 * 2 - 1, so -2.
    let mut out = [0i16; 3];
    rlgr_decode(Rlgr::Rlgr1, &[0b1100_1111, 0b0000_0000], &mut out).unwrap();
    assert_eq!(out, [0, 2, -2]);
    // Sign bit set: the second term is -2.
    let mut out = [0i16; 2];
    rlgr_decode(Rlgr::Rlgr1, &[0b1110_1000], &mut out).unwrap();
    assert_eq!(out, [0, -2]);
}

#[test]
fn rlgr3_pair_width_is_the_bit_length_derived() {
    // Convention-sensitive. After "1 1 0 0 1" (0, +2) the coder is in Golomb-Rice mode with
    // kr = 0. "1 1 0" is vk = 2, no remainder, so the pair sum is 2. Its first value is then read
    // in bit_length(2) = 2 bits, "0 1" = 1, so the second is 1: terms -1 and -1. A reader that
    // took ceil(log2(2)) = 1 bit would read "0" and give the terms 0 and +1.
    let mut out = [0i16; 4];
    rlgr_decode(Rlgr::Rlgr3, &[0b1100_1110, 0b0100_0000], &mut out).unwrap();
    assert_eq!(out, [0, 2, -1, -1]);
}

#[test]
fn rlgr_bits_are_read_msb_first() {
    // 0x80 read least significant bit first would start with a 0 (an escape); read MSB first it
    // starts with 1 (no escape), run "0" = 0 zeros, sign "0", GR "0" + "0" -> +1.
    let mut out = [0i16; 1];
    rlgr_decode(Rlgr::Rlgr1, &[0b1000_0000], &mut out).unwrap();
    assert_eq!(out, [1]);
}

#[test]
fn rlgr_zero_run_past_the_end_is_cut() {
    // "0": an escape worth 2 zeros, more than the one asked for; decoding stops with it.
    let mut out = [9i16; 1];
    rlgr_decode(Rlgr::Rlgr1, &[0x00], &mut out).unwrap();
    assert_eq!(out, [0]);
}

// Malformed input.

#[test]
fn rlgr_without_enough_octets_is_truncated() {
    let mut out = [0i16; 4];
    assert_eq!(
        rlgr_decode(Rlgr::Rlgr3, &[], &mut out),
        Err(Error::Truncated)
    );
    // Four 1 bits: a run of ones that never ends.
    assert_eq!(
        rlgr_decode(Rlgr::Rlgr1, &[0xFF], &mut out),
        Err(Error::Truncated)
    );
}

#[test]
fn rlgr_value_beyond_sixteen_bits_is_rejected() {
    // A long unary prefix inside a Golomb-Rice code gives a magnitude over the cap.
    let mut data = vec![0b1100_1000u8]; // 0 then + something; then drive GR mode with many ones
    data.extend_from_slice(&[0xFF; 8]);
    let mut out = [0i16; 8];
    assert!(matches!(
        rlgr_decode(Rlgr::Rlgr1, &data, &mut out),
        Err(Error::Invalid(_) | Error::Truncated)
    ));
}

#[test]
fn every_truncation_of_the_data_messages_is_rejected_or_ends_on_a_block() {
    let buf = unhex(DATA_423);
    // Block boundaries: frame begin 14, region 23, tileset 985, frame end 8.
    let boundaries = [0usize, 14, 37, 1022, 1030];
    for len in 0..=buf.len() {
        let r = parse_messages(&buf[..len]);
        if boundaries.contains(&len) {
            assert!(r.is_ok(), "{len}");
        } else {
            assert!(r.is_err(), "{len}");
        }
    }
}

#[test]
fn every_truncation_of_the_header_messages_is_rejected_or_ends_on_a_block() {
    let buf = header_422();
    let boundaries = [0usize, 12, 25, 35, 47];
    for len in 0..=buf.len() {
        let r = parse_messages(&buf[..len]);
        assert_eq!(r.is_ok(), boundaries.contains(&len), "{len}");
    }
}

#[test]
fn sync_with_a_wrong_magic_or_version_is_rejected() {
    let mut m = header_422();
    m[6] ^= 1;
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
    let mut m = header_422();
    m[11] = 0x02;
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
}

#[test]
fn block_length_shorter_than_its_header_or_past_the_buffer_is_rejected() {
    let mut m = header_422();
    m[2] = 5; // blockLen 5 < 6
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
    let mut m = header_422();
    m[2] = 0xFF; // blockLen 255 past the 47 octets
    assert_eq!(parse_message(&m), Err(Error::Truncated));
}

#[test]
fn unknown_block_type_is_unsupported() {
    let m = hex("ffcc06000000");
    assert!(matches!(parse_message(&m), Err(Error::Unsupported(_))));
    // The capability blocks of 2.2.1 are not parsed.
    let m = hex("c0cb06000000");
    assert!(matches!(parse_message(&m), Err(Error::Unsupported(_))));
}

#[test]
fn codec_and_channel_ids_are_checked() {
    let mut m = unhex(DATA_423);
    m[6] = 2; // frame begin codecId
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
    let mut m = unhex(DATA_423);
    m[7] = 1; // frame begin channelId must be 0
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
    let mut h = header_422();
    h[12 + 7] = 0; // the context's channelId must be 0xFF
    assert!(matches!(parse_message(&h[12..]), Err(Error::Invalid(_))));
}

#[test]
fn context_tile_size_must_be_64() {
    let mut h = header_422();
    h[12 + 9] = 0x20;
    assert!(matches!(parse_message(&h[12..]), Err(Error::Invalid(_))));
}

#[test]
fn region_block_inconsistencies_are_rejected() {
    // numRects larger than the octets present.
    let mut m = unhex(DATA_423)[14..37].to_vec();
    m[9] = 5;
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
    // Wrong regionType.
    let mut m = unhex(DATA_423)[14..37].to_vec();
    m[19] = 0;
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
    // Two tilesets announced.
    let mut m = unhex(DATA_423)[14..37].to_vec();
    m[21] = 2;
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
}

#[test]
fn quant_factor_outside_6_to_15_is_rejected() {
    let mut m = unhex(DATA_423)[37..1022].to_vec();
    assert_eq!(&m[27 - 5..27], &[0x66, 0x66, 0x77, 0x88, 0x98]);
    m[27 - 5] = 0x56;
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
}

#[test]
fn tile_quant_index_past_the_tables_is_rejected() {
    let mut m = unhex(DATA_423)[37..1022].to_vec();
    m[27 + 6] = 1; // quantIdxY, only table 0 exists
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
}

#[test]
fn tile_length_must_match_its_components() {
    let mut m = tileset_4241();
    m[27 + 13] ^= 1; // YLen no longer adds up to the tile block length
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
}

#[test]
fn tile_count_must_match_the_tiles_present() {
    let mut m = tileset_4241();
    m[16] = 2; // numTiles
    assert!(parse_message(&m).is_err());
    let mut m = tileset_4241();
    m[16] = 0; // the tile is then trailing octets
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
}

#[test]
fn entropy_algorithm_must_be_rlgr1_or_rlgr3() {
    let mut m = tileset_4241();
    m[13] = 0x50 ^ 0x1c; // et field cleared
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
}

#[test]
fn huge_tile_counts_do_not_allocate() {
    let mut m = tileset_4241();
    m[16] = 0xFF;
    m[17] = 0xFF; // 65535 tiles claimed in a 2.8 KB message
    assert!(parse_message(&m).is_err());
}

#[test]
fn corrupted_entropy_data_never_panics() {
    let buf = tileset_4241();
    let t = tileset_message(&buf);
    let q = example_quant();
    let data = t.tiles[0].y_data;
    for i in 0..data.len() {
        for flip in [0x01u8, 0x80, 0xFF] {
            let mut d = data.to_vec();
            d[i] ^= flip;
            let _ = decode_subbands(Rlgr::Rlgr3, &d, &q);
            let _ = decode_subbands(Rlgr::Rlgr1, &d, &q);
        }
    }
    for len in 0..data.len() {
        let _ = decode_subbands(Rlgr::Rlgr3, &data[..len], &q);
    }
}

#[test]
fn tiles_data_size_must_match_the_tiles() {
    let mut m = tileset_4241();
    m[18] ^= 1;
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
}

#[test]
#[ignore = "not implemented: inverse DWT and YCbCr to RGB; the equations are figures the specification tool does not return"]
fn tileset_decodes_to_the_spec_pixels() {}

#[test]
fn level3_inverse_dwt_matches_every_value_of_the_spec_ll2_dump() {
    // 4.2.4.3.1.7, the 11.5 dump of LL2 (16 x 16), all 256 values.
    #[rustfmt::skip]
    const LL2: [i32; 256] = [
        32, 64, -32, 0, -96, -72, -176, -240, -304, -304, -432, -504, -576, -664, -752, -816,
        368, 244, 248, 184, 120, -48, -24, -194, -172, -190, -240, -340, -472, -596, -624, -736,
        960, 744, 400, 368, -48, 1032, 1088, 972, 216, -12, -176, -208, -304, -368, -752, -656,
        712, 648, 712, 148, 480, 2032, 2176, 2444, 1944, 304, 8, -318, -324, -380, 940, -564,
        976, 872, 640, 1592, 1136, 2360, 3328, 2828, 3480, -180, 2368, 1524, 872, 472, 72, 552,
        1176, 1036, 896, 804, 2568, 3146, 3596, 3100, 3596, 192, 3764, 3156, 2772, 1984, 236, -68,
        1248, 1200, 768, 784, 2336, 1916, 3032, 4812, 1280, 2740, 3752, 3828, 3136, 2248, 464, -368,
        1440, 1268, 1320, 286, 628, 1302, 952, 260, 208, 4768, 3824, 3802, 3716, 3070, 2904, -440,
        1504, 1784, -1712, -660, 2120, 3184, 4248, 4156, -96, 812, 3960, 4064, 2760, 852, -224, -192,
        1512, 1420, -1200, 444, 2568, 3670, 3908, 1992, 2124, 3264, -44, -148, 68, 1410, 224, -144,
        1904, 544, -1072, 364, 2056, 2812, 3376, 500, 3832, 4052, 4400, 4248, 4096, 3504, -416, -160,
        2840, -866, -764, -198, 48, 1038, 1836, 578, 4216, 3828, 3728, 3462, 3164, 2050, -408, -120,
        1984, -2404, 56, 1224, 472, -960, -536, 1744, 4024, 3508, 3440, 3220, 2936, 404, 48, -144,
        1616, 2090, 1700, 1202, 1280, 1314, 516, 1926, 2728, 2958, 3028, 2828, 2308, -112, 60, -100,
        1760, 1496, 1360, 1244, 1128, 996, 928, 572, 1560, 1384, 1976, 1284, 528, 44, 8, -120,
        1504, 1448, 1264, 1196, 1128, 964, 864, 748, 440, 392, 856, 20, 144, 108, 8, -120,
    ];
    let buf = tileset_4241();
    let t = tileset_message(&buf);
    let d = decode_tile_subbands(&t, &t.tiles[0]).unwrap();
    let got = rdpkit::rfx::inverse_dwt_ll2(&d.planes[0]);
    assert_eq!(got.as_slice(), &LL2[..]);
}

#[test]
fn level3_inverse_dwt_of_zero_bands_is_zero() {
    assert!(
        rdpkit::rfx::inverse_dwt_ll2(&vec![0; TILE_COEFFS])
            .iter()
            .all(|&v| v == 0)
    );
}
